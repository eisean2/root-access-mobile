package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type fake struct {
	notes, boxes string
	broken       bool
}

func alertSetup(t *testing.T) (*server, http.Handler, *fake, *[]string) {
	f := &fake{boxes: box("sonarr", "RUNNING") + "," + box("plex", "RUNNING") + "," + box("old", "EXITED")}
	unraid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		k := r.Header.Get("X-Api-Key")
		if f.broken || k != "good" && k != "good2" && k != "narrow" {
			io.WriteString(w, `{"errors":[{"message":"API key validation failed"}],"data":null}`)
		} else if !strings.Contains(string(b), "containers") {
			io.WriteString(w, `{"data":{"info":{"os":{"hostname":"Tower"}}}}`)
		} else if k == "narrow" {
			io.WriteString(w, `{"errors":[{"message":"Forbidden"}],"data":{"notifications":{"list":[]},"docker":null}}`)
		} else {
			fmt.Fprintf(w, `{"data":{"notifications":{"list":[%s]},"docker":{"containers":[%s]}}}`, f.notes, f.boxes)
		}
	}))
	t.Cleanup(unraid.Close)
	t.Setenv("UNRAID_URL", unraid.URL)
	t.Setenv("CONFIG_DIR", t.TempDir())
	s, sent := newServer(), &[]string{}
	s.watch.send = func(d device, title, text string) error {
		*sent = append(*sent, title+": "+text)
		return nil
	}
	return s, s.routes(), f, sent
}

func box(n, state string) string {
	return fmt.Sprintf(`{"names":["/%s"],"state":"%s","status":""}`, n, state)
}

func note(id, level string, at time.Time) string {
	return fmt.Sprintf(`{"id":"%s","title":"T%s","subject":"S","description":"D%s","importance":"%s","timestamp":"%s"}`, id, id, id, level, at.UTC().Format(time.RFC3339))
}

func phone(t *testing.T, do, end string) (string, *ecdh.PrivateKey, device) {
	k, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	d := device{Endpoint: end, P256dh: b64.EncodeToString(k.PublicKey().Bytes()), Auth: b64.EncodeToString(make([]byte, 16)), Notices: true, Stops: true}
	b, _ := json.Marshal(map[string]any{"do": do, "device": d})
	return string(b), k, d
}

const apple = "https://web.push.apple.com/abc"

func TestAlerts(t *testing.T) {
	s, h, f, sent := alertSetup(t)
	call := func(do, end, key string) string {
		b, _, _ := phone(t, do, end)
		return do2(h, "/alerts", b, key)
	}
	expect := func(what string, want ...string) {
		t.Helper()
		if strings.Join(*sent, "|") != strings.Join(want, "|") {
			t.Errorf("%s: want %q, got %q", what, want, *sent)
		}
		*sent = nil
	}
	f.notes = note("1", "ALERT", time.Now())
	if b := call("on", apple, "stranger"); b != "401" {
		t.Error("a stranger turned alerts on:", b)
	}
	for _, bad := range []string{"http://web.push.apple.com/a", "https://192.168.1.10/a", "https://evil.com/push.apple.com", "https://fcm.googleapis.com:8443/a", "https://xfcm.googleapis.com/a", "https://a@fcm.googleapis.com/"} {
		if b := call("on", bad, "good"); !strings.Contains(b, "isn't supported") {
			t.Error("accepted", bad, b)
		}
	}
	if b := call("on", apple, "narrow"); !strings.Contains(b, "able to read Docker") {
		t.Error("narrow key:", b)
	}
	expect("nothing yet")
	if b := call("on", apple, "good"); !strings.Contains(b, `"on":true`) {
		t.Fatal(b)
	}
	expect("on", "Alerts are on: You'll hear from your server here.")
	if i, _ := os.Stat(s.watch.file); i.Mode().Perm() != 0o600 {
		t.Error("settings file can be read by others:", i.Mode())
	}
	s.checkUnraid()
	expect("old alert stays quiet")
	f.notes = note("4", "INFO", time.Now()) + "," + note("3", "WARNING", time.Now()) + "," + note("2", "ALERT", time.Now()) + "," + note("0", "ALERT", time.Now().Add(-time.Hour))
	s.checkUnraid()
	expect("new alerts, oldest first", "T2: D2", "T3: D3")
	s.checkUnraid()
	expect("only once")

	f.boxes = box("sonarr", "EXITED") + "," + box("plex", "RUNNING")
	s.checkUnraid()
	f.boxes = box("sonarr", "RUNNING") + "," + box("plex", "RUNNING")
	s.checkUnraid()
	expect("a restart stays quiet")
	f.boxes = box("sonarr", "EXITED") + "," + box("plex", "EXITED")
	s.checkUnraid()
	s.checkUnraid()
	s.checkUnraid()
	expect("two stopped", "2 containers stopped: plex, sonarr")
	f.boxes = box("sonarr", "RUNNING")
	s.checkUnraid()
	s.watch.hush("sonarr")
	f.boxes = box("sonarr", "EXITED")
	s.checkUnraid()
	s.checkUnraid()
	expect("stopped from the app")

	// A restart of this app keeps the device and what it has seen.
	n := newWatcher(s.dir)
	n.send = s.watch.send
	s.watch = n
	h = s.routes()
	s.checkUnraid()
	expect("after a restart")

	f.broken = true
	for range 7 {
		s.checkUnraid()
	}
	expect("paused once", "Alerts are paused: Unraid turned down the key. It has to be able to read Docker and notifications.")
	f.broken = false
	r := httptest.NewRequest("POST", "/signin", nil)
	r.RemoteAddr = "192.168.1.5:1"
	r.Header.Set("X-Unraid-Go", "1")
	r.Header.Set("X-Api-Key", "good2")
	r.AddCookie(&http.Cookie{Name: "ukey", Value: "good"})
	h.ServeHTTP(httptest.NewRecorder(), r)
	if s.watch.Key != "good2" {
		t.Error("alerts didn't move to the new key")
	}
	s.watch.send = func(device, string, string) error { return errGone }
	f.notes = note("9", "ALERT", time.Now())
	s.checkUnraid()
	if len(s.watch.Devices) != 0 || len(newWatcher(s.dir).Devices) != 0 {
		t.Error("a device that's gone was kept")
	}
	s.watch.send = func(device, string, string) error { return nil }
	call("on", apple, "good")
	if b := call("off", apple, "good"); !strings.Contains(b, `"on":false`) {
		t.Error(b)
	}
	if b, _ := os.ReadFile(s.watch.file); strings.Contains(string(b), `"good"`) {
		t.Error("the key was kept after alerts went off")
	}
}

func do2(h http.Handler, path, body, key string) string {
	w := do(h, "POST", path, body, "192.168.1.5", "", key)
	if w.Code != 200 {
		return fmt.Sprint(w.Code)
	}
	return w.Body.String()
}

func TestSeal(t *testing.T) {
	_, k, d := phone(t, "", apple)
	b, err := seal(d, []byte("hello"))
	if err != nil {
		t.Fatal(err)
	}
	if f := os.Getenv("SEAL_OUT"); f != "" {
		j, _ := json.Marshal(map[string]string{"body": b64.EncodeToString(b), "priv": b64.EncodeToString(k.Bytes()), "auth": d.Auth})
		os.WriteFile(f, j, 0o600)
	}
	pub, _ := ecdh.P256().NewPublicKey(b[21:86])
	shared, _ := k.ECDH(pub)
	ikm := mac(mac(make([]byte, 16), shared), []byte("WebPush: info\x00"), k.PublicKey().Bytes(), b[21:86], []byte{1})
	prk := mac(b[:16], ikm)
	c, _ := aes.NewCipher(mac(prk, []byte("Content-Encoding: aes128gcm\x00\x01"))[:16])
	g, _ := cipher.NewGCM(c)
	if out, err := g.Open(nil, mac(prk, []byte("Content-Encoding: nonce\x00\x01"))[:12], b[86:], nil); err != nil || string(out) != "hello\x02" {
		t.Error(string(out), err)
	}
}

// The whole request, as the push service gets it.
func TestPush(t *testing.T) {
	s, _, _, _ := alertSetup(t)
	var got *http.Request
	code := 201
	c := pushClient
	t.Cleanup(func() { pushClient = c })
	pushClient = &http.Client{Transport: tripper(func(r *http.Request) (*http.Response, error) {
		got = r
		return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader("no"))}, nil
	})}
	_, _, d := phone(t, "", apple)
	if err := s.watch.push(d, "a", "b"); err != nil {
		t.Fatal(err)
	}
	if f := os.Getenv("SEAL_OUT"); f != "" {
		os.WriteFile(f+".jwt", []byte(got.Header.Get("Authorization")), 0o600)
	}
	if got.Header.Get("Content-Encoding") != "aes128gcm" || got.Header.Get("TTL") == "" {
		t.Error(got.Header)
	}
	code = 410
	if err := s.watch.push(d, "a", "b"); err != errGone {
		t.Error(err)
	}
	code = 403
	if err := s.watch.push(d, "a", "b"); err == nil || err == errGone {
		t.Error(err)
	}
}

type tripper func(*http.Request) (*http.Response, error)

func (f tripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
