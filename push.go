package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// Alerts: while the app is closed, the server checks Unraid once a minute and
// sends what's new through the phone maker's push service, encrypted end to end.

type device struct {
	Endpoint string `json:"endpoint"`
	P256dh   string `json:"p256dh"`
	Auth     string `json:"auth"`
	Notices  bool   `json:"notices"`
	Stops    bool   `json:"stops"`
}

type watcher struct {
	mu   sync.Mutex
	file string
	send func(device, string, string) error

	Vapid   string    `json:"vapid"`
	Key     string    `json:"key"`
	Since   time.Time `json:"since"`
	Seen    []string  `json:"seen"`
	Devices []device  `json:"devices"`

	running map[string]bool
	down    map[string]int
	quiet   map[string]time.Time
	fails   int
	problem string
}

type report struct {
	Notifications *struct {
		List []struct{ ID, Title, Subject, Description, Importance, Timestamp string }
	}
	Docker *struct {
		Containers []struct {
			Names         []string
			State, Status string
		}
	}
}

var (
	b64        = base64.RawURLEncoding
	errGone    = errors.New("this device no longer accepts alerts")
	pushHosts  = []string{".push.apple.com", "fcm.googleapis.com", ".push.services.mozilla.com", ".notify.windows.com"}
	pushClient = &http.Client{Timeout: 15 * time.Second}
)

func newWatcher(dir string) *watcher {
	w := &watcher{file: filepath.Join(dir, "push.json"), running: map[string]bool{}, down: map[string]int{}, quiet: map[string]time.Time{}}
	w.send = w.push
	if b, err := os.ReadFile(w.file); err == nil {
		if err := json.Unmarshal(b, w); err != nil {
			log.Printf("%s can't be read, so alerts are off: %v", w.file, err)
		}
	}
	return w
}

// save writes the settings. Only this app's user can read the file, because it holds a key.
func (w *watcher) save() error {
	b, _ := json.MarshalIndent(w, "", "  ")
	err := os.WriteFile(w.file+".new", b, 0o600)
	if err == nil {
		err = os.Rename(w.file+".new", w.file)
	}
	if err != nil {
		log.Printf("Can't save alert settings: %v", err)
	}
	return err
}

func (w *watcher) signer() (*ecdsa.PrivateKey, error) {
	if w.Vapid == "" {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalPKCS8PrivateKey(k)
		if err != nil {
			return nil, err
		}
		w.Vapid = b64.EncodeToString(der)
		return k, w.save()
	}
	der, err := b64.DecodeString(w.Vapid)
	if err != nil {
		return nil, err
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("wrong kind of signing key")
	}
	return ec, nil
}

func publicKey(k *ecdsa.PrivateKey) string {
	p, err := k.PublicKey.ECDH()
	if err != nil {
		return ""
	}
	return b64.EncodeToString(p.Bytes())
}

func mac(key []byte, parts ...[]byte) []byte {
	h := hmac.New(sha256.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

func (d device) keys() (*ecdh.PublicKey, []byte, error) {
	p, err := b64.DecodeString(strings.TrimRight(d.P256dh, "="))
	if err != nil {
		return nil, nil, err
	}
	pub, err := ecdh.P256().NewPublicKey(p)
	if err != nil {
		return nil, nil, err
	}
	auth, err := b64.DecodeString(strings.TrimRight(d.Auth, "="))
	if err != nil || len(auth) != 16 {
		return nil, nil, errors.New("bad auth secret")
	}
	return pub, auth, nil
}

// seal encrypts a message so only this device can read it (RFC 8291).
func seal(d device, msg []byte) ([]byte, error) {
	pub, auth, err := d.keys()
	if err != nil {
		return nil, err
	}
	own, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := own.ECDH(pub)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	me, one := own.PublicKey().Bytes(), []byte{1}
	ikm := mac(mac(auth, shared), []byte("WebPush: info\x00"), pub.Bytes(), me, one)
	prk := mac(salt, ikm)
	block, err := aes.NewCipher(mac(prk, []byte("Content-Encoding: aes128gcm\x00"), one)[:16])
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	out := append(salt, 0, 0, 16, 0, byte(len(me)))
	out = append(out, me...)
	return gcm.Seal(out, mac(prk, []byte("Content-Encoding: nonce\x00"), one)[:12], append(msg, 2), nil), nil
}

func pushURL(s string) (*url.URL, bool) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || len(s) > 2000 {
		return nil, false
	}
	return u, slices.ContainsFunc(pushHosts, func(h string) bool {
		return u.Hostname() == h || h[0] == '.' && strings.HasSuffix(u.Hostname(), h)
	})
}

func cut(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

func (w *watcher) push(d device, title, text string) error {
	u, ok := pushURL(d.Endpoint)
	if !ok {
		return errGone
	}
	k, err := w.signer()
	if err != nil {
		return err
	}
	msg, _ := json.Marshal(map[string]string{"title": cut(title, 120), "body": cut(text, 400)})
	body, err := seal(d, msg)
	if err != nil {
		return err
	}
	claims, _ := json.Marshal(map[string]any{"aud": "https://" + u.Host, "exp": time.Now().Add(12 * time.Hour).Unix(), "sub": "https://github.com/eisean2/root-access-mobile"})
	token := b64.EncodeToString([]byte(`{"typ":"JWT","alg":"ES256"}`)) + "." + b64.EncodeToString(claims)
	sum := sha256.Sum256([]byte(token))
	r, s, err := ecdsa.Sign(rand.Reader, k, sum[:])
	if err != nil {
		return err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	q, err := http.NewRequest("POST", d.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	q.Header.Set("Authorization", "vapid t="+token+"."+b64.EncodeToString(sig)+", k="+publicKey(k))
	q.Header.Set("Content-Encoding", "aes128gcm")
	q.Header.Set("Content-Type", "application/octet-stream")
	q.Header.Set("TTL", "86400")
	q.Header.Set("Urgency", "high")
	res, err := pushClient.Do(q)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode == 404 || res.StatusCode == 410 {
		return errGone
	}
	if res.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		return fmt.Errorf("the push service at %s answered %d: %s", u.Host, res.StatusCode, b)
	}
	return nil
}

// tell sends to every device that asked for this kind, and forgets devices that are gone.
func (w *watcher) tell(title, text string, want func(device) bool) {
	w.Devices = slices.DeleteFunc(w.Devices, func(d device) bool {
		if !want(d) {
			return false
		}
		err := w.send(d, title, text)
		if err != nil {
			log.Printf("Alert not sent: %v", err)
		}
		return errors.Is(err, errGone)
	})
}

const watchQuery = `{"query":"{notifications{list(filter:{type:UNREAD,offset:0,limit:50}){id title subject description importance timestamp}} docker{containers{names state status}}}"}`

// fetch asks Unraid for everything alerts are made from.
func (s *server) fetch(key string) (*report, error) {
	q, err := http.NewRequest("POST", s.unraid+"/graphql", strings.NewReader(watchQuery))
	if err != nil {
		return nil, err
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-Api-Key", key)
	res, err := s.client.Do(q)
	if err != nil {
		return nil, errors.New("Unraid isn't answering.")
	}
	defer res.Body.Close()
	var out struct {
		Data   *report
		Errors []struct{ Message string }
	}
	if json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(&out) != nil {
		return nil, errors.New("Unraid isn't answering.")
	}
	if out.Data == nil || out.Data.Notifications == nil || out.Data.Docker == nil {
		return nil, errors.New("Unraid turned down the key. It has to be able to read Docker and notifications.")
	}
	return out.Data, nil
}

// baseline marks everything there is now as old news.
func (w *watcher) baseline(r *report) {
	w.Since, w.Seen, w.fails, w.problem = time.Now(), nil, 0, ""
	for _, n := range r.Notifications.List {
		w.Seen = append(w.Seen, n.ID)
	}
	clear(w.running)
	clear(w.down)
	w.stopped(r)
}

// stopped gives containers that were running and have been down for two checks in a
// row, so restarts and updates stay quiet.
func (w *watcher) stopped(r *report) []string {
	var out []string
	now := map[string]bool{}
	for _, c := range r.Docker.Containers {
		if len(c.Names) == 0 {
			continue
		}
		n := strings.TrimPrefix(c.Names[0], "/")
		now[n] = true
		switch {
		case c.State == "RUNNING":
			w.running[n] = true
			delete(w.down, n)
		case c.State == "EXITED" && w.running[n]:
			if w.down[n]++; w.down[n] >= 2 {
				delete(w.running, n)
				delete(w.down, n)
				if time.Now().After(w.quiet[n]) {
					out = append(out, n)
				}
			}
		}
	}
	for n := range w.running {
		if !now[n] {
			delete(w.running, n)
			delete(w.down, n)
		}
	}
	slices.Sort(out)
	return out
}

func (s *server) checkUnraid() {
	w := s.watch
	w.mu.Lock()
	key, on := w.Key, len(w.Devices) > 0
	w.mu.Unlock()
	if !on || key == "" {
		return
	}
	r, err := s.fetch(key)
	w.mu.Lock()
	defer w.mu.Unlock()
	if key != w.Key || len(w.Devices) == 0 {
		return
	}
	if err != nil {
		w.fails++
		w.problem = err.Error()
		if w.fails == 5 {
			log.Printf("Alerts are paused: %v", err)
			w.tell("Alerts are paused", err.Error(), func(device) bool { return true })
			w.save()
		}
		return
	}
	w.fails, w.problem = 0, ""
	var title, text []string
	changed, had := false, len(w.Devices)
	for _, n := range r.Notifications.List {
		if slices.Contains(w.Seen, n.ID) {
			continue
		}
		w.Seen, changed = append(w.Seen, n.ID), true
		if t, err := time.Parse(time.RFC3339, n.Timestamp); err == nil && t.Before(w.Since.Add(-time.Minute)) {
			continue
		}
		if n.Importance == "ALERT" || n.Importance == "WARNING" {
			title = append(title, n.Title)
			if n.Description == "" {
				n.Description = n.Subject
			}
			text = append(text, n.Description)
		}
	}
	if len(w.Seen) > 500 {
		w.Seen = slices.Clone(w.Seen[len(w.Seen)-500:])
	}
	notices := func(d device) bool { return d.Notices }
	if len(title) > 3 {
		w.tell(fmt.Sprintf("%d new alerts from Unraid", len(title)), strings.Join(title, ", "), notices)
	} else {
		for i := len(title) - 1; i >= 0; i-- {
			w.tell(title[i], text[i], notices)
		}
	}
	if l := w.stopped(r); len(l) == 1 {
		w.tell(l[0]+" stopped", "The container has been down for over a minute.", func(d device) bool { return d.Stops })
	} else if len(l) > 1 {
		w.tell(fmt.Sprintf("%d containers stopped", len(l)), strings.Join(l, ", "), func(d device) bool { return d.Stops })
	}
	if changed || len(w.Devices) != had {
		w.save()
	}
}

func (s *server) keepWatch() {
	for range time.Tick(time.Minute) {
		s.checkUnraid()
	}
}

// newKey moves alerts to a device's new key when it was their old one that was in use.
func (w *watcher) newKey(old, key string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if old != "" && old == w.Key && key != old {
		w.Key, w.fails, w.problem = key, 0, ""
		w.save()
	}
}

func (w *watcher) hush(name string) {
	w.mu.Lock()
	w.quiet[name] = time.Now().Add(5 * time.Minute)
	w.mu.Unlock()
}

func (s *server) alerts(rw http.ResponseWriter, r *http.Request) {
	w := s.watch
	var in struct {
		Do     string
		Device device
	}
	if !s.allowed(r) {
		rw.WriteHeader(http.StatusUnauthorized)
		return
	}
	if json.NewDecoder(http.MaxBytesReader(rw, r.Body, 8192)).Decode(&in) != nil {
		rw.WriteHeader(http.StatusBadRequest)
		return
	}
	key, bad := keyOf(r), ""
	var now *report
	if in.Do == "on" {
		_, ok := pushURL(in.Device.Endpoint)
		if _, _, err := in.Device.keys(); err != nil || !ok {
			bad = "This browser's push service isn't supported."
		} else if rep, err := s.fetch(key); err != nil {
			bad = err.Error()
		} else {
			now = rep
		}
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	k, err := w.signer()
	if err != nil {
		reply(rw, map[string]any{"error": "Alert settings can't be saved. Check that the /config folder can be written to."})
		return
	}
	at := slices.IndexFunc(w.Devices, func(d device) bool { return d.Endpoint == in.Device.Endpoint })
	switch {
	case bad != "":
	case in.Do == "on" && at < 0 && len(w.Devices) >= 20:
		bad = "Alerts are already on for 20 devices. Turn one off first."
	case in.Do == "on" && at < 0:
		if err := w.send(in.Device, "Alerts are on", "You'll hear from your server here."); err != nil {
			log.Printf("Test alert not sent: %v", err)
			bad = "The test alert couldn't be sent. Check that this container can reach the internet, then try again."
			break
		}
		if len(w.Devices) == 0 {
			w.baseline(now)
		}
		w.Key, w.fails, w.problem = key, 0, ""
		w.Devices = append(w.Devices, in.Device)
		at = len(w.Devices) - 1
		err = w.save()
	case in.Do == "on":
		w.Key, w.fails, w.problem = key, 0, ""
		w.Devices[at] = in.Device
		err = w.save()
	case in.Do == "test" && at >= 0:
		if err := w.send(w.Devices[at], "Test alert", "Alerts are working on this device."); err != nil {
			log.Printf("Test alert not sent: %v", err)
			bad = "The test alert couldn't be sent."
		}
	case in.Do == "off" && at >= 0:
		w.Devices = slices.Delete(w.Devices, at, at+1)
		if at = -1; len(w.Devices) == 0 {
			w.Key, w.Seen, w.problem = "", nil, ""
		}
		err = w.save()
	}
	if err != nil {
		bad = "Alert settings can't be saved. Check that the /config folder can be written to."
	}
	out := map[string]any{"vapid": publicKey(k), "error": bad, "problem": w.problem, "on": at >= 0}
	if at >= 0 {
		out["notices"], out["stops"] = w.Devices[at].Notices, w.Devices[at].Stops
	}
	reply(rw, out)
}
