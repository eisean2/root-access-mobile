package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
)

func setup(t *testing.T) (http.Handler, string) {
	unraid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("Origin") != "" {
			t.Error("cookies or origin reached Unraid")
		}
		if r.URL.Path != "/graphql" || r.Header.Get("X-Api-Key") != "good" {
			io.WriteString(w, `{"errors":[{"message":"no"}],"data":null}`)
			return
		}
		io.WriteString(w, `{"data":{"info":{"os":{"hostname":"Tower"}}}}`)
	}))
	t.Cleanup(unraid.Close)
	dir := t.TempDir()
	t.Setenv("UNRAID_URL", unraid.URL+"/")
	t.Setenv("PUBLIC_URL", "https://nas.example.com")
	t.Setenv("CONFIG_DIR", dir)
	t.Setenv("PROTECTED_CONTAINERS", "traefik, authelia")
	return newServer().routes(), dir
}

func do(h http.Handler, method, path, body, from, forwarded, key string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.RemoteAddr = from + ":5000"
	r.Header.Set("X-Unraid-Go", "1")
	r.Header.Set("Origin", "https://x")
	if forwarded != "" {
		r.Header.Set("X-Forwarded-For", forwarded)
		r.Header.Set("X-Forwarded-Proto", "https")
	}
	if key != "" {
		r.AddCookie(&http.Cookie{Name: "ukey", Value: key})
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestWhere(t *testing.T) {
	h, _ := setup(t)
	for _, c := range []struct{ from, fwd, want string }{
		{"192.168.1.71", "", "lan"},
		{"172.18.0.5", "192.168.1.1", "lan"},
		{"172.18.0.5", "91.1.1.1", "web"},
		{"172.18.0.5", "192.168.1.5, 91.1.1.1", "web"},
		{"172.18.0.1", "", "web"},
		{"91.1.1.1", "192.168.1.5", "web"},
	} {
		if b := do(h, "GET", "/where", "", c.from, c.fwd, "").Body.String(); !strings.Contains(b, `"where":"`+c.want+`"`) {
			t.Errorf("%s via %q: want %s, got %s", c.fwd, c.from, c.want, b)
		} else if c.want == "web" && strings.Contains(b, "127.0.0.1") {
			t.Error("home address shown to an outside visitor")
		}
	}
}

func TestAccess(t *testing.T) {
	h, dir := setup(t)
	if w := do(h, "GET", "/settings", "", "91.1.1.1", "", "bad"); w.Code != 401 {
		t.Error("settings open to a bad key", w.Code)
	}
	if w := do(h, "POST", "/address", `{"name":"sonarr","url":"https://s.example.com"}`, "91.1.1.1", "", ""); w.Code != 401 {
		t.Error("address open without a key", w.Code)
	}
	if w := do(h, "POST", "/signin", "", "172.18.0.5", "91.1.1.1", "good"); w.Code != 204 || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly; Secure; SameSite=Strict") {
		t.Error("sign-in cookie", w.Code, w.Header().Get("Set-Cookie"))
	}
	if w := do(h, "POST", "/signin", "", "192.168.1.2", "", "bad"); w.Code != 401 {
		t.Error("bad key accepted", w.Code)
	}
	for body, want := range map[string]int{
		`{"name":"sonarr","url":"https://s.example.com/"}`: 200, `{"name":"x","url":"javascript:alert(1)"}`: 400,
		`{"name":"../x","url":"https://a.b"}`: 400, `{"name":"x","url":"https://u:p@a.b"}`: 400,
	} {
		if w := do(h, "POST", "/address", body, "192.168.1.2", "", "good"); w.Code != want {
			t.Error(body, w.Code)
		}
	}
	if b, _ := os.ReadFile(dir + "/addresses.json"); !strings.Contains(string(b), `"sonarr": "https://s.example.com"`) {
		t.Error("not saved:", string(b))
	}
	r := httptest.NewRequest("POST", "/api", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 403 {
		t.Error("another site can call the API", w.Code)
	}
}

func TestCheck(t *testing.T) {
	plain := func(code int, body, loc string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if loc != "" {
				w.Header().Set("Location", loc)
			}
			w.WriteHeader(code)
			io.WriteString(w, body)
		}))
	}
	good, down, old, moved := plain(200, `{"errors":[{}],"data":null}`, ""), plain(502, "bad gateway", ""), plain(302, "", "/login"), plain(302, "", "https://192.168.9.9:4430/graphql")
	secure := httptest.NewTLSServer(http.NotFoundHandler())
	t.Setenv("ALLOW_LOCALHOST", "1")
	for _, c := range []struct{ url, want string }{
		{good.URL, ""}, {down.URL, "API isn't running"}, {old.URL, "isn't the Unraid API"}, {moved.URL, "different address"},
		{strings.Replace(good.URL, "http", "https", 1), "not over HTTPS"}, {"http://127.0.0.1:1", "Nothing answered"},
		{"http://no-such-name.invalid", "can't be found"}, {"tower", "full address"}, {"", "empty"},
	} {
		t.Setenv("UNRAID_URL", c.url)
		p, fix := newServer().check()
		if (c.want == "") != (p == "") || !strings.Contains(p, c.want) || (p != "" && fix == "") {
			t.Errorf("%q: want %q, got %q", c.url, c.want, p)
		}
	}
	t.Setenv("VERIFY_CERTIFICATE", "true")
	t.Setenv("UNRAID_URL", secure.URL)
	if p, _ := newServer().check(); !strings.Contains(p, "isn't trusted") {
		t.Error("certificate:", p)
	}
	t.Setenv("ALLOW_LOCALHOST", "")
	if p, _ := newServer().check(); !strings.Contains(p, "points back") {
		t.Error("localhost:", p)
	}
	if b := do(newServer().routes(), "GET", "/check", "", "91.1.1.1", "", "").Body.String(); strings.Contains(b, "127.0.0.1") {
		t.Error("home address shown to an outside visitor:", b)
	}
}
