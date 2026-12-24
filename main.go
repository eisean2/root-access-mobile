// Root Access Mobile: a phone-sized front end for the Unraid API.
package main

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httputil"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web
var webFiles embed.FS

var (
	keyRe  = regexp.MustCompile(`^[A-Za-z0-9_-]{1,200}$`)
	favRe  = regexp.MustCompile(`^[A-Za-z0-9_.~-]*$`)
	nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)
)

const csp = "default-src 'self'; img-src 'self' https: data:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

type server struct {
	unraid, public string
	home, trusted  []netip.Prefix
	protected      []string
	iface, self    string
	problem        string
	client         *http.Client
	proxy          *httputil.ReverseProxy
	dir            string
	watch          *watcher

	mu        sync.Mutex
	addresses map[string]string
	checked   map[[32]byte]time.Time
	hits      map[string]int

	lastCheck            time.Time
	lastProblem, lastFix string
}

func env(k, def string) string {
	if v := strings.TrimSpace(os.Getenv(k)); v != "" {
		return v
	}
	return def
}

func list(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' || r == ';' })
}

func networks(name, def string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range list(env(name, def)) {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		} else if a, err := netip.ParseAddr(s); err == nil {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		} else {
			log.Printf("%s: skipping %q, which isn't a network like 192.168.1.0/24", name, s)
		}
	}
	return out
}

func in(a netip.Addr, l []netip.Prefix) bool {
	for _, p := range l {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func webURL(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || len(s) > 500 {
		return "", false
	}
	return strings.TrimRight(s, "/"), true
}

func newServer() *server {
	s := &server{
		home:      networks("HOME_NETWORKS", "192.168.0.0/16,10.0.0.0/8,fc00::/7"),
		trusted:   networks("TRUSTED_PROXIES", "172.16.0.0/12"),
		iface:     env("NETWORK_INTERFACE", ""),
		protected: list(env("PROTECTED_CONTAINERS", "")),
		dir:       env("CONFIG_DIR", "/config"),
		addresses: map[string]string{},
		checked:   map[[32]byte]time.Time{},
		hits:      map[string]int{},
	}
	s.self, _ = os.Hostname()
	s.watch = newWatcher(s.dir)
	if raw := env("UNRAID_URL", ""); raw == "" {
		s.problem = "Unraid address is empty, so this app doesn't know where your server is."
	} else if u, ok := webURL(raw); ok {
		s.unraid = u
	} else {
		s.problem = "Unraid address has to be a full address, such as https://192.168.1.10."
	}
	if raw := env("PUBLIC_URL", ""); raw != "" {
		if u, ok := webURL(raw); ok {
			s.public = u
		} else {
			log.Printf("PUBLIC_URL: skipping %q, which isn't a full address", raw)
		}
	}
	if s.problem != "" {
		log.Print(s.problem)
	}
	if b, err := os.ReadFile(s.file()); err == nil {
		if err := json.Unmarshal(b, &s.addresses); err != nil || s.addresses == nil {
			log.Printf("%s can't be read, so web addresses are empty: %v", s.file(), err)
			s.addresses = map[string]string{}
		}
	}
	tr := &http.Transport{
		// Unraid's own certificate is self-signed unless you set one up.
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: env("VERIFY_CERTIFICATE", "false") != "true"},
		DialContext:         (&net.Dialer{Timeout: 8 * time.Second}).DialContext,
		TLSHandshakeTimeout: 8 * time.Second,
		MaxIdleConnsPerHost: 8,
		IdleConnTimeout:     60 * time.Second,
	}
	s.client = &http.Client{Transport: tr, Timeout: 15 * time.Second}
	target, _ := url.Parse(s.unraid)
	s.proxy = &httputil.ReverseProxy{
		Transport: tr,
		Rewrite: func(r *httputil.ProxyRequest) {
			key := keyOf(r.In)
			r.Out.URL.Scheme, r.Out.URL.Host, r.Out.Host = target.Scheme, target.Host, target.Host
			r.Out.URL.Path, r.Out.URL.RawPath, r.Out.URL.RawQuery = target.Path+"/graphql", "", ""
			for _, h := range []string{"Cookie", "Origin", "Referer", "X-Unraid-Go", "X-Api-Key", "X-Stopping"} {
				r.Out.Header.Del(h)
			}
			if key != "" && r.In.URL.Path == "/api" {
				r.Out.Header.Set("X-Api-Key", key)
			}
		},
		ModifyResponse: func(r *http.Response) error { r.Header.Del("Set-Cookie"); return nil },
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			log.Printf("Unraid didn't answer: %v", err)
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	go func() {
		for range time.Tick(10 * time.Second) {
			s.mu.Lock()
			s.hits = map[string]int{}
			for k, t := range s.checked {
				if time.Since(t) > time.Minute {
					delete(s.checked, k)
				}
			}
			s.mu.Unlock()
		}
	}()
	return s
}

func (s *server) file() string { return filepath.Join(s.dir, "addresses.json") }

func keyOf(r *http.Request) string {
	k := r.Header.Get("X-Api-Key")
	if k == "" {
		if c, err := r.Cookie("ukey"); err == nil {
			k = c.Value
		}
	}
	if !keyRe.MatchString(k) {
		return ""
	}
	return k
}

// visitor gives the real address, and whether a trusted proxy passed the request on.
func (s *server) visitor(r *http.Request) (netip.Addr, bool) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	a := ap.Addr().Unmap()
	if !in(a, s.trusted) {
		return a, false
	}
	hops := strings.Split(strings.Join(r.Header.Values("X-Forwarded-For"), ","), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		if a = h.Unmap(); !in(a, s.trusted) {
			break
		}
	}
	return a, true
}

// allowed asks Unraid whether the key is real, and remembers a yes for a minute.
func (s *server) allowed(r *http.Request) bool {
	key := keyOf(r)
	if key == "" || s.unraid == "" {
		return false
	}
	sum := sha256.Sum256([]byte(key))
	s.mu.Lock()
	t, ok := s.checked[sum]
	s.mu.Unlock()
	if ok && time.Since(t) < time.Minute {
		return true
	}
	q, err := http.NewRequestWithContext(r.Context(), "POST", s.unraid+"/graphql", strings.NewReader(`{"query":"{info{os{hostname}}}"}`))
	if err != nil {
		return false
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-Api-Key", key)
	res, err := s.client.Do(q)
	if err != nil {
		return false
	}
	defer res.Body.Close()
	var out struct {
		Data *struct{ Info *struct{ Os *struct{} } }
	}
	if json.NewDecoder(io.LimitReader(res.Body, 1<<16)).Decode(&out) != nil || out.Data == nil || out.Data.Info == nil || out.Data.Info.Os == nil {
		return false
	}
	s.mu.Lock()
	s.checked[sum] = time.Now()
	s.mu.Unlock()
	return true
}

const editFix = "In Unraid, go to Docker, click this app's icon, choose Edit, correct Unraid address and click Apply."

// check looks for the usual setup mistakes. Both results are empty when all is well.
func (s *server) check() (problem, fix string) {
	if s.problem != "" {
		return s.problem, editFix
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if time.Since(s.lastCheck) > 5*time.Second {
		s.lastProblem, s.lastFix = s.look()
		s.lastCheck = time.Now()
	}
	return s.lastProblem, s.lastFix
}

func (s *server) look() (problem, fix string) {
	u, _ := url.Parse(s.unraid)
	if h := u.Hostname(); h == "localhost" || strings.HasPrefix(h, "127.") || h == "::1" {
		if env("ALLOW_LOCALHOST", "") == "" {
			return "Unraid address is set to " + s.unraid + ", which points back at this app instead of at Unraid.", "Use your server's IP, such as https://192.168.1.10. " + editFix
		}
	}
	c := &http.Client{Transport: s.client.Transport, Timeout: 6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Post(s.unraid+"/graphql", "application/json", strings.NewReader(`{"query":"{__typename}"}`))
	if err != nil {
		log.Printf("Setup check: %v", err)
		var dns *net.DNSError
		var cert *tls.CertificateVerificationError
		switch {
		case errors.As(err, &dns):
			return "The name " + u.Hostname() + " can't be found from inside this app.", "Use your server's IP instead of a name. " + editFix
		case errors.As(err, &cert):
			return "Unraid's certificate at " + s.unraid + " isn't trusted.", "Set Verify certificate to false in this app's container settings and click Apply."
		case strings.Contains(err.Error(), "server gave HTTP response to HTTPS client"):
			return "Unraid answered at " + s.unraid + ", but not over HTTPS.", "Change https:// to http://. " + editFix
		}
		return "Nothing answered at " + s.unraid + ".", "Check the IP, the port, and whether it starts with http or https. It has to match the address you type to open Unraid at home. " + editFix + " If the address is right, make sure this app's Network Type is Bridge."
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<16))
	if loc, err := res.Location(); err == nil && loc.Host != "" && (loc.Host != u.Host || loc.Scheme != u.Scheme) {
		return "Unraid is sending this app to a different address.", "Set Unraid address to " + loc.Scheme + "://" + loc.Host + ". " + editFix
	}
	if strings.Contains(string(body), "plain HTTP request was sent to HTTPS port") {
		return "Unraid needs HTTPS at " + s.unraid + ".", "Change http:// to https://. " + editFix
	}
	var out struct {
		Data   json.RawMessage
		Errors json.RawMessage
	}
	if json.Unmarshal(body, &out) == nil && (out.Data != nil || out.Errors != nil) {
		return "", ""
	}
	if res.StatusCode >= 500 {
		return "Unraid answered, but its API isn't running.", "In Unraid, open Settings > Management Access > API and check its status. Restarting Unraid also restarts the API."
	}
	return "Something answered at " + s.unraid + ", but it isn't the Unraid API.", "Check that it's the address you type to open Unraid at home. If it is, update Unraid: this app needs 7.3.2 or later. " + editFix
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}

func (s *server) cookie(w http.ResponseWriter, r *http.Request, name, value string, private bool) {
	age := 31536000
	if value == "" {
		age = -1
	}
	_, proxied := s.visitor(r)
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: age, HttpOnly: private,
		SameSite: http.SameSiteStrictMode, Secure: proxied && r.Header.Get("X-Forwarded-Proto") == "https"})
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) routes() http.Handler {
	pages, _ := fs.Sub(webFiles, "web")
	files := http.FileServerFS(pages)
	mux := http.NewServeMux()
	// Other websites can't send X-Unraid-Go, so they can't use someone's sign-in.
	own := func(method, path string, h http.HandlerFunc) {
		mux.HandleFunc(method+" "+path, func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Unraid-Go") != "1" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			h(w, r)
		})
	}
	mux.Handle("GET /", files)
	mux.HandleFunc("GET /where", func(w http.ResponseWriter, r *http.Request) {
		a, _ := s.visitor(r)
		where, addr := "web", s.public
		if in(a, s.home) {
			where, addr = "lan", s.unraid
		}
		reply(w, map[string]string{"where": where, "unraid": addr})
	})
	// Tells a new user what's wrong with the setup, and how to fix it.
	own("GET", "/check", func(w http.ResponseWriter, r *http.Request) {
		problem, fix := s.check()
		if a, _ := s.visitor(r); problem != "" && !in(a, s.home) {
			problem, fix = "This app can't reach Unraid.", "Open it on your home network to see what's wrong."
		}
		reply(w, map[string]string{"problem": problem, "fix": fix})
	})
	own("POST", "/api", func(w http.ResponseWriter, r *http.Request) {
		if s.unraid == "" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		// Someone stopping a container here doesn't need an alert about it.
		if n := r.Header.Get("X-Stopping"); nameRe.MatchString(n) && s.allowed(r) {
			s.watch.hush(n)
		}
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		s.proxy.ServeHTTP(w, r)
	})
	// Live container usage. The page signs in inside this connection.
	mux.HandleFunc("GET /live", func(w http.ResponseWriter, r *http.Request) {
		if s.unraid == "" || !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.proxy.ServeHTTP(w, r)
	})
	own("POST", "/key", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Cache-Control", "no-store")
		io.WriteString(w, keyOf(r))
	})
	own("POST", "/signin", func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if c, err := r.Cookie("ukey"); err == nil {
			s.watch.newKey(c.Value, keyOf(r))
		}
		s.cookie(w, r, "ukey", keyOf(r), true)
	})
	own("POST", "/alerts", s.alerts)
	own("POST", "/signout", func(w http.ResponseWriter, r *http.Request) { s.cookie(w, r, "ukey", "", true) })
	own("POST", "/favs", func(w http.ResponseWriter, r *http.Request) {
		if v := r.Header.Get("X-Favs"); len(v) < 3500 && favRe.MatchString(v) {
			s.cookie(w, r, "favs", v, false)
		} else {
			w.WriteHeader(http.StatusBadRequest)
		}
	})
	own("GET", "/settings", func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		reply(w, map[string]any{"addresses": s.addresses, "protected": append([]string{}, s.protected...), "self": s.self, "iface": s.iface})
	})
	own("POST", "/address", func(w http.ResponseWriter, r *http.Request) {
		if !s.allowed(r) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var in struct{ Name, URL string }
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&in) != nil || !nameRe.MatchString(in.Name) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		addr, ok := webURL(strings.TrimSpace(in.URL))
		if in.URL != "" && !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		next := map[string]string{}
		for k, v := range s.addresses {
			next[k] = v
		}
		if delete(next, in.Name); addr != "" {
			next[in.Name] = addr
		}
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetIndent("", "  ")
		e.SetEscapeHTML(false)
		e.Encode(next)
		tmp := s.file() + ".new"
		err := os.WriteFile(tmp, b.Bytes(), 0o644)
		if err == nil {
			err = os.Rename(tmp, s.file())
		}
		if err != nil {
			log.Printf("Can't save web addresses: %v", err)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		s.addresses = next
		reply(w, next)
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-cache")
		h.Set("X-Robots-Tag", "noindex")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", csp)
		a, _ := s.visitor(r)
		s.mu.Lock()
		s.hits[a.String()]++
		n := s.hits[a.String()]
		s.mu.Unlock()
		if n > 300 {
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func number(name string, def int) int {
	n, err := strconv.Atoi(env(name, strconv.Itoa(def)))
	if err != nil || n < 0 {
		return def
	}
	return n
}

func main() {
	addr := ":" + env("PORT", "8080")
	if len(os.Args) > 1 && os.Args[1] == "health" {
		res, err := (&http.Client{Timeout: 3 * time.Second}).Get("http://127.0.0.1" + addr + "/where")
		if err != nil || res.StatusCode != 200 {
			os.Exit(1)
		}
		return
	}
	s := newServer()
	// Start as root only to hand the settings folder over, then drop to a normal user.
	if os.Getuid() == 0 {
		uid, gid := number("PUID", 99), number("PGID", 100)
		os.MkdirAll(s.dir, 0o755)
		os.Chown(s.dir, uid, gid)
		os.Chown(s.file(), uid, gid)
		os.Chown(s.watch.file, uid, gid)
		os.Chown(s.storageFile(), uid, gid)
		for _, err := range []error{syscall.Setgroups(nil), syscall.Setgid(gid), syscall.Setuid(uid)} {
			if err != nil {
				log.Fatalf("Can't switch to user %d:%d: %v", uid, gid, err)
			}
		}
	}
	go s.keepWatch()
	go s.keepStorage()
	log.Printf("Listening on %s, Unraid at %s", addr, s.unraid)
	log.Fatal((&http.Server{Addr: addr, Handler: s.routes(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}).ListenAndServe())
}
