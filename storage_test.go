package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

func TestStorage(t *testing.T) {
	body, asked := "", 0
	unraid := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		io.WriteString(w, body)
	}))
	defer unraid.Close()
	t.Setenv("UNRAID_URL", unraid.URL)
	t.Setenv("CONFIG_DIR", t.TempDir())
	s := newServer()
	day := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	file := func() string { b, _ := os.ReadFile(s.storageFile()); return string(b) }

	if err := s.noteStorage(day); err != nil || asked != 0 {
		t.Error("asked Unraid while alerts are off", err)
	}
	s.watch.Key, s.watch.Devices = "good", []device{{Endpoint: "x"}}
	for _, bad := range []string{`{"errors":[{"message":"Forbidden"}],"data":null}`, `{"data":{"array":{"state":"STOPPED"}}}`, `oops`} {
		body = bad
		if s.noteStorage(day) == nil || file() != "" {
			t.Error("saved a bad reading from", bad)
		}
	}
	// Unraid sends big numbers as text or as numbers. A pool's second disk has no size of its own.
	body = `{"data":{"array":{"state":"STARTED","parities":[{"name":"parity","size":"12000"},{"name":"parity2","size":10000}],"disks":[{"name":"disk1","fsSize":"4000","fsUsed":3000}],"caches":[{"name":"cache","fsSize":900,"fsUsed":"100"},{"name":"cache2","fsSize":null,"fsUsed":null}]}}}`
	want := `{"day":"2026-12-24","parity":10000,"disks":[{"name":"disk1","size":4000,"used":3000}],"pools":[{"name":"cache","size":900,"used":100}]}` + "\n"
	for range 2 {
		if err := s.noteStorage(day); err != nil {
			t.Fatal(err)
		}
	}
	if file() != want {
		t.Errorf("want %s got %s", want, file())
	}
	if err := s.noteStorage(day.Add(24 * time.Hour)); err != nil || strings.Count(file(), "\n") != 2 || s.lastReading() != "2026-12-25" {
		t.Error("second day:", err, file())
	}
}
