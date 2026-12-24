package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Once a day the server notes how full each disk is, so a later version can work
// out when space will run out. It uses the key kept for alerts, so it only runs
// while alerts are on.

type volume struct {
	Name string `json:"name"`
	Size int64  `json:"size"`
	Used int64  `json:"used"`
}

// reading is one line of storage.jsonl. Sizes are in kilobytes.
type reading struct {
	Day    string   `json:"day"`
	Parity int64    `json:"parity"`
	Disks  []volume `json:"disks"`
	Pools  []volume `json:"pools"`
}

type apiDisk struct {
	Name                 string
	Size, FsSize, FsUsed json.Number
}

func (s *server) storageFile() string { return filepath.Join(s.dir, "storage.jsonl") }

// lastReading gives the day of the newest line, or nothing.
func (s *server) lastReading() string {
	b, _ := os.ReadFile(s.storageFile())
	b = bytes.TrimSpace(b)
	var r reading
	json.Unmarshal(b[bytes.LastIndexByte(b, '\n')+1:], &r)
	return r.Day
}

func (s *server) fetchStorage(key string) (*reading, error) {
	q, err := http.NewRequest("POST", s.unraid+"/graphql", strings.NewReader(`{"query":"{array{state parities{name size} disks{name fsSize fsUsed} caches{name fsSize fsUsed}}}"}`))
	if err != nil {
		return nil, err
	}
	q.Header.Set("Content-Type", "application/json")
	q.Header.Set("X-Api-Key", key)
	res, err := s.client.Do(q)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var out struct {
		Data *struct {
			Array *struct {
				State                   string
				Parities, Disks, Caches []apiDisk
			}
		}
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(&out); err != nil {
		return nil, err
	}
	if out.Data == nil || out.Data.Array == nil {
		return nil, errors.New("the key can't read the array")
	}
	a := out.Data.Array
	if a.State != "STARTED" {
		return nil, errors.New("the array isn't started")
	}
	r := &reading{Disks: volumes(a.Disks), Pools: volumes(a.Caches)}
	for _, p := range a.Parities {
		if n, _ := p.Size.Int64(); n > 0 && (r.Parity == 0 || n < r.Parity) {
			r.Parity = n
		}
	}
	return r, nil
}

func volumes(l []apiDisk) []volume {
	out := []volume{}
	for _, d := range l {
		if size, _ := d.FsSize.Int64(); size > 0 {
			used, _ := d.FsUsed.Int64()
			out = append(out, volume{d.Name, size, used})
		}
	}
	return out
}

// noteStorage saves today's reading, unless there is one already.
func (s *server) noteStorage(now time.Time) error {
	s.watch.mu.Lock()
	key, on := s.watch.Key, len(s.watch.Devices) > 0
	s.watch.mu.Unlock()
	day := now.UTC().Format(time.DateOnly)
	if !on || key == "" || s.lastReading() >= day {
		return nil
	}
	r, err := s.fetchStorage(key)
	if err != nil {
		return err
	}
	r.Day = day
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.storageFile(), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(append(b, '\n'))
	return errors.Join(err, f.Close())
}

func (s *server) keepStorage() {
	for {
		wait := 5 * time.Minute
		if err := s.noteStorage(time.Now()); err != nil {
			log.Printf("Today's storage reading wasn't saved: %v", err)
			wait = time.Hour
		}
		time.Sleep(wait)
	}
}
