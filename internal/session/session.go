// Package session persists scan state so an interrupted run resumes instead of
// re-testing (a straight port of sqlmap's session.sqlite idea, using a compact
// JSON store — no cgo sqlite dependency).
package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type Store struct {
	mu   sync.Mutex
	Path string
	Data map[string]any
}

func DefaultPath() string {
	home, err := os.UserHomeDir()
	if err != nil {
		home = "."
	}
	return filepath.Join(home, ".xqlmap", "session.json")
}

// Open loads (or creates) the session store.
func Open(path string) (*Store, error) {
	if path == "" {
		path = DefaultPath()
	}
	s := &Store{Path: path, Data: map[string]any{"created": time.Now().UTC().Format(time.RFC3339)}}
	b, err := os.ReadFile(path)
	if err == nil {
		_ = json.Unmarshal(b, &s.Data)
	}
	return s, nil
}

func (s *Store) Flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s.Data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.Path, b, 0o600)
}

func (s *Store) Wipe() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Data = map[string]any{"created": time.Now().UTC().Format(time.RFC3339)}
	return os.Remove(s.Path)
}

func (s *Store) Get(key string) (any, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	v, ok := s.Data[key]
	return v, ok
}

func (s *Store) Set(key string, v any) {
	s.mu.Lock()
	s.Data[key] = v
	s.mu.Unlock()
}

// MarkDone records that a (url,param,technique) triple was already tested.
func (s *Store) MarkDone(url, param, tech string) {
	key := "done:" + url + "|" + param + "|" + tech
	s.Set(key, time.Now().UTC().Format(time.RFC3339))
}

func (s *Store) IsDone(url, param, tech string) bool {
	_, ok := s.Get("done:" + url + "|" + param + "|" + tech)
	return ok
}
