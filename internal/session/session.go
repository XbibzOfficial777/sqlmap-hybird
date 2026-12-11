// Package session persists scan state so an interrupted run resumes instead of
// re-testing (a straight port of sqlmap's session.sqlite idea, using a compact
// JSON store — no cgo sqlite dependency).
package session

import (
	"encoding/json"

	"github.com/xqlmap/xqlmap/internal/enum"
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

// Findings returns the findings a previous run recorded, using the same JSON
// shape the detector emits so their meaning is never approximated.
func (s *Store) Findings() []json.RawMessage {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, ok := s.Data["findings"].([]any)
	if !ok {
		return nil
	}
	out := make([]json.RawMessage, 0, len(raw))
	for _, v := range raw {
		if b, err := json.Marshal(v); err == nil {
			out = append(out, b)
		}
	}
	return out
}

// RecordFindings replaces the stored findings with this run's.
//
// Only findings are persisted. The rest of a scan's state (payloads, response
// bodies, the enumeration cursor) is deliberately not: a stale fragment there
// would corrupt the next run, while a finding is safe to reuse only when the
// same parameter confirms again.
func (s *Store) RecordFindings(list []json.RawMessage) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw := make([]any, 0, len(list))
	for _, b := range list {
		var v any
		if json.Unmarshal(b, &v) == nil {
			raw = append(raw, v)
		}
	}
	s.Data["findings"] = raw
	s.Data["findings_updated"] = time.Now().UTC().Format(time.RFC3339)
}

// TargetRecords returns the per-target resume state recorded by earlier runs.
func (s *Store) TargetRecords() map[string]TargetRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := map[string]TargetRecord{}
	raw, ok := s.Data["targets"].(map[string]any)
	if !ok {
		return out
	}
	for k, v := range raw {
		b, err := json.Marshal(v)
		if err != nil {
			continue
		}
		var rec TargetRecord
		if json.Unmarshal(b, &rec) == nil {
			out[k] = rec
		}
	}
	return out
}

// RecordTarget stores the resume state for one target URL and flushes, so an
// interrupted run leaves usable progress behind instead of losing it.
func (s *Store) RecordTarget(url string, rec TargetRecord) error {
	s.mu.Lock()
	raw, _ := s.Data["targets"].(map[string]any)
	if raw == nil {
		raw = map[string]any{}
	}
	raw[url] = rec
	s.Data["targets"] = raw
	s.mu.Unlock()
	return s.Flush()
}

// TargetRecord is what one target's scan left behind.
//
// Rows already extracted are kept because re-extracting them is the single most
// expensive thing a resumed run can do; a changed payload invalidates them.
type TargetRecord struct {
	// DoneURLs lists the URLs whose detection finished, so a re-run skips them.
	DoneURLs []string `json:"done_urls,omitempty"`
	// Fingerprint describes how the target was tested (method, body, level,
	// risk, techniques, tamper). A record is only reusable when the fingerprint
	// matches: the same URL probed with a narrower technique set or a different
	// POST body reached a different conclusion, so its "done" flag means
	// nothing for this run.
	Fingerprint string `json:"fingerprint,omitempty"`
	// Findings is that target's confirmed findings.
	Findings []json.RawMessage `json:"findings,omitempty"`
	// Enumeration is the extracted data, keyed per finding payload.
	Enumeration *EnumRecord `json:"enumeration,omitempty"`
	// Updated is when this record was last written.
	Updated string `json:"updated,omitempty"`
	// Requests is how many HTTP requests the original run spent here.
	Requests int64 `json:"requests,omitempty"`
}

// EnumRecord is one enumeration result, reused only when its payload matches.
type EnumRecord struct {
	Payload string     `json:"payload"`
	DBMS    string     `json:"dbms,omitempty"`
	Tables  []string   `json:"tables,omitempty"`
	Columns []string   `json:"columns,omitempty"`
	Rows    [][]string `json:"rows,omitempty"`
	// Table is the -T that produced Rows, so a resumed single-table dump still
	// writes a labelled CSV section.
	Table string `json:"table,omitempty"`
	// TablesDump holds a --dump-all result, one entry per table.
	TablesDump []enum.TableDump `json:"tables_dump,omitempty"`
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
