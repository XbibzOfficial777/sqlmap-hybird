package report

import (
	"encoding/json"
	"os"
	"strings"
	"sync"
)

// TrafficFile appends one JSON object per HTTP exchange to `--traffic-file`, so
// a run can be replayed (with `-r`) or diffed later. It is safe for concurrent
// use because the scan fan-out writes from several workers.
type TrafficFile struct {
	mu  sync.Mutex
	f   *os.File
	enc *json.Encoder
	// Err records the first write failure. A broken traffic file must not kill a
	// scan, but it must not be silent either.
	Err error
}

// TrafficRecord is one logged exchange.
type TrafficRecord struct {
	Method    string            `json:"method"`
	URL       string            `json:"url"`
	Headers   map[string]string `json:"headers,omitempty"`
	Body      string            `json:"body,omitempty"`
	Status    int               `json:"status"`
	Length    int               `json:"length"`
	ElapsedMS int64             `json:"elapsed_ms"`
	Error     string            `json:"error,omitempty"`
}

// OpenTraffic creates (or truncates) the traffic file.
func OpenTraffic(path string) (*TrafficFile, error) {
	f, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	return &TrafficFile{f: f, enc: json.NewEncoder(f)}, nil
}

// Record appends one exchange.
func (t *TrafficFile) Record(r TrafficRecord) {
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.Err != nil {
		return
	}
	if err := t.enc.Encode(r); err != nil {
		t.Err = err
	}
}

// Close flushes and closes the file.
func (t *TrafficFile) Close() error {
	if t == nil || t.f == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	err := t.f.Close()
	if t.Err != nil && err == nil {
		err = t.Err
	}
	return err
}

// ReadTraffic reads a traffic file back. Used by tests and by `--har-file`
// style replays; a malformed line is reported rather than skipped silently.
func ReadTraffic(path string) ([]TrafficRecord, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []TrafficRecord
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var r TrafficRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			return out, err
		}
		out = append(out, r)
	}
	return out, nil
}
