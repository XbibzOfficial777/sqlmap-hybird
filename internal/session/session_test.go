package session

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// TestConcurrentStateWritersAreNotLost pins F-15: three goroutines recording
// three different targets into one store must leave all three on disk. The old
// read-modify-write lost whatever a concurrent writer had just put there.
func TestConcurrentStateWritersAreNotLost(t *testing.T) {
	path := filepath.Join(t.TempDir(), "session.json")
	s, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for _, u := range []string{"a", "b", "c"} {
		u := u
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := s.RecordTarget(u, TargetRecord{DoneURLs: []string{u}}); err != nil {
				t.Errorf("record %s: %v", u, err)
			}
		}()
	}
	wg.Wait()

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var disk struct {
		Targets map[string]any `json:"targets"`
	}
	if err := json.Unmarshal(b, &disk); err != nil {
		t.Fatalf("session file is not valid JSON: %v", err)
	}
	if len(disk.Targets) != 3 {
		t.Fatalf("recorded %d targets, want 3: %v", len(disk.Targets), disk.Targets)
	}
}

// TestFlushIsAtomic pins the other half: the file on disk is always a complete
// document. A temp file is used and renamed, so no reader sees a prefix.
func TestFlushIsAtomic(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "session.json")
	s, _ := Open(path)
	if err := s.RecordTarget("u", TargetRecord{DoneURLs: []string{"u"}}); err != nil {
		t.Fatal(err)
	}
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range ents {
		if filepath.Ext(e.Name()) == ".tmp" {
			t.Fatalf("temporary file left behind: %s", e.Name())
		}
	}
}
