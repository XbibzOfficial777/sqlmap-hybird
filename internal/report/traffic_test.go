package report

import (
	"path/filepath"
	"sync"
	"testing"
)

func TestTrafficLogRoundTripsAndIsConcurrencySafe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "traffic.jsonl")
	tf, err := OpenTraffic(path)
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			tf.Record(TrafficRecord{Method: "GET", URL: "http://127.0.0.1:1/x", Status: 200, Length: i})
		}(i)
	}
	wg.Wait()
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
	recs, err := ReadTraffic(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 50 {
		t.Fatalf("expected 50 records, got %d", len(recs))
	}
}

func TestNilTrafficFileIsSafe(t *testing.T) {
	var tf *TrafficFile
	tf.Record(TrafficRecord{URL: "http://x/"}) // must not panic
	if err := tf.Close(); err != nil {
		t.Fatal(err)
	}
}

func TestMissingTrafficFileIsAnError(t *testing.T) {
	if _, err := ReadTraffic(filepath.Join(t.TempDir(), "nope.jsonl")); err == nil {
		t.Fatal("reading a missing traffic file must fail")
	}
}
