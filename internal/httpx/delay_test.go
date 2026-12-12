package httpx

// A delay payload (SLEEP(n)) makes the target answer later than the read
// timeout. Go reports that as an error, but the wait is the evidence a
// time-based scan needs, so the client must keep the elapsed time and must not
// retry the same payload (a retry would triple the wait and hide the signal
// behind a timeout). Regression test for the failure that made
// TestIntegrationTimeBlind flaky on CI with the default 15 s timeout.

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoReportsADelayedRequestInsteadOfRetrying(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(1200 * time.Millisecond) // longer than the client timeout
		_, _ = w.Write([]byte("late"))
	}))
	defer srv.Close()

	o := testOpts()
	o.TimeoutMS = 400
	o.Retries = 2
	c, err := New(o)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	start := time.Now()
	r := c.Do(context.Background(), "GET", srv.URL, "", nil)
	elapsed := time.Since(start)

	if !r.Delayed {
		t.Fatalf("response should be marked Delayed, got %+v", r)
	}
	if r.Elapsed < 400*time.Millisecond {
		t.Errorf("elapsed %v does not show the wait", r.Elapsed)
	}
	if elapsed > 3*time.Second {
		t.Errorf("client kept retrying a delayed request (%v)", elapsed)
	}
	if hits.Load() != 1 {
		t.Errorf("delayed request was retried: %d attempts", hits.Load())
	}
}

func TestDoStillRetriesAPlainTransportError(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if hits.Load() == 1 {
			// Reset the connection without a response: retryable, not delayed.
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Fatal("hijack unsupported")
			}
			conn, _, _ := hj.Hijack()
			_ = conn.Close()
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	o := testOpts()
	o.TimeoutMS = 2000
	o.Retries = 1
	c, err := New(o)
	if err != nil {
		t.Fatalf("client: %v", err)
	}
	r := c.Do(context.Background(), "GET", srv.URL, "", nil)
	if r.Delayed {
		t.Fatalf("a reset connection is not a delay: %+v", r)
	}
	if r.Err != nil {
		t.Fatalf("retry should have succeeded: %v", r.Err)
	}
	if hits.Load() < 2 {
		t.Errorf("expected a retry, got %d attempts", hits.Load())
	}
}
