package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
)

// An unreachable target must be reported as such, never as "clean". The CLI
// turns this into exit code 3; the data comes from here.
func TestUnreachedTargetsAreRecorded(t *testing.T) {
	// a server that is immediately closed: the port is refused
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	url := srv.URL + "/?id=1"
	srv.Close()

	o := cli.Defaults()
	o.URL = url
	o.Technique = "B"
	o.Batch = true
	o.Silent = true
	o.Retries = 0
	o.TimeoutMS = 500
	o.WAFDetect = false

	r, err := New(o, logx.New(logx.Silent, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	rep, err := r.Run(ctx, "t")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(rep.Findings) != 0 {
		t.Fatalf("unexpected findings on a dead target: %+v", rep.Findings)
	}
	if len(rep.Unreached) == 0 {
		t.Fatal("a dead target must be recorded as unreached, not silently skipped")
	}
	if !strings.HasPrefix(rep.Unreached[0], "http") {
		t.Fatalf("unreached entry should be a URL, got %q", rep.Unreached[0])
	}
}

// The report must also stay honest when some targets answer and some do not.
func TestUnreachedIsPerTarget(t *testing.T) {
	live := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
	}))
	defer live.Close()
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL + "/?id=1"
	dead.Close()

	o := cli.Defaults()
	o.URL = live.URL + "/?id=1"
	o.URLs = []string{deadURL}
	o.Technique = "B"
	o.Batch = true
	o.Silent = true
	o.Retries = 0
	o.TimeoutMS = 500
	o.WAFDetect = false

	r, err := New(o, logx.New(logx.Silent, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rep, err := r.Run(ctx, "t")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if len(rep.Unreached) != 1 {
		t.Fatalf("expected exactly the dead target to be unreached, got %v", rep.Unreached)
	}
}
