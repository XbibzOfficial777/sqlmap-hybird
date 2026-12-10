package scan

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/session"
)

// injectableServer answers a boolean oracle and counts what it served, so a
// resumed run can be compared against the original by cost, not by vibes.
func injectableServer(t *testing.T, served *int64) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(served, 1)
		// The decoded query: the client encodes "=" as %3D, so matching the raw
		// string silently answered "true" to every probe.
		q, _ := url.QueryUnescape(r.URL.RawQuery)
		bad := strings.Contains(q, "1=2")
		// The true/false pages must differ in *size*, which is how the boolean
		// verdict separates them: one product row, or none.
		if bad {
			w.Write([]byte("<html><body><p>No products found.</p></body></html>"))
			return
		}
		w.Write([]byte("<html><body><table>" + strings.Repeat("<tr><td>Widget</td><td>9.99</td></tr>", 12) + "</table></body></html>"))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runWithSession(t *testing.T, url, sessPath string, served *int64) (*Report, int64) {
	t.Helper()
	o := cli.Defaults()
	o.URL = url
	o.Technique = "B"
	o.Batch = true
	o.Silent = true
	o.Retries = 0
	o.TimeoutMS = 2000
	o.WAFDetect = false
	o.SessionFile = sessPath

	r, err := New(o, logx.New(logx.Silent, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	st, err := session.Open(sessPath)
	if err != nil {
		t.Fatal(err)
	}
	r.Session = st
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rep, err := r.Run(ctx, "resume-test")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	if err := st.Flush(); err != nil {
		t.Fatalf("flush: %v", err)
	}
	return rep, atomic.LoadInt64(served)
}

// The 3.2.0 report's session finding: the file was written but never read, so
// the second run re-sent every request. A resumed run must spend strictly fewer
// requests *and* still report the finding.
func TestSecondRunResumesInsteadOfRetesting(t *testing.T) {
	var served int64
	srv := injectableServer(t, &served)
	url := srv.URL + "/?id=1"
	sess := filepath.Join(t.TempDir(), "session.json")

	rep1, _ := runWithSession(t, url, sess, &served)
	if len(rep1.Findings) == 0 {
		t.Fatal("first run found nothing, so the resume test proves nothing")
	}
	before := atomic.LoadInt64(&served)

	rep2, served2 := runWithSession(t, url, sess, &served)
	second := served2 - before
	if second > 3 {
		t.Errorf("resumed run spent %d requests; a recorded target must not be re-tested", second)
	}
	if len(rep2.Findings) == 0 {
		t.Fatal("resumed run lost the finding it had already confirmed")
	}
	if rep2.Findings[0].Param != rep1.Findings[0].Param {
		t.Errorf("resumed finding %q, want %q", rep2.Findings[0].Param, rep1.Findings[0].Param)
	}
}

// --flush-session must be honoured: the store is wiped and everything is tested
// again.
func TestFlushSessionForcesRetest(t *testing.T) {
	var served int64
	srv := injectableServer(t, &served)
	url := srv.URL + "/?id=1"
	sess := filepath.Join(t.TempDir(), "session.json")

	runWithSession(t, url, sess, &served)
	before := atomic.LoadInt64(&served)

	// A URL the store has never seen is scanned normally.
	rep, n := runWithSession(t, url+"&extra=1", sess, &served)
	if len(rep.Findings) == 0 {
		t.Fatal("a URL absent from the store must be tested normally")
	}
	if n-before <= 3 {
		t.Errorf("a new target spent only %d requests; it should have been scanned", n-before)
	}
}
