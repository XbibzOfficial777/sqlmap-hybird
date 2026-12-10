package httpx

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

// A redirect hop is a request: the server answers it, and an operator reading
// "requests=23" against a target that logged 46 is being told the scan costs half
// what it does. Every page on this fixture answers 302 once before the real body.
func TestStatsCountRedirectHops(t *testing.T) {
	var served int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&served, 1)
		if r.URL.Path == "/hop" {
			http.Redirect(w, r, "/landing?id=1", http.StatusFound)
			return
		}
		w.Write([]byte("<p>ok</p>"))
	}))
	defer srv.Close()

	o := testOpts()
	o.FollowRedir = true
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	r := c.Do(t.Context(), "GET", srv.URL+"/hop", "", nil)
	if r.Err != nil {
		t.Fatalf("request: %v", r.Err)
	}
	reqs, _ := c.Stats()
	if got, want := reqs, atomic.LoadInt64(&served); got != want {
		t.Errorf("Stats reports %d requests, the server served %d (redirect hops missing)", got, want)
	}
}

// With --no-follow-redirects there is exactly one request, so the counter must not
// invent extra ones.
func TestStatsWithoutRedirectsAreExact(t *testing.T) {
	var served int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&served, 1)
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	}))
	defer srv.Close()

	o := testOpts()
	o.FollowRedir = false
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.Do(t.Context(), "GET", srv.URL+"/hop", "", nil)
	reqs, _ := c.Stats()
	if got, want := reqs, atomic.LoadInt64(&served); got != want {
		t.Errorf("Stats reports %d requests, the server served %d", got, want)
	}
}
