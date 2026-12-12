package spider

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xqlmap/xqlmap/internal/logx"
)

func TestCrawlStaysOnHostAndResolvesRelativeToPage(t *testing.T) {
	var otherHits int
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		otherHits++
		fmt.Fprint(w, `<a href="/evil?id=1">x</a>`)
	}))
	defer other.Close()

	mux := http.NewServeMux()
	mux.HandleFunc("/a/b/page", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, `<a href="c?id=1">rel</a><a href="/x?a=1&amp;b=2">amp</a><a href="%s/evil?id=1">off</a>`, other.URL)
	})
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/evil?id=1", http.StatusFound)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, `<a href="/a/b/page">p</a><a href="/redir">r</a>`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	d := New(logx.New(logx.Silent, false, 0), 5*time.Second, 100, 50, 0, 3)
	found := d.crawl(context.Background(), srv.URL+"/", 3)
	joined := strings.Join(found, "\n")
	if otherHits != 0 {
		t.Errorf("crawler fetched off-host %d times", otherHits)
	}
	if !strings.Contains(joined, "/a/b/c?id=1") {
		t.Errorf("relative link not resolved against page: %v", found)
	}
	if strings.Contains(joined, "amp;b") {
		t.Errorf("&amp; not decoded: %v", found)
	}
	seen := map[string]bool{}
	for _, f := range found {
		if seen[f] {
			t.Errorf("duplicate candidate %s", f)
		}
		seen[f] = true
	}
}

func TestExcludedGlobMatchesPath(t *testing.T) {
	d := &Discoverer{Exclude: []string{"*/admin/*"}}
	if !d.excluded("http://h/admin/users?id=1") {
		t.Error("path glob should exclude")
	}
	if d.excluded("http://h/public?id=1") {
		t.Error("public path must not be excluded")
	}
}
