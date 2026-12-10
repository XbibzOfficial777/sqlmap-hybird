package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestCSRFRefreshFindsTheTokenInHiddenInput(t *testing.T) {
	page := `<form><input type="hidden" name="csrf_token" value="tok-123"></form>`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(page))
	}))
	defer srv.Close()

	c := NewCSRF("csrf_token", srv.URL, "GET", "", 1)
	if err := c.Refresh(t.Context(), srv.Client(), srv.URL); err != nil {
		t.Fatal(err)
	}
	if got := c.Value(); got != "tok-123" {
		t.Fatalf("token = %q", got)
	}
}

func TestCSRFApplyInjectsIntoBodyOrQuery(t *testing.T) {
	c := NewCSRF("t", "", "", "", 1)
	c.token = "v"
	u, body := c.Apply("http://h/p?id=1", "")
	if !strings.Contains(u, "t=v") {
		t.Errorf("query injection failed: %s", u)
	}
	u, body = c.Apply("http://h/p", "a=b")
	if !strings.Contains(body, "t=v") || strings.Contains(u, "t=v") {
		t.Errorf("body injection failed: url=%s body=%s", u, body)
	}
}

// An end-to-end run: the flagged client must send the token on every request,
// which is the difference between testing a CSRF-protected target and collecting
// 403s.
func TestClientSendsTheCSRFTokenAutomatically(t *testing.T) {
	var gotToken string
	mux := http.NewServeMux()
	mux.HandleFunc("/form", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`<input name="csrf" value="abc999">`))
	})
	mux.HandleFunc("/product", func(w http.ResponseWriter, r *http.Request) {
		gotToken = r.URL.Query().Get("csrf")
		if gotToken != "abc999" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		_, _ = w.Write([]byte("ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	o := cli.Defaults()
	o.URL = srv.URL + "/product?id=1"
	o.Raw["csrf-token"] = "csrf"
	o.Raw["csrf-url"] = srv.URL + "/form"
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	r := c.Do(t.Context(), "GET", srv.URL+"/product?id=1", "", nil)
	if r.Err != nil {
		t.Fatal(r.Err)
	}
	if r.Status != 200 {
		t.Fatalf("status = %d (token %q), the token was not sent", r.Status, gotToken)
	}
}

func TestCSRFMissingTokenIsAnError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>no form here</html>"))
	}))
	defer srv.Close()
	c := NewCSRF("csrf", srv.URL, "GET", "", 1)
	if err := c.Refresh(t.Context(), srv.Client(), srv.URL); err == nil {
		t.Fatal("a token that is not on the page must be reported")
	}
}

func TestNilCSRFIsANoOp(t *testing.T) {
	var c *CSRF
	u, body := c.Apply("http://h/p", "a=b")
	if u != "http://h/p" || body != "a=b" {
		t.Fatal("a nil CSRF helper must not change the request")
	}
	if c.Value() != "" {
		t.Fatal("nil value must be empty")
	}
}
