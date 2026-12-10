package httpx

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestDigestHeaderFollowsRFC7616(t *testing.T) {
	challenge := `Digest realm="restricted", qop="auth", nonce="dcd98b7102dd2f0e8b11d0f600bfb0c093"`
	hdr := digestAuthHeader(challenge, "user", "pass", "GET", "http://127.0.0.1/p?a=1")
	for _, want := range []string{`username="user"`, `realm="restricted"`, `uri="/p?a=1"`, "qop=auth", "response="} {
		if !contains(hdr, want) {
			t.Errorf("header %q is missing %q", hdr, want)
		}
	}
}

func TestDigestHeaderRefusesWhatItCannotAnswer(t *testing.T) {
	if got := digestAuthHeader(`Basic realm="x"`, "u", "p", "GET", "http://127.0.0.1/"); got != "" {
		t.Errorf("a Basic challenge is not a digest one: %q", got)
	}
	if got := digestAuthHeader(`Digest realm="x", nonce="y", algorithm=SHA-256`, "u", "p", "GET", "http://127.0.0.1/"); got != "" {
		t.Errorf("an unsupported algorithm must not be guessed: %q", got)
	}
	if got := digestAuthHeader(`Digest qop="auth"`, "u", "p", "GET", "http://127.0.0.1/"); got != "" {
		t.Errorf("a challenge without realm/nonce must be refused: %q", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// End-to-end against a real digest server: the 401 challenge must be answered
// and the retried request must succeed.
func TestDigestAuthAgainstAServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if !strings.Contains(h, "response=") {
			w.Header().Set("WWW-Authenticate", `Digest realm="t", qop="auth", nonce="abc"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()

	o := cli.Defaults()
	o.AuthType, o.AuthCred = "digest", "user:pass"
	c, err := New(o)
	if err != nil {
		t.Fatal(err)
	}
	r := c.Do(t.Context(), "GET", srv.URL+"/p", "", nil)
	if r.Err != nil {
		t.Fatal(r.Err)
	}
	if r.Status != 200 || string(r.Body) != "ok" {
		t.Fatalf("status=%d body=%q", r.Status, r.Body)
	}
}

func TestBasicAndBearerAuthHeaders(t *testing.T) {
	var got string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Get("Authorization")
	}))
	defer srv.Close()
	for _, tc := range []struct{ typ, cred, want string }{
		{"basic", "u:p", "Basic "},
		{"bearer", "token123", "Bearer token123"},
	} {
		o := cli.Defaults()
		o.AuthType, o.AuthCred = tc.typ, tc.cred
		c, err := New(o)
		if err != nil {
			t.Fatal(err)
		}
		c.Do(t.Context(), "GET", srv.URL, "", nil)
		if !strings.HasPrefix(got, tc.want) {
			t.Errorf("%s: Authorization = %q, want prefix %q", tc.typ, got, tc.want)
		}
	}
}
