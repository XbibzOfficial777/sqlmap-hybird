package target

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "req.txt")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestParsesACapturedPostRequest(t *testing.T) {
	req := "POST /login HTTP/1.1\r\nHost: 127.0.0.1:8145\r\nCookie: sid=abc; theme=dark\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\nuser=admin&pass=x"
	rf, err := ParseRequestFile(write(t, req))
	if err != nil {
		t.Fatal(err)
	}
	if rf.Method != "POST" {
		t.Errorf("method = %q", rf.Method)
	}
	if rf.URL != "https://127.0.0.1:8145/login" {
		t.Errorf("url = %q", rf.URL)
	}
	if rf.Body != "user=admin&pass=x" {
		t.Errorf("body = %q", rf.Body)
	}
	if rf.Cookie != "sid=abc; theme=dark" {
		t.Errorf("cookie = %q", rf.Cookie)
	}
}

func TestHonoursForwardedProto(t *testing.T) {
	req := "GET /p?id=1 HTTP/1.1\nHost: example.test\nX-Forwarded-Proto: http\n\n"
	rf, err := ParseRequestFile(write(t, req))
	if err != nil {
		t.Fatal(err)
	}
	if rf.URL != "http://example.test/p?id=1" {
		t.Errorf("url = %q", rf.URL)
	}
}

func TestRejectsAMalformedFile(t *testing.T) {
	if _, err := ParseRequestFile(write(t, "")); err == nil {
		t.Fatal("an empty request file must be an error")
	}
	if _, err := ParseRequestFile(write(t, "GET /p HTTP/1.1\n\n")); err == nil {
		t.Fatal("a request without a Host must be an error")
	}
	if _, err := ParseRequestFile("/nonexistent/req.txt"); err == nil {
		t.Fatal("a missing request file must be an error")
	}
}

// A parsed request must produce the same injection points as -u/-d/-C would.
func TestRequestFileFeedsParse(t *testing.T) {
	req := "GET /product?id=1&sort=asc HTTP/1.1\nHost: 127.0.0.1:8145\nCookie: sid=x\n\n"
	rf, err := ParseRequestFile(write(t, req))
	if err != nil {
		t.Fatal(err)
	}
	tg, err := Parse(rf.URL, rf.Method, rf.Body, rf.Cookie, "", "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range tg.Points {
		names = append(names, p.Name)
	}
	if len(names) != 3 {
		t.Fatalf("points = %v, want id, sort and sid", names)
	}
}
