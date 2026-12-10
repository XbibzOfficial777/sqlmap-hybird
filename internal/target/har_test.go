package target

import (
	"os"
	"path/filepath"
	"testing"
)

const harSample = `{"log":{"entries":[
 {"request":{"method":"GET","url":"http://127.0.0.1:8080/product?id=1"}},
 {"request":{"method":"GET","url":"http://127.0.0.1:8080/product?id=1"}},
 {"request":{"method":"GET","url":"http://127.0.0.1:8080/about"}},
 {"request":{"method":"POST","url":"http://127.0.0.1:8080/login","postData":{"text":"user=a&pass=b"}}}
]}}`

func writeHAR(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "capture.har")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestHARFileYieldsTestableURLs(t *testing.T) {
	urls, err := URLsFromHAR(writeHAR(t, harSample))
	if err != nil {
		t.Fatal(err)
	}
	// The duplicate is collapsed, the parameterless page dropped, the POST kept.
	if len(urls) != 2 {
		t.Fatalf("urls = %v", urls)
	}
	if urls[0] != "http://127.0.0.1:8080/product?id=1" || urls[1] != "http://127.0.0.1:8080/login" {
		t.Errorf("urls = %v", urls)
	}
}

func TestHARFileErrors(t *testing.T) {
	if _, err := URLsFromHAR(filepath.Join(t.TempDir(), "nope.har")); err == nil {
		t.Fatal("a missing HAR must be an error")
	}
	if _, err := URLsFromHAR(writeHAR(t, "{not json")); err == nil {
		t.Fatal("invalid JSON must be an error")
	}
	if _, err := URLsFromHAR(writeHAR(t, `{"log":{"entries":[]}}`)); err == nil {
		t.Fatal("an empty HAR must be an error")
	}
	if _, err := URLsFromHAR(writeHAR(t, `{"log":{"entries":[{"request":{"url":"http://h/about"}}]}}`)); err == nil {
		t.Fatal("a HAR with no testable request must be an error")
	}
}
