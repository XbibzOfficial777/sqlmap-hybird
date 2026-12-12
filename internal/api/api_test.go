package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/xqlmap/xqlmap/internal/logx"
)

func newTestServer(key string) *httptest.Server {
	s := New(key, 2, logx.New(logx.Critical, true, 0))
	return httptest.NewServer(s.Handler())
}

func req(t *testing.T, ts *httptest.Server, method, path, key string, body any) (int, map[string]any) {
	t.Helper()
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	r, err := http.NewRequest(method, ts.URL+path, rdr)
	if err != nil {
		t.Fatal(err)
	}
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func createTask(t *testing.T, ts *httptest.Server, key string) string {
	t.Helper()
	code, body := req(t, ts, "POST", "/task/new", key, nil)
	if code != 200 {
		t.Fatalf("task/new: %d %v", code, body)
	}
	id, _ := body["taskid"].(string)
	if id == "" {
		t.Fatal("no taskid returned")
	}
	return id
}

func TestAuthIsEnforced(t *testing.T) {
	ts := newTestServer("topsecret")
	defer ts.Close()

	if code, _ := req(t, ts, "POST", "/task/new", "", nil); code != 401 {
		t.Fatalf("missing key should be 401, got %d", code)
	}
	if code, _ := req(t, ts, "POST", "/task/new", "wrong", nil); code != 401 {
		t.Fatalf("wrong key should be 401, got %d", code)
	}
	if code, _ := req(t, ts, "POST", "/task/new", "topsecret", nil); code != 200 {
		t.Fatalf("valid key should be 200, got %d", code)
	}
}

func TestHealthNeedsNoAuth(t *testing.T) {
	ts := newTestServer("k")
	defer ts.Close()
	code, body := req(t, ts, "GET", "/health", "", nil)
	if code != 200 || body["healthy"] != true {
		t.Fatalf("health: %d %v", code, body)
	}
}

func TestFullTaskLifecycle(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.RawQuery, "1%3D2") || strings.Contains(r.URL.RawQuery, "1=2") {
			w.Write([]byte("<html>empty</html>"))
			return
		}
		w.Write([]byte("<html>" + strings.Repeat("product row ", 50) + "</html>"))
	}))
	defer target.Close()

	ts := newTestServer("")
	defer ts.Close()
	id := createTask(t, ts, "")

	// option: same shape sqlmapapi accepts
	code, body := req(t, ts, "POST", "/task/"+id+"/option", "", map[string]any{
		"url": target.URL + "/p?id=1", "level": 2.0, "technique": "B",
	})
	if code != 200 || body["success"] != true {
		t.Fatalf("option: %d %v", code, body)
	}
	// invalid option must be rejected with a reason
	code, body = req(t, ts, "POST", "/task/"+id+"/option", "", map[string]any{"level": "not-a-number"})
	if code != 400 {
		t.Fatalf("bad option should be 400, got %d (%v)", code, body)
	}
	// start
	code, body = req(t, ts, "POST", "/task/"+id+"/start", "", nil)
	if code != 200 || body["success"] != true {
		t.Fatalf("start: %d %v", code, body)
	}
	// poll until terminated
	deadline := time.Now().Add(30 * time.Second)
	status := ""
	for time.Now().Before(deadline) {
		_, st := req(t, ts, "GET", "/task/"+id+"/status", "", nil)
		status, _ = st["status"].(string)
		if status == "terminated" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if status != "terminated" {
		t.Fatalf("task did not finish: %s", status)
	}
	// data: findings must be readable and idempotent (incremental polling)
	_, d1 := req(t, ts, "GET", "/task/"+id+"/data", "", nil)
	items, _ := d1["data"].([]any)
	if len(items) == 0 {
		t.Fatalf("expected findings via /data, got %v", d1)
	}
	_, d2 := req(t, ts, "GET", "/task/"+id+"/data", "", nil)
	if n := len(d2["data"].([]any)); n != 0 {
		t.Fatalf("data must be incremental, got %d on second poll", n)
	}
	// report
	_, rep := req(t, ts, "GET", "/task/"+id+"/report", "", nil)
	if rep["success"] != true || rep["report"] == nil {
		t.Fatalf("report: %v", rep)
	}
	// delete
	code, _ = req(t, ts, "DELETE", "/task/"+id+"/delete", "", nil)
	if code != 200 {
		t.Fatalf("delete: %d", code)
	}
	if code, _ := req(t, ts, "GET", "/task/"+id+"/status", "", nil); code != 404 {
		t.Fatalf("deleted task should 404, got %d", code)
	}
}

func TestStartWithoutTargetIsRejected(t *testing.T) {
	ts := newTestServer("")
	defer ts.Close()
	id := createTask(t, ts, "")
	code, body := req(t, ts, "POST", "/task/"+id+"/start", "", nil)
	if code != 400 {
		t.Fatalf("expected 400, got %d (%v)", code, body)
	}
	if !strings.Contains(body["message"].(string), "no target") {
		t.Fatalf("unhelpful message: %v", body)
	}
}

func TestUnknownTaskAndAction(t *testing.T) {
	ts := newTestServer("")
	defer ts.Close()
	if code, _ := req(t, ts, "GET", "/task/deadbeef/status", "", nil); code != 404 {
		t.Fatalf("unknown task should 404, got %d", code)
	}
	id := createTask(t, ts, "")
	if code, _ := req(t, ts, "GET", "/task/"+id+"/bogus", "", nil); code != 404 {
		t.Fatalf("unknown action should 404, got %d", code)
	}
}

// Command execution must be refused at the API boundary: an HTTP request cannot
// carry a human acknowledgement, and a task queue is exactly how an unattended
// escalation would happen.
func TestOptionsRejectCommandExecution(t *testing.T) {
	ts := newTestServer("k")
	defer ts.Close()
	code, body := req(t, ts, "POST", "/task/new", "k", nil)
	if code != 200 {
		t.Fatalf("task/new: %d", code)
	}
	id, _ := body["taskid"].(string)
	if id == "" {
		t.Fatalf("no taskid in %v", body)
	}
	for _, key := range []string{"os_cmd", "os_shell", "i_am_authorized"} {
		code, resp := req(t, ts, "POST", "/task/"+id+"/option", "k", map[string]any{key: "id"})
		if code != 403 {
			t.Errorf("%s: expected 403, got %d (%v)", key, code, resp)
		}
	}
}

func TestOptionAllowlistBlocksEscalationSmuggling(t *testing.T) {
	ts := newTestServer("")
	defer ts.Close()
	id := createTask(t, ts, "")
	for _, body := range []map[string]any{
		{"os-cmd=id": true, "i-am-authorized=true": true},
		{"os-cmd": "id"},
		{"os_cmd": "id"},
		{"preprocess": "/bin/sh"},
		{"eval-code": "import os"},
		{"request-file": "/etc/passwd"},
		{"output-dir": "/tmp/x"},
		{"server": "0.0.0.0:8775"},
		{"api-key": "x"},
		{"--url": "http://127.0.0.1/?id=1"},
	} {
		if code, resp := req(t, ts, "POST", "/task/"+id+"/option", "", body); code != 403 {
			t.Fatalf("option %v: got %d (%v), want 403", body, code, resp)
		}
	}
	// Allowlisted options still work, and successive POSTs merge.
	if code, _ := req(t, ts, "POST", "/task/"+id+"/option", "", map[string]any{"url": "http://127.0.0.1:9/p?id=1"}); code != 200 {
		t.Fatalf("url option: %d", code)
	}
	if code, _ := req(t, ts, "POST", "/task/"+id+"/option", "", map[string]any{"level": 3.0}); code != 200 {
		t.Fatalf("level option: %d", code)
	}
	_, resp := req(t, ts, "GET", "/task/"+id+"/option", "", nil)
	opts, _ := resp["options"].(map[string]any)
	if opts["URL"] != "http://127.0.0.1:9/p?id=1" {
		t.Fatalf("merge lost url: %v", opts["URL"])
	}
}

func TestMutationsRequirePost(t *testing.T) {
	ts := newTestServer("")
	defer ts.Close()
	id := createTask(t, ts, "")
	for _, path := range []string{"/task/" + id + "/start", "/task/" + id + "/stop", "/task/new"} {
		if code, _ := req(t, ts, "GET", path, "", nil); code != 405 {
			t.Fatalf("GET %s: got %d, want 405", path, code)
		}
	}
}

func TestServeRefusesNonLoopbackWithoutKey(t *testing.T) {
	s := New("", 1, logx.New(logx.Critical, true, 0))
	if err := s.Serve(t.Context(), "0.0.0.0:0"); err == nil {
		t.Fatal("non-loopback bind without key must be refused")
	}
	if err := s.Serve(t.Context(), "127.evil.example:8775"); err == nil {
		t.Fatal("lookalike loopback hostname must be refused")
	}
}
