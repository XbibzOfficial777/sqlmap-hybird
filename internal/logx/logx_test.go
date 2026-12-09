package logx

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONOutputIsValidJSONL(t *testing.T) {
	var buf bytes.Buffer
	l := New(Info, true, 0)
	l.Out = &buf
	l.Err = &buf
	l.Found("http://x/?id=1", "id", "boolean-based blind", 90)
	line := strings.TrimSpace(buf.String())
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("not JSON: %v (%s)", err, line)
	}
	if m["level"] != "FOUND" || m["param"] != "id" {
		t.Fatalf("unexpected record: %v", m)
	}
}

func TestLevelFiltering(t *testing.T) {
	var buf bytes.Buffer
	l := New(Warning, false, 0)
	l.Out = &buf
	l.Err = &buf
	l.Infof("should not appear")
	if buf.Len() != 0 {
		t.Fatalf("info leaked at Warning level: %s", buf.String())
	}
	l.Warnf("should appear")
	if !strings.Contains(buf.String(), "should appear") {
		t.Fatal("warning missing")
	}
}

func TestPayloadOnlyAtHighVerbosity(t *testing.T) {
	var buf bytes.Buffer
	l := New(Debug, false, 0)
	l.Out = &buf
	l.Payload("1 UNION SELECT 1")
	if buf.Len() != 0 {
		t.Fatalf("payload printed at verbosity 0: %s", buf.String())
	}
	l.Verbose = 2
	l.Payload("1 UNION SELECT 1")
	if !strings.Contains(buf.String(), "UNION") {
		t.Fatal("payload missing at verbosity 2")
	}
}
