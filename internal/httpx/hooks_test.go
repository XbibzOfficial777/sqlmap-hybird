package httpx

import (
	"os"
	"path/filepath"
	"testing"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "hook.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPreprocessRewritesThePayload(t *testing.T) {
	// A hook that replaces every space with a comment, the way a tamper script
	// for a WAF would.
	s := writeScript(t, `sed 's/ /\/**\//g'`)
	got, err := Preprocess(t.Context(), s, "1 AND 1=1")
	if err != nil {
		t.Fatal(err)
	}
	if got != "1/**/AND/**/1=1" {
		t.Fatalf("payload = %q", got)
	}
}

func TestPreprocessIsTransparentWithoutAScript(t *testing.T) {
	got, err := Preprocess(t.Context(), "", "1 AND 1=1")
	if err != nil || got != "1 AND 1=1" {
		t.Fatalf("got %q (%v)", got, err)
	}
}

func TestFailingHookKeepsTheOriginalPayload(t *testing.T) {
	s := writeScript(t, "exit 3")
	got, err := Preprocess(t.Context(), s, "1 AND 1=1")
	if err == nil {
		t.Fatal("a failing hook must be reported")
	}
	if got != "1 AND 1=1" {
		t.Fatalf("the payload must survive a broken hook, got %q", got)
	}
}

func TestPostprocessUsesTheSameProtocol(t *testing.T) {
	s := writeScript(t, "tr 'a-z' 'A-Z'")
	got, err := Postprocess(t.Context(), s, "widget a")
	if err != nil || got != "WIDGET A" {
		t.Fatalf("got %q (%v)", got, err)
	}
}
