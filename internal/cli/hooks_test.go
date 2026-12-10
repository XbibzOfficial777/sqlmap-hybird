package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseHookResolvesAnExistingScript(t *testing.T) {
	p := filepath.Join(t.TempDir(), "pre.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\ncat\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	h, err := ParseHook("--preprocess", p)
	if err != nil {
		t.Fatal(err)
	}
	if h == nil || h.Path != p {
		t.Fatalf("hook = %+v", h)
	}
}

func TestParseHookRejectsWhatItCannotRun(t *testing.T) {
	if _, err := ParseHook("--preprocess", "/nonexistent/hook.sh"); err == nil {
		t.Fatal("a missing hook script must be reported")
	}
	if _, err := ParseHook("--preprocess", "a b c"); err == nil {
		t.Fatal("a multi-word hook must be reported")
	}
	h, err := ParseHook("--preprocess", "")
	if err != nil || h != nil {
		t.Fatalf("an unset hook must be nil: %+v %v", h, err)
	}
}
