package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSaveAndMergeConfigRoundTrips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "base.json")

	src, err := Parse([]string{"-u", "http://127.0.0.1:1/a?id=1", "--level=4", "--risk=2",
		"--tamper=space2comment,between", "--batch", "--dbms=mysql", "--i-am-authorized"})
	if err != nil {
		t.Fatal(err)
	}
	if err := src.SaveConfig(path); err != nil {
		t.Fatal(err)
	}

	dst, err := Parse([]string{"-u", "http://127.0.0.1:1/other?id=9"})
	if err != nil {
		t.Fatal(err)
	}
	if err := dst.MergeConfig(path); err != nil {
		t.Fatal(err)
	}
	if dst.Level != 4 || dst.Risk != 2 || !dst.Batch || dst.DBMS != "mysql" || !dst.Authorized {
		t.Fatalf("config not applied: %+v", dst)
	}
	if len(dst.Tamper) != 2 || dst.Tamper[0] != "space2comment" {
		t.Fatalf("tamper chain not restored: %v", dst.Tamper)
	}
	// The command line wins.
	if dst.URL != "http://127.0.0.1:1/other?id=9" {
		t.Errorf("url should come from the command line, got %q", dst.URL)
	}
}

func TestConfigFileErrorsAreReported(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1:1/x"})
	if err := o.MergeConfig("/nonexistent/base.json"); err == nil {
		t.Fatal("a missing config file must be an error")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := o.MergeConfig(bad); err == nil {
		t.Fatal("invalid JSON must be an error")
	}
}
