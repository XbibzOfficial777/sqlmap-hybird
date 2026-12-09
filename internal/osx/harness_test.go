package osx

import (
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// The planner is tested against a *real* execution primitive here: the Python
// harness registers sys_eval() on SQLite that genuinely runs /bin/sh, and
// emulates INTO OUTFILE. Skipped when python3 is unavailable.
func TestReferenceHarnessExecutesAndCleansUp(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		t.Skip("python3 not available")
	}
	script := filepath.Join("..", "..", "scripts", "os_harness.py")
	if runtime.GOOS == "windows" {
		t.Skip("the harness uses /bin/sh")
	}
	out, err := exec.Command("python3", script).CombinedOutput()
	if err != nil {
		t.Fatalf("harness failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{"uid=", "Linux", "OUTFILE wrote", "removed staged file"} {
		if !strings.Contains(text, want) {
			t.Errorf("harness output missing %q:\n%s", want, text)
		}
	}
}

func TestReferenceHarnessRejectsCommandsOutsideAllowList(t *testing.T) {
	script := filepath.Join("..", "..", "scripts", "os_harness.py")
	cmd := exec.Command("python3", script, "--sql", "SELECT sys_eval('curl http://example.com')")
	out, _ := cmd.CombinedOutput()
	if !strings.Contains(string(out), "allow-list") {
		t.Fatalf("the harness should refuse an unlisted command, got: %s", out)
	}
}
