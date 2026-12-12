package cli

import (
	"errors"
	"strings"
	"testing"
)

var errFake = errors.New("kernel not linked")

func TestTamperListIsSortedAndUnique(t *testing.T) {
	names := TamperNames()
	if len(names) < 50 {
		t.Fatalf("only %d tamper names listed", len(names))
	}
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			t.Errorf("duplicate tamper %q", n)
		}
		seen[n] = true
	}
	for i := 1; i < len(names); i++ {
		if names[i-1] > names[i] {
			t.Fatalf("names are not sorted at %d: %q > %q", i, names[i-1], names[i])
		}
	}
	out := RenderTampers()
	for _, n := range names {
		if !strings.Contains(out, n) {
			t.Errorf("%q missing from --list-tampers output", n)
		}
	}
}

// Every tamper named here must be accepted by --tamper, otherwise the listing
// advertises something the engine will reject.
func TestEveryListedTamperParses(t *testing.T) {
	for _, n := range TamperNames() {
		o, err := Parse([]string{"-u", "http://127.0.0.1/x", "--tamper", n})
		if err != nil {
			t.Errorf("%s: %v", n, err)
			continue
		}
		if len(o.Tamper) != 1 || o.Tamper[0] != n {
			t.Errorf("%s was not stored: %v", n, o.Tamper)
		}
	}
}

func TestDependencyReportLeadsWithTheKernel(t *testing.T) {
	deps := Dependencies("3.1.0", nil)
	if len(deps) == 0 || !strings.Contains(deps[0].Name, "kernel") {
		t.Fatalf("the kernel must be reported first: %+v", deps)
	}
	if !deps[0].Found || !deps[0].Required {
		t.Errorf("kernel row = %+v", deps[0])
	}
	out := RenderDependencies(deps)
	if !strings.Contains(out, "ok") || !strings.Contains(out, "(required)") {
		t.Errorf("unexpected report:\n%s", out)
	}

	missing := Dependencies("", errFake)
	out = RenderDependencies(missing)
	if !strings.Contains(out, "missing") {
		t.Errorf("a missing kernel must say so:\n%s", out)
	}
}

// No short letter may be claimed by two flags in the registry: -d was listed
// for both --direct and --data, so --list-flags lied about the parser.
func TestNoDuplicateShortFlags(t *testing.T) {
	seen := map[string]string{}
	for _, f := range flagTable {
		if f.short == "" {
			continue
		}
		if prev, dup := seen[f.short]; dup {
			t.Errorf("short -%s claimed by both --%s and --%s", f.short, prev, f.name)
		}
		seen[f.short] = f.name
	}
}
