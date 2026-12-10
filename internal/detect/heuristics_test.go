package detect

import (
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestHeuristicFlags(t *testing.T) {
	o, _ := cli.Parse([]string{"-u", "http://127.0.0.1/x", "--smart"})
	h := BuildHeuristics(o)
	if !h.Smart || !h.AllowsNarrowing() {
		t.Fatalf("--smart should allow narrowing: %+v", h)
	}
	if h.FingerprintDepth() != 1 {
		t.Errorf("default fingerprint depth = %d", h.FingerprintDepth())
	}

	o, _ = cli.Parse([]string{"-u", "http://127.0.0.1/x", "--smart", "--skip-heuristics"})
	if BuildHeuristics(o).AllowsNarrowing() {
		t.Fatal("--skip-heuristics must override --smart")
	}

	o, _ = cli.Parse([]string{"-u", "http://127.0.0.1/x", "--extensive-fp"})
	if BuildHeuristics(o).FingerprintDepth() < 10 {
		t.Error("--extensive-fp must ask more probes")
	}
}

func TestErrorSnippetFindsTheUsefulPart(t *testing.T) {
	body := `<html><body><h1>Error</h1><p>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version</p></body></html>`
	got := ErrorSnippet(body)
	if got == "" || !containsFold(got, "sql syntax") {
		t.Fatalf("snippet = %q", got)
	}
	if ErrorSnippet("<html>all good</html>") != "" {
		t.Error("a clean page has no snippet")
	}
}

func containsFold(s, sub string) bool {
	return len(s) >= len(sub) && (func() bool {
		for i := 0; i+len(sub) <= len(s); i++ {
			if equalFold(s[i:i+len(sub)], sub) {
				return true
			}
		}
		return false
	})()
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
