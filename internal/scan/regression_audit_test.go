//go:build integration

package scan_test

import (
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

// Regression tests for the v3.2.2 audit findings. Each one reproduces a reported
// repro on the bundled test target, so a regression breaks the build instead of
// shipping a false positive or a silently-skipped target.

// R1/F-01: a parameter that reflects our input must never be reported as UNION.
// The test target's /clean endpoint answers identically to anything.
func TestAuditR1ReflectionIsNotUnion(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/clean?id=1", func(o *cli.Options) {
		o.Technique = "U"
		o.Level = 2
	})
	for _, f := range rep.Findings {
		if f.Technique == "UNION query" {
			t.Fatalf("false positive: /clean reported as UNION: %+v", f)
		}
	}
}

// R3/F-06: a target whose own baseline is a 5xx is inconclusive, and a clean
// verdict plus exit 0 would be a lie.
func TestAuditR3BrokenBaselineIsInconclusive(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/broken?id=1", func(o *cli.Options) { o.Level = 1 })
	if len(rep.Findings) != 0 {
		t.Fatalf("findings on a 500 baseline: %+v", rep.Findings)
	}
	if len(rep.Inconclusive) != 1 {
		t.Fatalf("inconclusive = %+v, want exactly one entry", rep.Inconclusive)
	}
	if !strings.Contains(rep.Inconclusive[0].Reason, "500") {
		t.Errorf("reason should name the status: %q", rep.Inconclusive[0].Reason)
	}
}

// R4/F-04: a run that tested only one technique must not let a later run with a
// wider technique set skip the target as "already tested".
func TestAuditR4NarrowerRunDoesNotBlockWiderRun(t *testing.T) {
	base := startTarget(t)
	dir := t.TempDir()
	sess := dir + "/session.json"
	runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "B"
		o.SessionFile = sess
	})
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "E"
		o.SessionFile = sess
	})
	requireFinding(t, rep, "error-based")
}

// R5/F-05: a finding discovered on one target must never be restored into
// another target's result.
func TestAuditR5FindingsAreIsolatedPerTarget(t *testing.T) {
	base := startTarget(t)
	dir := t.TempDir()
	sess := dir + "/session.json"
	runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "E"
		o.SessionFile = sess
	})
	rep := runScan(t, base+"/clean?id=1", func(o *cli.Options) {
		o.Technique = "E"
		o.SessionFile = sess
	})
	if len(rep.Findings) != 0 {
		t.Fatalf("finding leaked across targets: %+v", rep.Findings)
	}
}
