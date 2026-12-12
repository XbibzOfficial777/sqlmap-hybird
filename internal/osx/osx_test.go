package osx

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/detect"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/target"
)

func quiet() *logx.Logger { return logx.New(logx.Silent, false, 0) }

func opts(apply func(*cli.Options)) *cli.Options {
	o := cli.Defaults()
	o.OSCmd = "id"
	o.Authorized = true
	if apply != nil {
		apply(o)
	}
	return o
}

func newEngine(t *testing.T, o *cli.Options) *Engine {
	t.Helper()
	tg, err := target.Parse("http://127.0.0.1:9/x?id=1", "GET", "", "", "", "")
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	e, err := New(quiet(), o, tg, detect.Finding{Param: "id", Location: "GET", DBMS: "mysql"}, nil)
	if err != nil {
		t.Fatalf("engine: %v", err)
	}
	return e
}

func TestNewRefusesWithoutRequest(t *testing.T) {
	o := opts(func(o *cli.Options) { o.OSCmd = ""; o.OSShell = false })
	if _, err := New(quiet(), o, nil, detect.Finding{}, nil); err == nil {
		t.Fatal("engine built without --os-cmd/--os-shell")
	}
}

func TestNewRefusesWithoutAcknowledgement(t *testing.T) {
	o := opts(func(o *cli.Options) { o.Authorized = false })
	_, err := New(quiet(), o, nil, detect.Finding{}, nil)
	if err == nil || !strings.Contains(err.Error(), "authoris") {
		t.Fatalf("expected an authorisation error, got %v", err)
	}
}

func TestPlanIsEmptyWhenUnauthorised(t *testing.T) {
	e := newEngine(t, opts(nil))
	e.Opts.Authorized = false
	plan, _, err := e.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if len(plan.Steps) != 0 {
		t.Fatalf("unauthorised plan carried %d steps", len(plan.Steps))
	}
}

func TestBlindTransportNarrowsAwayWrites(t *testing.T) {
	e := newEngine(t, opts(nil))
	e.Transport = "blind"
	plan, render, err := e.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if NeedsWrites(plan) {
		t.Fatalf("narrowed plan still needs writes:\n%s", render)
	}
	if !strings.Contains(render, "expression-only channel") {
		t.Fatal("the narrowed plan must say why it is narrower")
	}
}

func TestStackedTransportKeepsTheUDFSteps(t *testing.T) {
	e := newEngine(t, opts(nil))
	e.Transport = "stacked"
	plan, _, err := e.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if !NeedsWrites(plan) {
		t.Fatal("a stacked plan should still register the UDF")
	}
	if plan.Readback == nil {
		t.Fatal("a stacked plan needs readback markers")
	}
}

// fakeRunner records statements and can be told to fail on a given substring.
type fakeRunner struct {
	seen  []string
	fail  string
	calls map[string]int
}

func (f *fakeRunner) run(_ context.Context, stmt string) (string, error) {
	f.seen = append(f.seen, stmt)
	if f.calls == nil {
		f.calls = map[string]int{}
	}
	f.calls[stmt]++
	if f.fail != "" && strings.Contains(stmt, f.fail) {
		return "", errors.New("boom")
	}
	return "ok", nil
}

func TestCleanupRunsInReverseAndSurvivesFailures(t *testing.T) {
	f := &fakeRunner{fail: "DROP FUNCTION IF EXISTS sys_exec"}
	e := newEngine(t, opts(nil))
	e.Transport = "stacked"
	e.Run = f.run
	plan, _, err := e.Plan()
	if err != nil {
		t.Fatal(err)
	}
	applied, _ := e.Apply(context.Background(), plan)
	errs := e.Cleanup(context.Background(), applied)

	if len(errs) != 1 {
		t.Fatalf("expected exactly one undo failure, got %d: %v", len(errs), errs)
	}
	// even though sys_exec could not be dropped, sys_eval was, and the plugin
	// undo after it was still attempted
	joined := strings.Join(f.seen, "\n")
	if !strings.Contains(joined, "DROP FUNCTION IF EXISTS sys_eval") {
		t.Error("cleanup stopped before undoing sys_eval")
	}
	if strings.Count(joined, "DROP") < 2 {
		t.Error("cleanup did not attempt every undo step")
	}
}

func TestApplyStopsAtFirstFailingNonProbeStep(t *testing.T) {
	f := &fakeRunner{fail: "CREATE FUNCTION sys_exec"}
	e := newEngine(t, opts(nil))
	e.Transport = "stacked"
	e.Run = f.run
	plan, _, _ := e.Plan()
	applied, err := e.Apply(context.Background(), plan)
	if err == nil {
		t.Fatal("expected the apply to fail")
	}
	// A client-side failure does not prove the CREATE did not run
	// server-side, so its undo must be queued for cleanup.
	queued := false
	for _, st := range applied {
		if strings.Contains(st.SQL, "sys_exec") && st.Undo != nil {
			queued = true
		}
	}
	if !queued {
		t.Fatal("failed step with an undo was not queued for cleanup")
	}
}

func TestProbeFailuresAreNotFatal(t *testing.T) {
	f := &fakeRunner{fail: "SELECT sys_eval('id')"} // the capability probe
	e := newEngine(t, opts(nil))
	e.Transport = "stacked"
	e.Run = f.run
	plan, _, _ := e.Plan()
	if _, err := e.Apply(context.Background(), plan); err != nil {
		t.Fatalf("a failing probe must not abort the plan: %v", err)
	}
}

func TestCommandUsesTheExecTemplateAndEscapesQuotes(t *testing.T) {
	var got string
	e := newEngine(t, opts(nil))
	e.Transport = "stacked"
	plan, _, _ := e.Plan()
	e.Run = func(_ context.Context, stmt string) (string, error) { got = stmt; return "", nil }
	if _, err := e.Command(context.Background(), plan, "echo it's"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "sys_eval(") {
		t.Fatalf("command did not go through the template: %q", got)
	}
	if strings.Contains(got, "it's'") || !strings.Contains(got, "it''s") {
		t.Fatalf("single quote was not escaped: %q", got)
	}
}

func TestUnsupportedDialectFailsApplyNotSilently(t *testing.T) {
	e := newEngine(t, opts(func(o *cli.Options) { o.DBMS = "sqlite" }))
	e.Transport = "stacked"
	plan, _, err := e.Plan()
	if err != nil {
		t.Fatal(err)
	}
	if plan.Unsupported == nil {
		t.Fatal("sqlite should report no primitive")
	}
	if _, err := e.Apply(context.Background(), plan); err == nil {
		t.Fatal("applying an unsupported plan must error")
	}
}

func TestNeedsWritesClassification(t *testing.T) {
	var probe *kernel.OsPlan
	cases := []struct {
		sql  string
		want bool
	}{
		{"SELECT sys_eval('id')", false},
		{"SELECT @@plugin_dir", false},
		{"CREATE FUNCTION sys_exec RETURNS INT SONAME 'x.so'", true},
		{"SELECT 0x41 INTO DUMPFILE '/tmp/a'", true},
		{"EXEC sp_configure 'xp_cmdshell', 1", true},
	}
	for _, c := range cases {
		undo := "SELECT 1"
		p := &kernel.OsPlan{Steps: []kernel.OsStep{{SQL: c.sql, Undo: &undo}}}
		if got := NeedsWrites(p); got != c.want {
			t.Errorf("NeedsWrites(%q) = %v, want %v", c.sql, got, c.want)
		}
	}
	if NeedsWrites(probe) {
		t.Error("a nil plan needs no writes")
	}
}

func TestApplyNilPlanDoesNotPanic(t *testing.T) {
	e := newEngine(t, opts(nil))
	if _, err := e.Apply(context.Background(), nil); err == nil {
		t.Fatal("nil plan must error, not panic or succeed")
	}
}

func TestSelectTransportForUsesProvenTechnique(t *testing.T) {
	if tr, canWrite := SelectTransportFor("boolean-based blind"); tr != "blind" || canWrite {
		t.Fatalf("boolean finding -> %s/%v, want blind/false", tr, canWrite)
	}
	if tr, canWrite := SelectTransportFor("stacked queries"); tr != "stacked" || !canWrite {
		t.Fatalf("stacked finding -> %s/%v, want stacked/true", tr, canWrite)
	}
}
