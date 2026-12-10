package enum

import (
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestSplitCleanTrimsAndDropsEmpties(t *testing.T) {
	got := splitClean(" app ~ users ~  ~orders ")
	want := []string{"app", "users", "orders"}
	if len(got) != len(want) {
		t.Fatalf("got %v", got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v", got)
		}
	}
}

func TestSplitStatementsLooseKeepsText(t *testing.T) {
	in := "CREATE TABLE a (id int); CREATE TABLE b (id int)"
	got := splitStatementsLoose(in)
	if len(got) != 2 || !strings.HasPrefix(got[1], "CREATE TABLE b") {
		t.Fatalf("got %v", got)
	}
}

func TestRawTruthy(t *testing.T) {
	for _, v := range []string{"true", "1", "yes", "on"} {
		if !rawTruthy(v) {
			t.Errorf("%q should be true", v)
		}
	}
	for _, v := range []string{"", "0", "false", "no", "off"} {
		if rawTruthy(v) {
			t.Errorf("%q should be false", v)
		}
	}
}

func TestSearchTokensSplitsEveryWay(t *testing.T) {
	got := searchTokens("pass,name; token")
	if len(got) != 3 || got[0] != "pass" || got[2] != "token" {
		t.Fatalf("got %v", got)
	}
}

// The only thing worth asserting about a LIKE helper is that it cannot break out
// of the literal.
func TestSearchLikeQuotesThePattern(t *testing.T) {
	if got := searchLike("a' OR 1=1--"); strings.Contains(got, "OR 1=1--") && !strings.Contains(got, "''") {
		t.Fatalf("unescaped pattern: %q", got)
	}
}

func TestDialectHasAQueryForEveryGoal(t *testing.T) {
	for _, dbms := range []string{"MySQL", "PostgreSQL", "Microsoft SQL Server", "Oracle", "SQLite"} {
		d := dialectFor(dbms)
		if d.current == "" || d.databases == "" || d.tables == "" || d.columns == "" {
			t.Errorf("%s: incomplete dialect %+v", dbms, d)
		}
	}
}

func TestQueryFallsBackToTheDialect(t *testing.T) {
	if q := query("databases", "MySQL", "app", ""); q == "" {
		t.Error("no databases query for MySQL")
	}
	if q := query("nonsense", "MySQL", "app", ""); q != "" {
		t.Errorf("an unknown goal must return no query, got %q", q)
	}
}

// --dump-where and --limit-start/stop must change the statement the enumerator
// would send, not just be parsed.
func TestDumpWindowShapesTheQuery(t *testing.T) {
	o := cli.Defaults()
	o.Raw["dump-where"] = "id > 10"
	o.Raw["limit-start"] = "5"
	o.Raw["limit-stop"] = "7"
	e := &Enumerator{Opts: o}
	q := e.dumpQueryForTest("users", []string{"id", "login"}, "app")
	for _, want := range []string{"WHERE id > 10", "OFFSET 4", "LIMIT 1"} {
		if !strings.Contains(q, want) {
			t.Errorf("query %q is missing %q", q, want)
		}
	}
}
