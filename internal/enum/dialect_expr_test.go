package enum

import (
	"strings"
	"testing"
)

// The SQLite bug in one assertion: no MySQL-only construct may reach a SQLite
// oracle, because a syntax error there answers "false" forever and silently
// yields an empty dump.
func TestSQLiteNeverGetsMySQLSyntax(t *testing.T) {
	got := SubstringByte("SQLite", "SELECT name FROM sqlite_master", 3, "<=", 100)
	for _, forbidden := range []string{"ASCII(", "SUBSTRING(", "group_concat", "SEPARATOR"} {
		if strings.Contains(got, forbidden) {
			t.Errorf("SQLite oracle contains MySQL-only %q: %s", forbidden, got)
		}
	}
	if !strings.Contains(got, "unicode(substr(") {
		t.Errorf("expected SQLite's own substring primitive, got %s", got)
	}

	concat := ConcatExpr("SQLite", "id", "name")
	if strings.Contains(concat, "0x7e") {
		t.Errorf("SQLite concat must use ||'~'||, got %s", concat)
	}
	if !strings.Contains(concat, "||'~'||") || !strings.Contains(concat, "COALESCE") {
		t.Errorf("concat = %s", concat)
	}
}

func TestDialectPrimitivesMatchDialect(t *testing.T) {
	cases := []struct {
		dbms, wantSub, wantCat string
	}{
		{"mysql", "ASCII(SUBSTRING(", "CONCAT("},
		{"MariaDB", "ASCII(SUBSTRING(", "CONCAT("},
		{"PostgreSQL", "ASCII(SUBSTRING((SELECT 1)::text", "||'~'||"},
		{"Microsoft SQL Server", "ASCII(SUBSTRING(", "+'~'+"},
		{"Oracle", "ASCII(SUBSTR(", "||'~'||"},
		{"sqlite3", "unicode(substr(", "||'~'||"},
	}
	for _, c := range cases {
		if got := SubstringByte(c.dbms, "SELECT 1", 2, "<=", 65); !strings.Contains(got, c.wantSub) {
			t.Errorf("%s: substring = %s, want %q", c.dbms, got, c.wantSub)
		}
		if got := ConcatExpr(c.dbms, "a", "b"); !strings.Contains(got, c.wantCat) {
			t.Errorf("%s: concat = %s, want %q", c.dbms, got, c.wantCat)
		}
	}
}

func TestAliasesCollapseToOneDialect(t *testing.T) {
	for in, want := range map[string]string{
		"mysql 8.0.36": "mysql", "MariaDB 10.11": "mysql", "PostgreSQL 16": "postgresql",
		"Microsoft SQL Server 2019": "mssql", "Oracle Database 19c": "oracle", "SQLite": "sqlite",
	} {
		if got := canonicalDialect(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestUnknownDBMSIsAnError(t *testing.T) {
	if DialectProblem("MySQL") != nil || DialectProblem("SQLite") != nil {
		t.Error("known dialects must pass")
	}
	if DialectProblem("some-new-db") == nil {
		t.Error("an unknown DBMS must be reported, not silently treated as MySQL")
	}
}

func TestWindowAndQualifier(t *testing.T) {
	if got := qualify("SQLite", "main", "users"); got != "\"users\"" {
		t.Errorf("SQLite has no schema qualifier: %s", got)
	}
	if got := qualify("MySQL", "shop", "users"); got != "`shop`.`users`" {
		t.Errorf("MySQL qualify = %s", got)
	}
	if got := limitClause("MSSQL", 5); !strings.Contains(got, "OFFSET 5 ROWS FETCH NEXT 1 ROWS ONLY") {
		t.Errorf("mssql window = %s", got)
	}
	if got := limitClause("SQLite", 5); got != " ORDER BY 1 LIMIT 1 OFFSET 5" {
		t.Errorf("sqlite window = %s", got)
	}
}

func TestPickColumns(t *testing.T) {
	got, err := pickColumns([]string{"id", "username", "email"}, []string{"username", "id"})
	if err != nil || len(got) != 2 || got[0] != "username" {
		t.Fatalf("got %v %v", got, err)
	}
	if _, err := pickColumns([]string{"id"}, []string{"nope"}); err == nil {
		t.Fatal("an unknown column must be an error")
	} else if !strings.Contains(err.Error(), "table has id") {
		t.Errorf("error should list what exists: %v", err)
	}
}

func TestBlindTemplateKeepsPlaceholders(t *testing.T) {
	got := SubstringByteTemplate("SQLite", "SELECT 1")
	for _, ph := range []string{"{i}", "{op}", "{ch}"} {
		if !strings.Contains(got, ph) {
			t.Errorf("missing placeholder %s in %s", ph, got)
		}
	}
}
