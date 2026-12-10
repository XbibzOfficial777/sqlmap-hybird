package enum

import (
	"strings"
	"testing"
)

// The columns query must be keyed on the TABLE, not on the schema. It used to
// carry a single placeholder that received the table name, so a dump asked for
// "the columns of any table in this schema" and happily read the shape of a
// different table — the wrong-table dump that looks perfectly valid.
func TestColumnsQueryNamesBothTableAndSchema(t *testing.T) {
	for _, dbms := range []string{"MySQL", "PostgreSQL", "MSSQL", "Oracle", "SQLite"} {
		q := query("columns", dbms, "shop", "users")
		if q == "" {
			t.Fatalf("%s: empty columns query", dbms)
		}
		if !strings.Contains(q, "users") {
			t.Errorf("%s: columns query does not name the table: %s", dbms, q)
		}
		if strings.Contains(q, "shop") && !strings.Contains(q, "users") {
			t.Errorf("%s: schema leaked into the table slot: %s", dbms, q)
		}
		if strings.Contains(q, "%!") || strings.Contains(q, "%s") {
			t.Errorf("%s: unsubstituted placeholder left in %q", dbms, q)
		}
	}
}

// The kernel is keyed on canonical dialect names; the display label detection
// reports ("MySQL/MariaDB") is not one of them. Passing the label made every
// lookup fall through to the local table, so the two paths could disagree.
func TestQueryUsesCanonicalDialectName(t *testing.T) {
	for _, label := range []string{"MySQL/MariaDB", "MySQL", "MariaDB", "mysql"} {
		q := query("tables", label, "shop", "")
		if !strings.Contains(q, "information_schema") {
			t.Errorf("%s: unexpected tables query: %s", label, q)
		}
	}
	if got, want := query("columns", "MySQL/MariaDB", "shop", "users"), query("columns", "mysql", "shop", "users"); got != want {
		t.Errorf("display label and canonical name build different SQL:\n %s\n %s", got, want)
	}
}

// An unknown DBMS must never be answered with MySQL SQL.
func TestUnknownDBMSHasNoQuery(t *testing.T) {
	if q := query("tables", "not-a-dbms", "x", ""); q != "" {
		t.Errorf("unknown DBMS produced MySQL-shaped SQL: %q", q)
	}
}
