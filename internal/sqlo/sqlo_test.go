package sqlo

import (
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestSplitStatementsHonoursLiteralsAndComments(t *testing.T) {
	sql := `SELECT 'a;b'; -- a comment; with a semicolon
/* block; comment */
SELECT 2;`
	got := splitStatements(sql)
	if len(got) != 2 {
		t.Fatalf("expected 2 statements, got %d: %q", len(got), got)
	}
	if !strings.Contains(got[0], "'a;b'") {
		t.Errorf("literal with a semicolon was split: %q", got[0])
	}
	if got[1] != "SELECT 2" {
		t.Errorf("second statement = %q", got[1])
	}
}

func TestReadExprPerDialect(t *testing.T) {
	cases := []struct{ dbms, want string }{
		{"mysql", "LOAD_FILE"},
		{"mariadb", "LOAD_FILE"},
		{"postgresql", "pg_read_file"},
	}
	for _, c := range cases {
		got, err := readExpr(c.dbms, "/etc/passwd", 1, 4096)
		if err != nil {
			t.Fatalf("%s: %v", c.dbms, err)
		}
		if !strings.Contains(got, c.want) {
			t.Errorf("%s: %q does not use %s", c.dbms, got, c.want)
		}
		if !strings.Contains(got, "'/etc/passwd'") {
			t.Errorf("%s: path is not quoted as a literal: %q", c.dbms, got)
		}
	}
	// dialects without a documented primitive must say so, not invent one
	if _, err := readExpr("mssql", "/etc/passwd", 1, 10); err == nil {
		t.Error("mssql read should report the missing primitive")
	}
}

func TestWriteStmtEscapesAPathWithAQuote(t *testing.T) {
	got, err := writeStmt("mysql", []byte("x"), "/tmp/it's.sh")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, `'/tmp/it''s.sh'`) {
		t.Errorf("single quote in the path was not doubled: %q", got)
	}
	if !strings.Contains(got, "INTO DUMPFILE") {
		t.Errorf("not a dumpfile statement: %q", got)
	}
}

func TestWriteFileGateNeedsAcknowledgement(t *testing.T) {
	o := cli.Defaults()
	o.URL = "http://127.0.0.1/x"
	o.Batch = true
	o.Raw["file-write"] = "local.sh"
	o.Raw["file-dest"] = "/tmp/remote.sh"
	r := &Runner{Opts: o}
	if err := r.validate(); err == nil {
		t.Fatal("writing to the host must require --i-am-authorized in batch mode")
	}
	o.Authorized = true
	if err := r.validate(); err != nil {
		t.Fatalf("acknowledged write should pass validation: %v", err)
	}
	o.Raw["file-dest"] = ""
	if err := r.validate(); err == nil {
		t.Fatal("--file-write without --file-dest must be rejected")
	}
}

func TestMetadataQueriesCoverTheCoreDialects(t *testing.T) {
	for _, dbms := range []string{"mysql", "postgresql", "mssql", "oracle"} {
		for name, fn := range map[string]func(string) string{
			"banner": bannerQuery, "current-user": currentUserQuery, "current-db": currentDBQuery,
			"hostname": hostnameQuery, "is-dba": isDBAQuery, "users": usersQuery,
			"passwords": passwordsQuery, "privileges": privilegesQuery, "roles": rolesQuery,
		} {
			if fn(dbms) == "" {
				t.Errorf("%s: no %s query", dbms, name)
			}
		}
	}
	if bannerQuery("unknown-db") != "" {
		t.Error("an unknown dialect must return an empty query, not a guess")
	}
}
