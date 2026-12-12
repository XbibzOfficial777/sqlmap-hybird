package shell

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/detect"
	"github.com/xqlmap/xqlmap/internal/httpx"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/target"
)

// The fake target answers the shell's oracle payload and — importantly — renders
// true and false into pages of *identical length*, which is the case that broke
// a length-based comparison.
var reOracle = regexp.MustCompile(`ASCII\(SUBSTRING\(\(\(SELECT '(.*?)'\)\),(\d+),1\)\) (<=|>|=) (\d+)`)

func oracleHandler(t *testing.T) http.Handler {
	t.Helper()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		if strings.Contains(id, "AND (1=1)") {
			fmt.Fprintf(w, "<html><body><p>yes</p></body></html>")
			return
		}
		if strings.Contains(id, "AND (1=2)") {
			fmt.Fprintf(w, "<html><body><p>nop</p></body></html>")
			return
		}
		m := reOracle.FindStringSubmatch(id)
		if m == nil {
			fmt.Fprint(w, "<html><body><ul><li>Widget</li></ul></body></html>")
			return
		}
		lit, pos, op, code := m[1], atoi(m[2]), m[3], atoi(m[4])
		charCode := 0
		if pos >= 1 && pos <= len(lit) {
			charCode = int(lit[pos-1])
		}
		var okChar bool
		switch op {
		case "<=":
			okChar = charCode <= code
		case ">":
			okChar = charCode > code
		case "=":
			okChar = charCode == code
		}
		// both answers are 17 bytes long: length carries no information
		if okChar {
			fmt.Fprintf(w, "<html><body><p>yes</p></body></html>")
		} else {
			fmt.Fprintf(w, "<html><body><p>nop</p></body></html>")
		}
	})
}

func atoi(s string) int {
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return n
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func newTestShell(t *testing.T, srv *httptest.Server) *Shell {
	t.Helper()
	o := cli.Defaults()
	h, err := httpx.New(o)
	if err != nil {
		t.Fatalf("httpx: %v", err)
	}
	tg, err := target.Parse(srv.URL+"/product?id=1", "GET", "", "", "", "")
	if err != nil {
		t.Fatalf("target: %v", err)
	}
	sh, err := New(logx.New(logx.Silent, false, 0), h, o, tg,
		detect.Finding{Param: "id", Location: "GET", DBMS: "mysql"}, nil)
	if err != nil {
		t.Fatalf("shell: %v", err)
	}
	return sh
}

func TestQueryExtractsLiteralWhenTrueAndFalseHaveEqualLength(t *testing.T) {
	srv := httptest.NewServer(oracleHandler(t))
	defer srv.Close()
	sh := newTestShell(t, srv)

	for _, want := range []string{"abc", "xyz", "ABC"} {
		got, err := sh.Query(context.Background(), "SELECT '"+want+"'")
		if err != nil {
			t.Fatalf("%s: %v", want, err)
		}
		if got != want {
			t.Fatalf("extracted %q, want %q", got, want)
		}
	}
}

func TestQueryRejectsWritingStatements(t *testing.T) {
	srv := httptest.NewServer(oracleHandler(t))
	defer srv.Close()
	sh := newTestShell(t, srv)

	for _, q := range []string{
		"DROP TABLE users",
		"UPDATE users SET admin=1",
		"SELECT * FROM users INTO OUTFILE '/tmp/x'",
		"DELETE FROM users",
		"EXEC xp_cmdshell 'whoami'",
	} {
		if _, err := sh.Query(context.Background(), q); err == nil {
			t.Fatalf("%q was accepted; the shell must stay read-only", q)
		}
	}
}

func TestQueryFailsLoudlyWithoutOracle(t *testing.T) {
	// a target that answers every request identically cannot be extracted from
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>static</body></html>")
	}))
	defer srv.Close()
	sh := newTestShell(t, srv)

	_, err := sh.Query(context.Background(), "SELECT 'abc'")
	if err == nil || !strings.Contains(err.Error(), "boolean") {
		t.Fatalf("expected a boolean-oracle error, got %v", err)
	}
}

func TestSimilarityPrefersContentOverLength(t *testing.T) {
	a := &httpx.Response{Body: []byte("<p>yes</p>"), Len: 10}
	b := &httpx.Response{Body: []byte("<p>nop</p>"), Len: 10}
	sameA := &httpx.Response{Body: []byte("<p>yes</p>"), Len: 10}
	if similarity(sameA, a) <= similarity(sameA, b) {
		t.Fatal("identical bodies must score higher than different ones of equal length")
	}
}

func TestLooksLikeSelectIsAnAllowList(t *testing.T) {
	for _, q := range []string{"SELECT 1", "select * from t", "WITH x AS (SELECT 1) SELECT * FROM x", "SHOW TABLES"} {
		if !looksLikeSelect(q) {
			t.Fatalf("%q should be allowed", q)
		}
	}
	for _, q := range []string{"INSERT INTO t VALUES(1)", "DROP TABLE t", "PRAGMA x", "SELECT 1; DROP TABLE t"} {
		if looksLikeSelect(q) {
			t.Fatalf("%q should be rejected", q)
		}
	}
}
