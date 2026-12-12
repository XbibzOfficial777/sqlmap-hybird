package sqlo

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

// a fake channel: only `users` and `id` exist, and /etc/passwd is readable.
func fakeChannel(t *testing.T) QueryFunc {
	t.Helper()
	return func(_ context.Context, q string) (string, error) {
		switch {
		case strings.Contains(q, "FROM users") || strings.Contains(q, "users("):
			return "3", nil
		case strings.HasPrefix(q, "SELECT COUNT(`id`)"):
			return "3", nil
		case strings.Contains(q, "FROM orders"):
			return "", errors.New("1146: table doesn't exist")
		}
		return "", errors.New("unknown")
	}
}

func TestCommonTablesOnlyReportsWhatAnswered(t *testing.T) {
	o, _ := cli.Parse([]string{"-u", "http://127.0.0.1/x", "--common-tables"})
	var got []string
	r := &Runner{Opts: o, DBMS: "mysql", QueryFn: fakeChannel(t),
		Out: func(f string, a ...any) { got = append(got, strings.TrimSpace(sprintf(f, a...))) }}
	if err := r.CommonProbe(context.Background()); err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(got, "\n")
	if !strings.Contains(joined, "users") {
		t.Fatalf("users exists but was not reported: %q", joined)
	}
	if strings.Contains(joined, "orders") {
		t.Errorf("a table that errored must not be reported: %q", joined)
	}
}

func TestCommonColumnsAndFiles(t *testing.T) {
	o, _ := cli.Parse([]string{"-u", "http://127.0.0.1/x", "--common-columns", "--table", "users"})
	var out strings.Builder
	r := &Runner{Opts: o, DBMS: "mysql", QueryFn: fakeChannel(t),
		Out: func(f string, a ...any) { out.WriteString(sprintf(f, a...)) }}
	if err := r.CommonProbe(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "id") {
		t.Errorf("column id exists: %q", out.String())
	}

	// Nothing asked → nothing runs.
	plain, _ := cli.Parse([]string{"-u", "http://127.0.0.1/x"})
	r2 := &Runner{Opts: plain, QueryFn: func(context.Context, string) (string, error) {
		t.Error("no probe was requested")
		return "", nil
	}}
	if err := r2.CommonProbe(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestHashingNoteWhenDisabled(t *testing.T) {
	o, _ := cli.Parse([]string{"-u", "http://127.0.0.1/x", "--disable-hashing"})
	var out strings.Builder
	r := &Runner{Opts: o, Out: func(f string, a ...any) { out.WriteString(sprintf(f, a...)) }}
	r.reportHashes("root:*81F5E21E35407D884A6CD4A731AEBFB6AF209E1B")
	s := out.String()
	if !strings.Contains(s, "mysql41") || !strings.Contains(s, "--disable-hashing") {
		t.Fatalf("report = %q", s)
	}
}
