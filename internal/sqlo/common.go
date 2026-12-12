package sqlo

import (
	"context"
	"fmt"
	"strings"

	"github.com/xqlmap/xqlmap/internal/enum"
)

// CommonProbe implements --common-tables/--common-columns/--common-files: when
// information_schema is out of reach (a low-privilege account), the names an
// application almost always uses are asked about directly.
//
// Each name is a real query. A name the query answers without error and without an
// empty result is reported as existing; anything else is just not mentioned, so a
// run stays quiet about the hundreds of guesses that were wrong.
func (r *Runner) CommonProbe(ctx context.Context) error {
	if r.asked("common-tables") {
		found := r.probeTables(ctx)
		if len(found) == 0 {
			r.Out("[INFO] --common-tables: none of the usual names answered\n")
		} else {
			r.Out("[INFO] --common-tables: %s\n", strings.Join(found, ", "))
		}
	}
	if r.asked("common-columns") {
		found := r.probeColumns(ctx)
		if len(found) == 0 {
			r.Out("[INFO] --common-columns: none of the usual names answered\n")
		} else {
			r.Out("[INFO] --common-columns: %s\n", strings.Join(found, ", "))
		}
	}
	if r.asked("common-files") {
		found := r.probeFiles(ctx)
		if len(found) == 0 {
			r.Out("[INFO] --common-files: none of the usual paths were readable\n")
		} else {
			r.Out("[INFO] --common-files: %s\n", strings.Join(found, ", "))
		}
	}
	return nil
}

// QueryFunc is the statement channel. It defaults to the console shell and is
// swappable so the probe logic can be exercised without a live target.
type QueryFunc func(ctx context.Context, query string) (string, error)

// query runs one statement through QueryFn when set, else through the shell.
func (r *Runner) query(ctx context.Context, q string) (string, error) {
	if r.QueryFn != nil {
		return r.QueryFn(ctx, q)
	}
	if r.Shell == nil {
		return "", fmt.Errorf("no shell channel bound")
	}
	return r.Shell.Query(ctx, q)
}

func (r *Runner) asked(flag string) bool {
	v, ok := r.Opts.Raw[flag]
	return ok && v != "" && v != "false" && v != "0"
}

// countQuery builds a query that answers a number when the object exists and an
// error when it does not.
func countQuery(dbms, table string) []string {
	switch dbms {
	case "mysql", "mariadb":
		return []string{fmt.Sprintf("SELECT COUNT(*) FROM %s", table)}
	case "postgresql":
		return []string{fmt.Sprintf("SELECT COUNT(*) FROM %s", table)}
	case "mssql":
		return []string{fmt.Sprintf("SELECT COUNT(*) FROM %s", table)}
	case "oracle":
		return []string{fmt.Sprintf("SELECT COUNT(*) FROM %s", table)}
	}
	return []string{fmt.Sprintf("SELECT COUNT(*) FROM %s", table)}
}

func (r *Runner) probeTables(ctx context.Context) []string {
	var found []string
	for _, t := range enum.CommonTables() {
		for _, q := range countQuery(r.DBMS, t) {
			if out, err := r.query(ctx, q); err == nil && strings.TrimSpace(out) != "" {
				found = append(found, t)
				break
			}
		}
	}
	return found
}

func (r *Runner) probeColumns(ctx context.Context) []string {
	var found []string
	table := r.Opts.Raw["table"]
	if table == "" {
		table = "users"
	}
	for _, c := range enum.CommonColumns() {
		q := fmt.Sprintf("SELECT COUNT(%s) FROM %s", enum.QuoteIdent(r.DBMS, c), enum.QuoteIdent(r.DBMS, table))
		if _, err := r.query(ctx, q); err == nil {
			found = append(found, c)
		}
	}
	return found
}

func (r *Runner) probeFiles(ctx context.Context) []string {
	var found []string
	for _, path := range enum.CommonFiles() {
		// ReadFile is the same primitive --file-read uses, so a dialect that cannot
		// read files simply contributes nothing instead of faking a hit.
		if data, err := r.ReadFile(ctx, path); err == nil && len(data) > 0 {
			found = append(found, path)
		}
	}
	return found
}
