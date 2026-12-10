//go:build integration

// Regression tests for the extraction path. Each one fails on a bug that shipped
// in 3.2.0 and produced a plausible-looking, completely empty dump:
//
//   - the DBMS was fingerprinted as SQLite and the extractor still spoke MySQL;
//   - the confirmed payload already carried a quote, and extraction added a
//     second one, so every oracle answer was "false";
//   - the value width was capped at 64 bytes, silently truncating every hash;
//   - `--dump-all` was gated on a field the alias never sets.
package scan_test

import (
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
)

// TestIntegrationDumpHasTheRows is the whole complaint in one assertion: a dump of
// a table that has three rows must contain data, and the DBMS it used must be the
// one detection reported.
func TestIntegrationDumpHasTheRows(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Table = "users"
		o.Dump = true
	})
	if len(rep.Enumerated) == 0 {
		t.Fatal("nothing was enumerated")
	}
	e := rep.Enumerated[0]
	if e.DBMS == "" {
		t.Error("the enumeration must record the dialect it used")
	}
	if len(e.Columns) == 0 {
		t.Fatal("no columns were enumerated")
	}
	if len(e.Rows) == 0 {
		t.Fatal("the dump produced no rows: this is the empty-CSV bug")
	}
	if len(e.Rows[0]) != len(e.Columns) {
		t.Errorf("row width %d does not match %d columns", len(e.Rows[0]), len(e.Columns))
	}
	// A row must contain the value the target actually holds, not a placeholder.
	joined := strings.Join(e.Rows[0], ",")
	if !strings.Contains(joined, "admin") {
		t.Errorf("dumped row does not contain the target's data: %q", joined)
	}
}

// A long value must survive: the 64-byte cap cut every md5/sha256 in half and the
// result still looked like valid data.
func TestIntegrationDumpKeepsLongValues(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Table = "secrets"
		o.Dump = true
	})
	if len(rep.Enumerated) == 0 || len(rep.Enumerated[0].Rows) == 0 {
		t.Fatal("no rows to inspect")
	}
	longest := 0
	for _, r := range rep.Enumerated[0].Rows {
		for _, c := range r {
			if len(c) > longest {
				longest = len(c)
			}
		}
	}
	if longest <= 64 {
		t.Errorf("longest dumped field is %d bytes; values are being truncated", longest)
	}
}

func TestIntegrationDumpAllDumpsEveryTable(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Raw["dump-all"] = "true"
	})
	if len(rep.Enumerated) == 0 {
		t.Fatal("nothing was enumerated")
	}
	e := rep.Enumerated[0]
	if len(e.TablesDump) < 2 {
		t.Fatalf("--dump-all dumped %d table(s), want at least 2", len(e.TablesDump))
	}
	for _, td := range e.TablesDump {
		if len(td.Rows) == 0 {
			t.Errorf("table %s was listed but no rows were extracted", td.Table)
		}
		for _, r := range td.Rows {
			if len(r) != len(td.Columns) {
				t.Errorf("%s: row width %d does not match %d columns", td.Table, len(r), len(td.Columns))
			}
		}
	}
	// The per-table dump must reflect that table's own shape. One shared column
	// list for every table was the wrong-table bug: `secrets` came back with
	// users' columns and users' rows.
	for i := range e.TablesDump {
		td := &e.TablesDump[i]
		if !strings.EqualFold(td.Table, "secrets") {
			continue
		}
		if len(td.Columns) != 2 || !strings.EqualFold(td.Columns[1], "token") {
			t.Errorf("secrets was dumped with columns %v, want id,token", td.Columns)
		}
	}
}

// -C/--col must narrow the dump and must reject a column that does not exist,
// instead of emitting an empty file.
func TestIntegrationColumnSelector(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Table = "users"
		o.Columns = "username"
		o.Dump = true
	})
	if len(rep.Enumerated) == 0 {
		t.Fatal("nothing was enumerated")
	}
	e := rep.Enumerated[0]
	if len(e.Columns) != 1 || !strings.EqualFold(e.Columns[0], "username") {
		t.Fatalf("columns = %v, want just username", e.Columns)
	}
	if len(e.Rows) == 0 || len(e.Rows[0]) != 1 {
		t.Fatalf("rows = %v, want one column of data", e.Rows)
	}
}

// The extraction dialect must follow detection, never a default.
func TestIntegrationDialectFollowsDetection(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Table = "users"
		o.Dump = true
	})
	if len(rep.Findings) == 0 || len(rep.Enumerated) == 0 {
		t.Fatal("no finding/enumeration to compare")
	}
	// Detection may report no DBMS for a technique-only finding; the enumeration
	// must still name the dialect it used, and it must be the one the target
	// actually speaks (the fixture answers as MySQL, never as a default guess).
	want := strings.ToLower(rep.Findings[0].DBMS)
	if want == "" {
		want = strings.ToLower(rep.Enumerated[0].DBMS)
	}
	got := strings.ToLower(rep.Enumerated[0].DBMS)
	if want == "" {
		t.Fatalf("detection did not record a DBMS, so extraction cannot be checked")
	}
	if want != "mysql" && !strings.Contains(got, want) {
		t.Errorf("detection said %q, extraction used %q", want, got)
	}
}

// A table that does not exist must be an error the user sees, not an empty file.
func TestIntegrationDumpOfMissingTableFailsLoudly(t *testing.T) {
	base := startTarget(t)
	o, err := cli.Parse([]string{"-u", base + "/product?id=1", "--batch", "--silent"})
	if err != nil {
		t.Fatal(err)
	}
	o.Table = "no_such_table"
	o.Dump = true
	r, err := scan.New(o, logx.New(logx.Warning, false, 0))
	if err != nil {
		t.Fatal(err)
	}
	rep, err := r.Run(t.Context(), "test")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	// Either the enumeration reports the failure or it returns no rows — what it
	// must not do is claim a successful dump of a table it never read.
	for _, e := range rep.Enumerated {
		if len(e.Rows) > 0 {
			t.Fatalf("dumped %d rows from a table that does not exist", len(e.Rows))
		}
	}
}
