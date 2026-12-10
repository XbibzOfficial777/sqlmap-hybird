// Package report renders what a run found: enumeration dumps and the traffic
// log. It exists so `--dump-file`, `--dump-format`, `--csv-del` and
// `--traffic-file` are one implementation instead of four ad-hoc writers.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/xqlmap/xqlmap/internal/enum"
)

// alreadyDumped reports whether a table section already holds exactly these
// columns and rows.
func alreadyDumped(tds []enum.TableDump, cols []string, rows [][]string) bool {
	for _, td := range tds {
		if len(td.Rows) != len(rows) || len(td.Columns) != len(cols) {
			continue
		}
		same := true
		for i := range cols {
			if !strings.EqualFold(td.Columns[i], cols[i]) {
				same = false
				break
			}
		}
		if same && len(rows) > 0 && len(td.Rows[0]) == len(rows[0]) {
			return true
		}
	}
	return false
}

// DumpOptions mirrors the flags that shape the dump.
type DumpOptions struct {
	Format  string // html | csv | json (default csv)
	Delim   string // --csv-del, default ","
	Charset string // --charset, declared in HTML output
	Out     string // --dump-file, default <output-dir>/dump-<ts>.<ext>
}

// Ext returns the file extension for a format.
func Ext(format string) string {
	switch strings.ToLower(format) {
	case "html":
		return "html"
	case "json":
		return "json"
	default:
		return "csv"
	}
}

// WriteDump writes an enumeration to disk in the requested format and returns
// the path written.
func WriteDump(e *enum.Enumeration, dir, ts string, o DumpOptions) (string, error) {
	format := strings.ToLower(strings.TrimSpace(o.Format))
	if format == "" {
		format = "csv"
	}
	path := o.Out
	if path == "" {
		if dir == "" {
			dir = "."
		}
		path = filepath.Join(dir, "dump-"+ts+"."+Ext(format))
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return "", err
	}
	switch format {
	case "json":
		b, err := json.MarshalIndent(e, "", "  ")
		if err != nil {
			return "", err
		}
		return path, os.WriteFile(path, append(b, '\n'), 0o640)
	case "html":
		return path, os.WriteFile(path, []byte(htmlDump(e, o.Charset)), 0o640)
	case "csv":
		return path, writeCSV(e, path, o.Delim)
	default:
		return "", fmt.Errorf("--dump-format: unknown format %q (html, csv or json)", o.Format)
	}
}

func writeCSV(e *enum.Enumeration, path, delim string) error {
	if delim == "" {
		delim = ","
	}
	if len(delim) != 1 {
		return fmt.Errorf("--csv-del must be a single character, got %q", delim)
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	w.Comma = rune(delim[0])
	// One labelled section per table, so a multi-table --dump-all result stays
	// readable in a spreadsheet.
	// `table` is the label row; every row inside a section is padded to the
	// header width so a strict CSV reader does not trip over ragged rows.
	var pending [][]string
	flushPending := func() {
		for _, r := range pending {
			_ = w.Write(r)
		}
		pending = nil
	}
	section := func(table string, header []string, body [][]string) {
		// The separator owed by the previous section lands here, before this
		// section's own content, so the file never ends with a blank record.
		flushPending()
		width := len(header)
		for _, r := range body {
			if len(r) > width {
				width = len(r)
			}
		}
		if width < 2 {
			width = 2
		}
		// A label row only when there is a name to show: writing `table,,,` above
		// a dump that obviously belongs to one table is noise in a spreadsheet
		// and breaks `awk -F, 'NR>1'`.
		if table != "" {
			_ = w.Write(pad([]string{"table", table}, width))
		}
		_ = w.Write(pad(header, width))
		for _, r := range body {
			_ = w.Write(pad(r, width))
		}
		// The blank separator only earns its line *between* sections: a trailing
		// blank record is noise that every downstream parser has to strip.
		if table != "" {
			pending = [][]string{pad(nil, width)}
		}

	}
	for _, td := range e.TablesDump {
		section(td.Table, td.Columns, td.Rows)
	}
	// A single-table dump is carried both as the table section above and as the
	// bare Rows/Columns pair (the JSON report uses both). Emit it once.
	if len(e.Rows) > 0 && !alreadyDumped(e.TablesDump, e.Columns, e.Rows) {
		section("", e.Columns, e.Rows)
	}
	// The name lists are emitted with the same width as the table sections so a
	// reader can use one field count for the whole file.
	if len(e.Databases) > 0 {
		section("databases", []string{"database"}, padRows(toRows(e.Databases), 2))
	}
	// Only when nothing was dumped: mixing a name list into a data file makes
	// every downstream parser special-case it.
	if len(e.Tables) > 0 && len(e.TablesDump) == 0 && len(e.Rows) == 0 && len(e.Databases) == 0 {
		section("tables", []string{"table"}, padRows(toRows(e.Tables), 2))
	}
	// A separator is only owed *between* sections; pending is intentionally not
	// flushed at EOF.
	_ = flushPending
	w.Flush()
	return w.Error()
}

// padRows pads every record to n fields.
func padRows(rows [][]string, n int) [][]string {
	out := make([][]string, 0, len(rows))
	for _, r := range rows {
		out = append(out, pad(r, n))
	}
	return out
}

// pad extends a record to n fields with empties.
func pad(rec []string, n int) []string {
	out := append([]string(nil), rec...)
	for len(out) < n {
		out = append(out, "")
	}
	return out
}

func toRows(names []string) [][]string {
	out := make([][]string, 0, len(names))
	for _, n := range names {
		out = append(out, []string{n})
	}
	return out
}

func htmlDump(e *enum.Enumeration, charset string) string {
	if charset == "" {
		charset = "utf-8"
	}
	var b strings.Builder
	b.WriteString("<!doctype html>\n<html><head><meta charset=\"" + esc(charset) + "\">\n")
	b.WriteString("<title>xqlmap dump</title>\n<style>body{font:14px/1.5 system-ui,sans-serif;margin:2rem}" +
		"table{border-collapse:collapse;margin:1rem 0}td,th{border:1px solid #ccc;padding:.3rem .6rem;text-align:left}</style>\n")
	b.WriteString("</head><body>\n<h1>Dump</h1>\n<p>DBMS: " + esc(e.DBMS) + "</p>\n")
	section := func(title string, cols []string, rows [][]string) {
		if len(rows) == 0 && len(cols) == 0 {
			return
		}
		b.WriteString("<h2>" + esc(title) + "</h2>\n<table><thead><tr>")
		for _, c := range cols {
			b.WriteString("<th>" + esc(c) + "</th>")
		}
		b.WriteString("</tr></thead><tbody>\n")
		for _, r := range rows {
			b.WriteString("<tr>")
			for _, c := range r {
				b.WriteString("<td>" + esc(c) + "</td>")
			}
			b.WriteString("</tr>\n")
		}
		b.WriteString("</tbody></table>\n")
	}
	for _, td := range e.TablesDump {
		section(td.Table, td.Columns, td.Rows)
	}
	section("rows", e.Columns, e.Rows)
	if len(e.Databases) > 0 {
		section("databases", []string{"database"}, toRows(e.Databases))
	}
	if len(e.Tables) > 0 {
		section("tables", []string{"table"}, toRows(e.Tables))
	}
	b.WriteString("</body></html>\n")
	return b.String()
}

func esc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;").Replace(s)
}
