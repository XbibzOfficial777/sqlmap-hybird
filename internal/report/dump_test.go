package report

import (
	"encoding/csv"
	"os"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/enum"
)

func sample() *enum.Enumeration {
	return &enum.Enumeration{
		DBMS:      "MySQL",
		Databases: []string{"app"},
		TablesDump: []enum.TableDump{{
			Table:   "users",
			Columns: []string{"id", "login"},
			Rows:    [][]string{{"1", "admin"}, {"2", "bob"}},
		}},
	}
}

func TestCSVUsesTheRequestedDelimiter(t *testing.T) {
	dir := t.TempDir()
	path, err := WriteDump(sample(), dir, "20260101", DumpOptions{Format: "csv", Delim: ";"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(path, ".csv") {
		t.Errorf("extension = %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	r := csv.NewReader(f)
	r.Comma = ';'
	recs, err := r.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	var joined string
	for _, rec := range recs {
		joined += strings.Join(rec, "|") + "\n"
	}
	if !strings.Contains(joined, "id|login") || !strings.Contains(joined, "1|admin") {
		t.Errorf("csv content missing rows:\n%s", joined)
	}
}

func TestHTMLEscapesAndDeclaresTheCharset(t *testing.T) {
	e := sample()
	e.TablesDump[0].Rows = append(e.TablesDump[0].Rows, []string{"3", "<script>x</script>"})
	path, err := WriteDump(e, t.TempDir(), "t", DumpOptions{Format: "html", Charset: "iso-8859-1"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(path)
	s := string(b)
	if !strings.Contains(s, `charset="iso-8859-1"`) {
		t.Error("--charset was not declared")
	}
	if strings.Contains(s, "<script>x") {
		t.Error("dump content was not escaped")
	}
	if !strings.Contains(s, "&lt;script&gt;") {
		t.Error("expected escaped content in the HTML dump")
	}
}

func TestJSONDumpHonoursAnExplicitPath(t *testing.T) {
	out := t.TempDir() + "/nested/custom.json"
	path, err := WriteDump(sample(), "", "t", DumpOptions{Format: "json", Out: out})
	if err != nil {
		t.Fatal(err)
	}
	if path != out {
		t.Errorf("path = %s", path)
	}
	b, _ := os.ReadFile(path)
	if !strings.Contains(string(b), `"tables_dump"`) {
		t.Error("json dump is missing the tables")
	}
}

func TestBadFormatAndDelimiterAreUsageErrors(t *testing.T) {
	if _, err := WriteDump(sample(), t.TempDir(), "t", DumpOptions{Format: "xlsx"}); err == nil {
		t.Fatal("an unknown --dump-format must be reported")
	}
	if _, err := WriteDump(sample(), t.TempDir(), "t", DumpOptions{Format: "csv", Delim: ";;"}); err == nil {
		t.Fatal("a multi-character --csv-del must be reported")
	}
}
