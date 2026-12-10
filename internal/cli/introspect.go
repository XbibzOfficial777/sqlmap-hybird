package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Tampers lists the tamper scripts the engine ships with. `--list-tampers`
// prints it, which is how a user discovers the names `--tamper` accepts.
var Tampers = []struct{ Name, Description string }{
	{"space2comment", "replace spaces with /**/ comments"},
	{"space2plus", "replace spaces with +"},
	{"space2hash", "replace spaces with a URL-encoded hash comment"},
	{"space2mssqlblank", "replace spaces with random MSSQL whitespace"},
	{"space2mysqlblank", "replace spaces with random MySQL whitespace"},
	{"space2dash", "replace spaces with a dash comment"},
	{"between", "replace `>` with BETWEEN"},
	{"equaltolike", "replace `=` with LIKE"},
	{"greatest", "replace `>` with GREATEST"},
	{"halfversionedmorekeywords", "wrap keywords in half versioned comments"},
	{"modsecurityversioned", "wrap statements in a versioned comment"},
	{"modsecurityzeroversioned", "wrap statements in a zero-versioned comment"},
	{"multiplespaces", "add random extra spaces around keywords"},
	{"percentage", "interleave % between characters"},
	{"randomcase", "randomise keyword case"},
	{"randomcomments", "insert random inline comments inside keywords"},
	{"securesphere", "append a benign tautology"},
	{"sp_password", "append sp_password to hide the query from MSSQL logs"},
	{"appendnullbyte", "append a null byte at the end of the payload"},
	{"base64encode", "base64-encode the payload"},
	{"charencode", "URL-encode characters"},
	{"charunicodeencode", "Unicode-URL-encode characters"},
	{"nonrecursivereplacement", "replace keywords with equivalent spellings"},
	{"overlongutf8", "overlong UTF-8 encode characters"},
	{"overlongutf8more", "overlong UTF-8 encode keywords"},
	{"unionalltounion", "replace UNION ALL with UNION"},
	{"unmagicquotes", "defeat magic quotes"},
	{"apostrophemask", "replace ' with %EF%BC%87"},
	{"apostrophenullencode", "replace ' with %00%27"},
	{"commalesslimit", "rewrite LIMIT with OFFSET"},
	{"commalessmid", "rewrite MID() without commas"},
	{"concat2concatws", "replace CONCAT() with CONCAT_WS()"},
	{"htmlencode", "HTML-encode characters"},
	{"ifnull2ifisnull", "replace IFNULL with IF(ISNULL)"},
	{"informationschemacomment", "add a comment to information_schema"},
	{"luanginxmorekeywords", "wrap keywords for lua-nginx"},
	{"bluecoat", "bluecoat-compatible whitespace"},
	{"charunicodeescape", "unicode escape characters"},
	{"escapequotes", "escape quotes"},
	{"hex2char", "replace hex literals with CHAR()"},
	{"least", "replace `>` with LEAST"},
	{"ord2ascii", "replace ORD with ASCII"},
	{"plus2concat", "replace + with CONCAT"},
	{"plus2fnconcat", "replace + with ODBC CONCAT"},
	{"symboliclogical", "replace AND/OR with &&/||"},
	{"versionedkeywords", "wrap each keyword in a versioned comment"},
	{"versionedmorekeywords", "wrap more keywords in versioned comments"},
	{"xforwardedfor", "add an X-Forwarded-For header"},
	{"binary", "inject a binary(0) operator"},
	{"dunion", "double UNION"},
	{"misunion", "mis-spell UNION"},
	{"0x2char", "replace hex with a character expression"},
	{"addslashes", "add slashes to quotes"},
	{"count", "count-based rewriting"},
	{"downcase", "lower-case keywords"},
	{"greatest2", "GREATEST rewrite, second form"},
	{"modsecurity2versioned", "second modsecurity variant"},
	{"space2randomblank", "replace spaces with a random blank character"},
	{"uppercase", "upper-case keywords"},
}

// TamperNames returns the names in a stable order.
func TamperNames() []string {
	out := make([]string, 0, len(Tampers))
	for _, t := range Tampers {
		out = append(out, t.Name)
	}
	sort.Strings(out)
	return out
}

// RenderTampers formats `--list-tampers`.
func RenderTampers() string {
	var b strings.Builder
	b.WriteString("available tamper scripts (comma-separated for --tamper):\n\n")
	sorted := append([]struct{ Name, Description string }(nil), Tampers...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, t := range sorted {
		fmt.Fprintf(&b, "  %-28s %s\n", t.Name, t.Description)
	}
	return b.String()
}

// RenderDependencies reports the runtime pieces the engine needs. `--dependencies`
// is a diagnostic: a missing kernel is the one failure that makes every
// technique unavailable, so it is reported first and explicitly.
type Dependency struct {
	Name     string
	Found    bool
	Detail   string
	Required bool
}

// Dependencies inspects the environment. kernelVersion is passed in so this
// package does not have to link the kernel itself.
func Dependencies(kernelVersion string, err error) []Dependency {
	deps := []Dependency{
		{Name: "kernel (cgo shared library)", Required: true},
	}
	if err == nil && kernelVersion != "" && kernelVersion != "unlinked" {
		deps[0].Found = true
		deps[0].Detail = "version " + kernelVersion
	} else {
		deps[0].Detail = "missing: build with cgo (see scripts/build-all.sh)"
	}
	// Optional, but worth reporting: a session/tmp directory lets the engine
	// cache answers and stage files.
	for _, d := range []struct{ name, path string }{
		{"tmp dir", os.TempDir()},
	} {
		ok := false
		detail := d.path
		if st, err := os.Stat(d.path); err == nil && st.IsDir() {
			ok = filepath.IsAbs(d.path)
		}
		deps = append(deps, Dependency{Name: d.name, Found: ok, Detail: detail})
	}
	return deps
}

// RenderDependencies formats the `--dependencies` report.
func RenderDependencies(deps []Dependency) string {
	var b strings.Builder
	b.WriteString("runtime dependencies:\n\n")
	for _, d := range deps {
		state := "missing"
		if d.Found {
			state = "ok"
		}
		req := ""
		if d.Required {
			req = " (required)"
		}
		fmt.Fprintf(&b, "  %-6s %-32s %s%s\n", state, d.Name, d.Detail, req)
	}
	return b.String()
}
