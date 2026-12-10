package cli

import (
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
)

// Mnemonic is one symbolic name for a common value, the way sqlmap's -z works:
// instead of remembering `--technique=BEUSTQ --risk=2`, you write `-z risk2`.
type Mnemonic struct {
	Name string
	Help string
	Args []string // appended to argv, verbatim
}

// mnemonics is deliberately small and honest: every entry maps to flags this
// binary really accepts, and nothing here invents a capability. Upstream has a
// longer list; the ones below are the ones whose meaning is identical here.
var mnemonics = []Mnemonic{
	{"All", "all techniques, both risk levels", []string{"--technique=BEUSTQ", "--risk=2"}},
	{"Brute", "brute-force the tables and columns of the current database", []string{"--common-tables", "--common-columns"}},
	{"Bypass", "space2comment + randomcase + charencode, the usual WAF chain", []string{"--tamper=space2comment,randomcase,charencode"}},
	{"Columns", "enumerate the columns of --db / -T", []string{"--columns"}},
	{"DB", "enumerate databases", []string{"--dbs"}},
	{"Dbs", "enumerate databases", []string{"--dbs"}},
	// "Dump" and "DumpAll" both dump everything, so both must be asked for
	// deliberately: here they are spelled the same and documented as such.
	{"DumpAll", "dump every table of the current database (same as upstream -z DumpAll)", []string{"--dump-all"}},
	{"TablesDump", "enumerate tables, then dump them (needs -T for one table)", []string{"--dump"}},
	{"File", "read a file from the DBMS host (needs --file-dest)", []string{"--file-read=/etc/passwd"}},
	{"Fingerprint", "fingerprint the back-end DBMS", []string{"--fingerprint"}},
	{"Interact", "open the interactive SQL shell", []string{"--sql-shell"}},
	{"Passwords", "dump and classify password hashes", []string{"--passwords"}},
	{"Search", "search tables/columns for a keyword (needs --search=...)", []string{"--search=id"}},
	{"Schema", "dump the schema of the current database", []string{"--schema"}},
	{"Shell", "interactive SQL shell", []string{"--sql-shell"}},
	{"Tables", "enumerate tables", []string{"--tables"}},
	{"Tech", "all techniques", []string{"--technique=BEUSTQ"}},
	{"User", "current database user", []string{"--current-user"}},
	{"Users", "enumerate database users", []string{"--users"}},
	{"Risk1", "risk level 1 (quiet)", []string{"--risk=1"}},
	{"Risk2", "risk level 2 (adds heavy statements)", []string{"--risk=2"}},
	{"Risk3", "risk level 3 (adds OR-based payloads; loud)", []string{"--risk=3"}},
	{"Level3", "test level 3 (more boundaries)", []string{"--level=3"}},
	{"Verbose", "payload-level verbosity", []string{"--verbose=3"}},
}

// MnemonicNames lists the available mnemonics, for --help and -z help.
func MnemonicNames() []string {
	names := make([]string, 0, len(mnemonics))
	for _, m := range mnemonics {
		names = append(names, m.Name)
	}
	sort.Strings(names)
	return names
}

// ExpandMnemonic turns one -z value into argv fragments. An unknown name is an
// error that lists what exists: silently ignoring it would make a typo look like
// a flag that had no effect.
func ExpandMnemonic(name string) ([]string, error) {
	for _, m := range mnemonics {
		if equalFold(m.Name, name) {
			return append([]string(nil), m.Args...), nil
		}
	}
	return nil, fmt.Errorf("unknown mnemonic %q (known: %v)", name, MnemonicNames())
}

// WriteMnemonics prints the table, one line per mnemonic.
func WriteMnemonics(w io.Writer) {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "mnemonic\texpands to\tdescription")
	for _, m := range mnemonics {
		fmt.Fprintf(tw, "-z %s\t%s\t%s\n", m.Name, joinArgs(m.Args), m.Help)
	}
	tw.Flush()
}

func joinArgs(args []string) string {
	out := ""
	for i, a := range args {
		if i > 0 {
			out += " "
		}
		out += a
	}
	return out
}

func equalFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := 0; i < len(a); i++ {
		ca, cb := a[i], b[i]
		if 'A' <= ca && ca <= 'Z' {
			ca += 'a' - 'A'
		}
		if 'A' <= cb && cb <= 'Z' {
			cb += 'a' - 'A'
		}
		if ca != cb {
			return false
		}
	}
	return true
}
