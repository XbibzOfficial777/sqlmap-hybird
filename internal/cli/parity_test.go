package cli

import (
	"os"
	"strings"
	"testing"
)

// The parity claim is only worth something if it is checked mechanically: every
// parameter sqlmap defines must parse here, with the same spelling (kebab-case
// of the upstream option dict key) and the same short form.
func TestEveryUpstreamParameterParses(t *testing.T) {
	upstream := 0
	for _, f := range flagTable {
		if !strings.HasPrefix(f.src, "upstream.") {
			continue
		}
		upstream++
		// A bool needs no value, anything else needs one.
		arg := "--" + f.name
		if f.name == "mnemonics" {
			// A bool upstream, but it names a mnemonic: bare --mnemonics asks for
			// the table, so the value-carrying spelling is the one to sweep.
			arg = "--mnemonics=Tech"
		} else if f.kind != "bool" {
			// --header is a typed flag with its own syntax; everything else
			// accepts a plain value.
			arg += "=1"
			switch f.name {
			case "header":
				arg = "--header=A: b"
			case "technique":
				arg = "--technique=B"
			case "timeout":
				// sqlmap's --timeout is in seconds.
				arg = "--timeout=15"
			case "abort-code", "ignore-code", "retry-on":
				arg = "--" + f.name + "=404"
			}
		}
		// --batch is omitted: the os-* flags are gated in batch mode on purpose,
		// and that gate is tested elsewhere.
		o, err := Parse([]string{"-u", "http://127.0.0.1/x", arg})
		if err != nil {
			t.Errorf("%s: %v", arg, err)
			continue
		}
		// An alias is a different spelling of the same feature, so it counts as
		// supplied either way.
		if !o.All[f.name] && !o.All[flagAliases[f.name]] && !(o.Raw[f.name] != "") {
			t.Errorf("%s parsed but was not recorded as supplied", arg)
		}
	}
	if upstream < 222 {
		t.Fatalf("flag table only knows %d upstream parameters, expected 222", upstream)
	}
	if got := len(flagTable); got < 240 {
		t.Fatalf("flag table has %d entries, expected >= 240 with project flags", got)
	}
}

func TestShortFormsMatchUpstream(t *testing.T) {
	// Upstream sqlmap spelling, verified against `sqlmap -hh`. This table used to
	// encode the wrong map (-T as --technique, -C as --cookie, -t as --tamper),
	// which is exactly the incompatibility it was meant to catch.
	cases := map[string]string{
		"-u": "url", "-d": "direct", "-p": "param", "-m": "bulk-file", "-r": "request-file",
		"-l": "log-file", "-g": "google-dork", "-c": "config-file", "-t": "traffic-file",
		"-A": "agent", "-H": "header", "-C": "col", "-T": "tbl", "-v": "verbose",
		"-o": "optimize", "-s": "session-file", "-f": "fingerprint",
		"-a": "get-all", "-D": "db", "-U": "user", "-X": "exclude", "-b": "get-banner",
		"-h": "help",
		// -z/--mnemonics is accepted upstream; xqlmap has no mnemonics table to
		// print, and pretending otherwise would be the kind of claim this file
		// exists to prevent. It is listed in PARITY.md as accepted only.
	}
	for short, want := range cases {
		val := "1"
		switch short {
		case "-H":
			val = "A: b"
		case "-T", "-D", "-C", "-U":
			val = "users"
		}
		o, err := Parse([]string{short, val, "--batch", "-u", "http://127.0.0.1/x"})
		if err != nil {
			t.Errorf("%s: %v", short, err)
			continue
		}
		if !o.All[want] {
			t.Errorf("%s did not set %q (All=%v)", short, want, o.All)
		}
	}
}

// An unknown flag is still an error: accepting everything would hide typos.
func TestUnknownFlagIsRejected(t *testing.T) {
	if _, err := Parse([]string{"-u", "http://127.0.0.1/x", "--not-a-real-flag=1"}); err == nil {
		t.Fatal("unknown flag must be rejected")
	}
}

// Typed fields must win over the generic store, so --level stays an int with a
// range, not a free-form string.
func TestTypedValidationSurvivesTheGenericStore(t *testing.T) {
	if _, err := Parse([]string{"-u", "http://127.0.0.1/x", "--level=9"}); err == nil {
		t.Fatal("--level=9 must be rejected by the typed validator")
	}
	o, err := Parse([]string{"-u", "http://127.0.0.1/x", "--level=3"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Level != 3 {
		t.Fatalf("level = %d", o.Level)
	}
}

func TestStateCountsAreReported(t *testing.T) {
	done, todo := 0, 0
	for _, f := range flagTable {
		switch f.state {
		case "done":
			done++
		case "todo":
			todo++
		default:
			t.Errorf("%s has unknown state %q", f.name, f.state)
		}
	}
	if done+todo != len(flagTable) {
		t.Errorf("state accounting is off: %d+%d != %d", done, todo, len(flagTable))
	}
	t.Logf("flags: %d done, %d todo", done, todo)
}

// The documented command lines must keep working, including the spellings whose
// internal option name differs (--dbs drives getDbs) and the short forms.
func TestDocumentedCommandLinesParse(t *testing.T) {
	lines := [][]string{
		{"-u", "http://127.0.0.1/x", "--dbs"},
		{"-u", "http://127.0.0.1/x", "--tables", "-D", "app"},
		{"-u", "http://127.0.0.1/x", "--columns", "--table", "users"},
		{"-u", "http://127.0.0.1/x", "--columns", "-T", "B", "--table", "users"},
		{"-u", "http://127.0.0.1/x", "--dump-all"},
		{"-u", "http://127.0.0.1/x", "--search", "pass,name", "--dump-all"},
		{"-u", "http://127.0.0.1/x", "--banner", "--current-user", "--current-db", "--hostname", "--is-dba"},
		{"-u", "http://127.0.0.1/x", "--users", "--passwords", "--privileges", "--roles"},
		{"-u", "http://127.0.0.1/x", "--sql-query", "SELECT 1"},
		{"-u", "http://127.0.0.1/x", "--file-read", "/etc/passwd", "--file-dest", "/tmp/p"},
		{"-u", "http://127.0.0.1/x", "--sql-shell"},
		{"-u", "http://127.0.0.1/x", "--wizard"},
		{"-u", "http://127.0.0.1/x", "--tor", "--check-tor"},
		{"-u", "http://127.0.0.1/x", "--csrf-token", "tok", "--forms"},
		{"-u", "http://127.0.0.1/x", "--level=5", "--risk=3", "-v3", "--batch"},
		{"-u", "http://127.0.0.1/x", "--tamper", "space2comment,between", "--technique", "B", "-o", "/tmp/out"},
		{"-u", "http://127.0.0.1/x", "--os-pwn", "--os-shell", "--i-am-authorized"},
		{"-u", "http://127.0.0.1/x", "--smart", "--mobile", "--eta", "--hex", "--binary"},
	}
	for _, argv := range lines {
		if _, err := Parse(argv); err != nil {
			t.Errorf("%v: %v", argv, err)
		}
	}
}

// Aliases must reach the same field, not a lookalike.
func TestAliasesResolveToTheSameField(t *testing.T) {
	o, err := Parse([]string{"-u", "http://127.0.0.1/x", "--dbs", "--tables", "--columns", "--dump-all"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.EnumDBS || !o.EnumTables || !o.EnumColumns || !o.Dump {
		t.Fatalf("aliases did not reach the enumerator fields: %+v", o)
	}
}

func TestBulkFileBecomesTargets(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/targets.txt"
	body := "# comment\n\nhttp://127.0.0.1:1/a?id=1\n  https://127.0.0.1:1/b?id=2  \n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := Parse([]string{"-u", "http://127.0.0.1:1/seed?id=0", "-m", path})
	if err != nil {
		t.Fatal(err)
	}
	got := o.Targets()
	if len(got) != 3 {
		t.Fatalf("expected seed + 2 bulk targets, got %v", got)
	}
	if got[1] != "http://127.0.0.1:1/a?id=1" || got[2] != "https://127.0.0.1:1/b?id=2" {
		t.Errorf("bulk targets = %v", got)
	}

	missing, _ := Parse([]string{"-u", "http://127.0.0.1:1/x", "-m", dir + "/nope.txt"})
	_ = missing.Targets()
	if missing.BulkErr == nil {
		t.Fatal("an unreadable --bulk-file must be reported, not ignored")
	}
}

func TestLogFileExtractsEveryURL(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/proxy.log"
	body := "GET http://127.0.0.1:1/a?id=1 HTTP/1.1\nPOST https://127.0.0.1:1/login HTTP/1.1\nGET http://127.0.0.1:1/a?id=1 HTTP/1.1\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	o, err := Parse([]string{"-l", path})
	if err != nil {
		t.Fatal(err)
	}
	got := o.Targets()
	if len(got) != 2 {
		t.Fatalf("expected 2 distinct URLs, got %v", got)
	}
}
