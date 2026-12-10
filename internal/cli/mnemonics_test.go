package cli

import (
	"strings"
	"testing"
)

// A mnemonic is a spelling of other flags: it must produce exactly the argv the
// user would otherwise have typed, and the result must parse to the same state.
func TestMnemonicExpandsToRealFlags(t *testing.T) {
	o, err := Parse([]string{"-u", "http://x/?id=1", "-z", "Tech", "-z", "Risk2"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Technique != "BEUSTQ" {
		t.Errorf("technique = %q, want BEUSTQ", o.Technique)
	}
	if o.Risk != 2 {
		t.Errorf("risk = %d, want 2", o.Risk)
	}

	plain, err := Parse([]string{"-u", "http://x/?id=1", "--technique=BEUSTQ", "--risk=2"})
	if err != nil {
		t.Fatal(err)
	}
	if o.Technique != plain.Technique || o.Risk != plain.Risk {
		t.Error("mnemonic form and longhand form disagreed")
	}
}

// Short form must work the way sqlmap's does: -zDump, one token.
func TestMnemonicAttachedShortForm(t *testing.T) {
	o, err := Parse([]string{"-u", "http://x/?id=1", "-zTablesDump"})
	if err != nil {
		t.Fatal(err)
	}
	if !o.Dump {
		t.Error("-zTablesDump did not enable --dump")
	}
}

// A typo must fail loudly and list what exists; silently ignoring it would look
// like a flag that simply had no effect.
func TestUnknownMnemonicIsRejected(t *testing.T) {
	_, err := Parse([]string{"-u", "http://x/?id=1", "-z", "Dmup"})
	if err == nil {
		t.Fatal("a misspelled mnemonic must be rejected")
	}
	if !strings.Contains(err.Error(), "unknown mnemonic") || !strings.Contains(err.Error(), "DumpAll") {
		t.Errorf("error should name the problem and list known values: %v", err)
	}
}

// -z help / -z list ask for the table; that is not a usage error.
func TestMnemonicsOnlyRequestsTheTable(t *testing.T) {
	for _, v := range []string{"help", "list"} {
		_, err := Parse([]string{"-z", v})
		if err == nil || !IsMnemonicsOnly(err) {
			t.Errorf("-z %s should ask for the table, got %v", v, err)
		}
	}
	// With a target, -z help still means the table rather than a scan.
	if _, err := Parse([]string{"-u", "http://x/?id=1", "--mnemonics=help"}); err == nil || !IsMnemonicsOnly(err) {
		t.Errorf("--mnemonics=help should ask for the table, got %v", err)
	}
}

// Every mnemonic must be usable: expanding one must produce parseable argv.
func TestEveryMnemonicParses(t *testing.T) {
	for _, name := range MnemonicNames() {
		if _, err := Parse([]string{"-u", "http://x/?id=1", "-z", name}); err != nil {
			t.Errorf("-z %s: %v", name, err)
		}
	}
}
