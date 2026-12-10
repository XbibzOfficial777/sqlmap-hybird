package shell

import "testing"

func TestCastReassemblesDecimalCodes(t *testing.T) {
	// "104 101 108 108 111" is what an ASCII oracle returns for "hello".
	if got := castCell("104 101 108 108 111", false, "decimal"); got != "hello" {
		t.Errorf("decimal cast = %q", got)
	}
	if got := castCell("68656c6c6f", false, "hex"); got != "hello" {
		t.Errorf("hex cast = %q", got)
	}
}

func TestNoCastLeavesTheRawCell(t *testing.T) {
	raw := "104 101 108 108 111"
	if got := castCell(raw, true, "decimal"); got != raw {
		t.Errorf("--no-cast must not touch the cell, got %q", got)
	}
}

func TestPrintableCellsAreNotRewritten(t *testing.T) {
	for _, s := range []string{"Widget A", "5.7.44-log", "1,2,3", ""} {
		if got := castCell(s, false, "decimal"); got != s {
			t.Errorf("printable %q was rewritten to %q", s, got)
		}
	}
}
