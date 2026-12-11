package target

import "testing"

// TestParamDelFindsPoints pins F-11: a target that separates parameters with
// `;` must yield two points, not zero. Zero points used to mean the scan tested
// nothing while reporting a clean result.
func TestParamDelFindsPoints(t *testing.T) {
	tg, err := ParseWithDelims("http://h/p?id=1;x=2", "", "", "", "", "", ";", "")
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(tg.Points) != 2 {
		t.Fatalf("points = %d, want 2 (%+v)", len(tg.Points), tg.Points)
	}
	if v := tg.Query.Get("x"); v != "2" {
		t.Errorf("x = %q, want 2", v)
	}
}

// TestMulticharDelimiterIsRejected pins the other half: a delimiter that is not
// a single separator character is a usage error, never a silent no-op.
func TestMulticharDelimiterIsRejected(t *testing.T) {
	if _, err := ParseWithDelims("http://h/p?id=1", "", "", "", "", "", "&&", ""); err == nil {
		t.Fatal("two-character --param-del should be rejected")
	}
}
