package obfuscate

import (
	"strings"
	"testing"
)

func TestLiteralSafety(t *testing.T) {
	e := New("mysql", []string{NameSpaceComment, NameCaseRandom})
	out, err := e.Apply("select id from users where name='a b c'")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "'a b c'") {
		t.Fatalf("literal was modified: %s", out)
	}
	if strings.Contains(out, "select id") {
		t.Fatalf("keyword case not applied: %s", out)
	}
	if !strings.Contains(out, "/*") {
		t.Fatalf("spaces not rewritten: %s", out)
	}
}

func TestStructuralNamesAreRecognised(t *testing.T) {
	for _, n := range []string{NameCaseRandom, NameSpaceHash, "struct:versioned", "struct:collapse", "struct:upper"} {
		if !IsStructural(n) {
			t.Errorf("%s should be structural", n)
		}
	}
	// classic tamper names must stay with the Rust tamper registry
	for _, n := range []string{"space2comment", "randomcase", "apostrophemask", "charencode"} {
		if IsStructural(n) {
			t.Errorf("%s is a classic tamper, not structural", n)
		}
	}
}

func TestSplitKeepsOrderAndBuckets(t *testing.T) {
	structNames, classic := Split([]string{"space2comment", "struct:case", "charencode", "struct:hex"})
	if len(structNames) != 2 || len(classic) != 2 {
		t.Fatalf("split wrong: %v / %v", structNames, classic)
	}
	if classic[0] != "space2comment" || classic[1] != "charencode" {
		t.Fatalf("classic order changed: %v", classic)
	}
}

func TestEmptyChainIsPassthrough(t *testing.T) {
	e := New("mysql", nil)
	in := "SELECT 1 FROM t"
	out, err := e.Apply(in)
	if err != nil || out != in {
		t.Fatalf("expected passthrough, got %q (%v)", out, err)
	}
}

func TestVersionedStrategyKeepsLiteralsSafe(t *testing.T) {
	e := New("mysql", []string{NameVersioned})
	out, err := e.Apply("SELECT 'SLEEP(5)' FROM t")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "'SLEEP(5)'") {
		t.Fatalf("literal modified: %s", out)
	}
	if !strings.Contains(out, "/*!50000") {
		t.Fatalf("versioned comment missing: %s", out)
	}
}

func TestEveryStrategyHasStrength(t *testing.T) {
	for _, s := range Strategies() {
		if s.Strength < 1 || s.Strength > 10 {
			t.Errorf("%s has bad strength %d", s.Name, s.Strength)
		}
		if s.Apply == nil {
			t.Errorf("%s has no implementation", s.Name)
		}
	}
}
