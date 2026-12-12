package payload

import "testing"

// Every boundary must render a distinct boolean pair: two tags rendering the
// same payload means duplicate requests and a stored tag that may not match
// the payload that actually worked.
func TestBoundariesRenderDistinctly(t *testing.T) {
	seen := map[string]string{}
	for _, nb := range OrderedBoundaries("1") {
		rendered := nb.Inject("1", "1=1")
		if prev, dup := seen[rendered]; dup {
			t.Fatalf("boundary %s renders identically to %s: %q", nb.Tag, prev, rendered)
		}
		seen[rendered] = nb.Tag
	}
}

func TestOrderedBoundariesNumericFirst(t *testing.T) {
	if got := OrderedBoundaries("42")[0].Tag; got != "numeric" {
		t.Fatalf("numeric value: first boundary = %s, want numeric", got)
	}
	if got := OrderedBoundaries("-3.5")[0].Tag; got != "numeric" {
		t.Fatalf("float value: first boundary = %s, want numeric", got)
	}
	if got := OrderedBoundaries("alice")[0].Tag; got != "single-quote" {
		t.Fatalf("text value: first boundary = %s, want single-quote", got)
	}
}

func TestUnionBoundaryNumeric(t *testing.T) {
	got := UnionBoundary("1", TagFor("numeric"), 3, 1, "tok")
	want := "1 UNION SELECT NULL,'tok',NULL-- -"
	if got != want {
		t.Fatalf("numeric UNION = %q, want %q", got, want)
	}
	got = UnionBoundary("alice", TagFor("single-quote"), 2, 0, "tok")
	want = "alice' UNION SELECT 'tok',NULL-- -"
	if got != want {
		t.Fatalf("string UNION = %q, want %q", got, want)
	}
}

func TestTagForSqParenKeepsSuffix(t *testing.T) {
	if got := TagFor("sq-paren").Inject("v", "1=1"); got != "v') AND (1=1)-- -" {
		t.Fatalf("sq-paren inject = %q", got)
	}
	if got := TagFor("quote-and").Inject("v", "1=1"); got != "v' AND '1'='1 AND (1=1)" {
		t.Fatalf("quote-and inject = %q", got)
	}
}
