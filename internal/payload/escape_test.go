package payload

import "testing"

func TestNoEscapeSendsThePayloadVerbatim(t *testing.T) {
	p := `1' AND '1'='1`
	if got := (Escaper{NoEscape: true, Escape: HTMLEscape}).Apply(p); got != p {
		t.Errorf("--no-escape must send the payload unchanged, got %q", got)
	}
}

func TestEscaperAppliesTheHookByDefault(t *testing.T) {
	p := `1' AND "1"`
	got := (Escaper{Escape: HTMLEscape}).Apply(p)
	if got == p {
		t.Fatal("the escape hook was not applied")
	}
	if got != `1&#39; AND &quot;1&quot;` {
		t.Errorf("unexpected escaping: %q", got)
	}
}

func TestZeroEscaperIsPassThrough(t *testing.T) {
	if got := (Escaper{}).Apply("x"); got != "x" {
		t.Errorf("zero value must not transform payloads, got %q", got)
	}
}
