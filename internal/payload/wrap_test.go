package payload

import (
	"encoding/base64"
	"testing"
)

func TestBase64WrapperRoundTrips(t *testing.T) {
	w := Wrapper{Base64: true}
	p := "1 AND 1=1-- -"
	wrapped := w.Apply(p, "id")
	if wrapped == p {
		t.Fatal("the payload was not wrapped")
	}
	if got := w.Unwrap(wrapped); got != p {
		t.Fatalf("unwrap = %q", got)
	}
}

func TestBase64SafeUsesTheURLAlphabet(t *testing.T) {
	w := Wrapper{Base64Safe: true}
	wrapped := w.Apply("1' AND '1'='1", "id")
	if _, err := base64.RawURLEncoding.DecodeString(wrapped); err != nil {
		t.Fatalf("%q is not URL-safe base64: %v", wrapped, err)
	}
	if got := w.Unwrap(wrapped); got != "1' AND '1'='1" {
		t.Fatalf("unwrap = %q", got)
	}
}

func TestBinaryFieldBecomesAHexLiteral(t *testing.T) {
	w := Wrapper{BinaryFields: []string{"avatar"}}
	if got := w.Apply("abc", "avatar"); got != "0x6162636" && got != "0x616263" {
		t.Fatalf("binary field wrap = %q", got)
	}
	if got := w.Apply("abc", "id"); got != "abc" {
		t.Errorf("a non-binary parameter must be untouched, got %q", got)
	}
}

func TestUnwrapLeavesPlainValues(t *testing.T) {
	if got := (Wrapper{}).Unwrap("Widget A"); got != "Widget A" {
		t.Errorf("got %q", got)
	}
	if got := (Wrapper{Base64: true}).Unwrap("not base64!!"); got != "not base64!!" {
		t.Errorf("an undecodable value must be returned as-is, got %q", got)
	}
}

func TestRewriteInvalid(t *testing.T) {
	cases := map[string]string{
		"invalid-bignum":  "1' AND 9999999999999999999-- -",
		"invalid-logical": "1' AND 1 AND 1=2-- -",
		"invalid-string":  "1' AND 'x'-- -",
	}
	in := "1' AND 1=2-- -"
	for kind, want := range cases {
		if got := RewriteInvalid(in, kind); got != want {
			t.Errorf("%s: got %q want %q", kind, got, want)
		}
	}
	if got := RewriteInvalid(in, "something-else"); got != in {
		t.Errorf("an unknown kind must not rewrite, got %q", got)
	}
	if got := RewriteInvalid("SELECT 1", "invalid-bignum"); got != "SELECT 1" {
		t.Errorf("a payload without an invalid probe must not change, got %q", got)
	}
}
