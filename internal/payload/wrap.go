package payload

import (
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

// Wrapper applies the flags that change a payload's *encoding* rather than its
// syntax: a target that base64-decodes its parameter, or one that only accepts
// URL-safe base64, needs the payload in that alphabet before it is sent.
type Wrapper struct {
	// Base64 wraps every payload as base64 (`--base64-parameter`).
	Base64 bool
	// Base64Safe uses the URL-safe alphabet and drops padding (`--base64-safe`),
	// which is what a token-shaped parameter expects.
	Base64Safe bool
	// SkipURLEncode sends the payload without percent-encoding
	// (`--skip-url-encode`); the transport would otherwise normalize it.
	SkipURLEncode bool
	// SkipXMLEncode avoids escaping `<`/`>` for an XML body.
	SkipXMLEncode bool
	// BinaryFields lists parameters that carry binary data (`--binary-fields`);
	// their payload is wrapped in a hex literal so the back end sees bytes.
	BinaryFields []string
}

// Apply wraps the payload for parameter `param`.
func (w Wrapper) Apply(payload, param string) string {
	if w.Base64 || w.Base64Safe {
		if w.Base64Safe {
			return base64.RawURLEncoding.EncodeToString([]byte(payload))
		}
		return base64.StdEncoding.EncodeToString([]byte(payload))
	}
	for _, f := range w.BinaryFields {
		if strings.EqualFold(f, param) {
			hexed := fmt.Sprintf("%x", []byte(payload))
			return "0x" + hexed
		}
	}
	return payload
}

// Unwrap decodes what a wrapped payload returned, so extraction still reads text.
func (w Wrapper) Unwrap(value string) string {
	v := strings.TrimSpace(value)
	if !(w.Base64 || w.Base64Safe) {
		return value
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding} {
		if b, err := enc.DecodeString(v); err == nil {
			return string(b)
		}
	}
	return value
}

// invalidValue renders the `--invalid-bignum/--invalid-logical/--invalid-string`
// replacements. They exist because a target may reject an arithmetic
// comparison but accept a lexical one, and vice versa.
func invalidValue(kind string) (string, bool) {
	switch strings.ToLower(kind) {
	case "invalid-bignum":
		return "9999999999999999999", true
	case "invalid-logical":
		return "1 AND 1=2", true
	case "invalid-string":
		return "'x'", true
	}
	return "", false
}

// RewriteInvalid maps the probe `AND 1=<n>` onto the requested invalid form.
// Returns the original payload when no rewrite applies.
func RewriteInvalid(payload, kind string) string {
	val, ok := invalidValue(kind)
	if !ok {
		return payload
	}
	re := regexp.MustCompile(`(?i)\bAND\s+1\s*=\s*[0-9]+`)
	if !re.MatchString(payload) {
		return payload
	}
	return re.ReplaceAllString(payload, "AND "+val)
}
