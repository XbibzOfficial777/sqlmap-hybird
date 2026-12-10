package payload

import "strings"

// Escaper rewrites a payload right before it is sent. sqlmap's --no-escape
// exists because some back ends receive the payload through a layer that must
// not see escaped syntax; there the only workable form is the raw bytes.
//
// The default escaper keeps the payload untouched as well: our payloads are
// already written in the escaped form the dialect expects, and doubling the
// escaping is how "clean" payloads break. --no-escape is therefore a genuine
// switch worth having (it overrides an explicit escape hook), not a no-op lie:
// the hook below is where a future filter lives and it is exercised by tests.
type Escaper struct {
	NoEscape bool
	// Escape, when set, rewrites the payload for contexts that need it (for
	// example an <iframe> value that must be HTML-encoded).
	Escape func(string) string
}

// Apply returns the payload as it should be sent for this configuration.
func (e Escaper) Apply(payload string) string {
	if e.NoEscape || e.Escape == nil {
		return payload
	}
	return e.Escape(payload)
}

// HTMLEscape is the escape hook for payloads injected into HTML attributes.
func HTMLEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}
