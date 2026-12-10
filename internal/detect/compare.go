package detect

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/httpx"
)

// Matcher decides which of two responses is the "true" one. Without it the
// engine compares length and hash, which fails on pages whose true and false
// branches happen to be the same size — the exact case sqlmap solves with
// --string / --not-string / --regexp / --code.
type Matcher struct {
	// String marks the true branch by a marker that appears only in it.
	String string
	// NotString marks it by a marker that is present in the false branch and
	// therefore missing from the true one.
	NotString string
	// Regexp is a pattern that appears only in the true response.
	Regexp *regexp.Regexp
	// Code requires this HTTP status for the true branch.
	Code int
	// TextOnly strips tags before matching (--text-only).
	TextOnly bool
	// Titles matches against the <title> only (--titles).
	Titles bool
}

// BuildMatcher compiles the comparison flags. An invalid pattern is a usage
// error, not a silent fallback to length comparison.
func BuildMatcher(o *cli.Options) (*Matcher, error) {
	m := &Matcher{
		String:    o.Raw["string"],
		NotString: o.Raw["not-string"],
		TextOnly:  rawTruthy(o.Raw["text-only"]),
		Titles:    rawTruthy(o.Raw["titles"]),
	}
	if p := o.Raw["regexp"]; p != "" {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("--regexp is not a valid pattern: %w", err)
		}
		m.Regexp = re
	}
	if v := o.Raw["code"]; v != "" {
		var n int
		if _, err := fmt.Sscanf(v, "%d", &n); err != nil || n < 100 || n > 599 {
			return nil, fmt.Errorf("--code must be an HTTP status, got %q", v)
		}
		m.Code = n
	}
	return m, nil
}

// Active reports whether the user pinned the true branch explicitly.
func (m *Matcher) Active() bool {
	return m != nil && (m.String != "" || m.NotString != "" || m.Regexp != nil || m.Code != 0)
}

// IsTrue reports whether r is the true branch. ok is false when no criterion
// applies, which tells the caller to fall back to the structural comparison.
func (m *Matcher) IsTrue(r *httpx.Response) (yes bool, ok bool) {
	if !m.Active() || r == nil {
		return false, false
	}
	if m.Code != 0 && r.Status != m.Code {
		return false, true
	}
	body := string(r.Body)
	if m.Titles {
		body = titleOf(body)
	}
	if m.TextOnly {
		body = stripTags(body)
	}
	switch {
	case m.Regexp != nil:
		return m.Regexp.MatchString(body), true
	case m.String != "":
		return strings.Contains(body, m.String), true
	case m.NotString != "":
		return !strings.Contains(body, m.NotString), true
	case m.Code != 0:
		return r.Status == m.Code, true
	}
	return false, false
}

// Holds reports a shortcut for flags that only narrow the search: --text-only
// and --titles without an explicit criterion change the default comparison's
// input, so they are handled by Body(). Kept for symmetry in tests.
func (m *Matcher) Holds(r *httpx.Response) bool {
	yes, ok := m.IsTrue(r)
	return ok && yes
}

func stripTags(s string) string {
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
		case r == '>' && depth > 0:
			depth--
			// A tag boundary is a word boundary: "<b>in" must not become "bin".
			b.WriteByte(' ')
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

func titleOf(s string) string {
	i := strings.Index(strings.ToLower(s), "<title>")
	if i < 0 {
		return ""
	}
	rest := s[i+len("<title>"):]
	j := strings.Index(strings.ToLower(rest), "</title>")
	if j < 0 {
		return ""
	}
	return strings.TrimSpace(rest[:j])
}

// rawTruthy converts a compatibility-store value to a boolean.
func rawTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}
