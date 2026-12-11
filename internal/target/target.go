// Package target models an injection point: a URL (or POST body) plus the
// parameters that can be mutated, with helpers to substitute one parameter at
// a time while leaving the rest byte-identical.
package target

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Point is a single injectable parameter.
type Point struct {
	Name     string
	Value    string
	Location string // "GET" | "POST" | "COOKIE"
}

// Target is one endpoint under test.
type Target struct {
	Raw    string
	Scheme string
	Host   string
	Path   string
	Query  url.Values
	Post   url.Values
	Points []Point
	Method string
	Base   string // scheme://host
}

// Parse builds a Target and extracts its injection points. It splits with the
// standard `&`/`;` delimiters; ParseWithDelims is the variant for applications
// that use their own (sqlmap's --param-del / --cookie-del).
func Parse(raw, method, postData, cookie, only, skip string) (*Target, error) {
	return ParseWithDelims(raw, method, postData, cookie, only, skip, "", "")
}

// ParseWithDelims parses a target using explicit parameter and cookie
// delimiters ("" means the defaults). The split has to happen here, at parse
// time: re-splitting afterwards cannot find parameters that the standard parse
// already merged into one name.
func ParseWithDelims(raw, method, postData, cookie, only, skip, paramDel, cookieDel string) (*Target, error) {
	if paramDel == "" {
		paramDel = "&"
	}
	if cookieDel == "" {
		cookieDel = ";"
	}
	for _, d := range []struct{ flag, val string }{{"--param-del", paramDel}, {"--cookie-del", cookieDel}} {
		if len(d.val) != 1 || strings.ContainsAny(d.val, "=?#") {
			return nil, fmt.Errorf("%s must be a single separator character, got %q", d.flag, d.val)
		}
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid URL %q: %w", raw, err)
	}
	if u.Scheme == "" {
		u.Scheme = "https"
	}
	if u.Host == "" {
		return nil, fmt.Errorf("invalid URL %q: missing host", raw)
	}
	t := &Target{
		Raw: raw, Scheme: u.Scheme, Host: u.Host, Path: u.EscapedPath(),
		Query: splitPairs(u.RawQuery, paramDel), Method: strings.ToUpper(method),
		Base: u.Scheme + "://" + u.Host,
	}
	if t.Path == "" {
		t.Path = "/"
	}
	if postData != "" {
		if pv := splitPairs(postData, paramDel); len(pv) > 0 {
			t.Post = pv
			if t.Method == "" || t.Method == "GET" {
				t.Method = "POST"
			}
		}
	}
	allow := set(only)
	deny := set(skip)

	for _, k := range sortedKeys(t.Query) {
		if !allowed(k, allow, deny) {
			continue
		}
		t.Points = append(t.Points, Point{Name: k, Value: t.Query.Get(k), Location: "GET"})
	}
	for _, k := range sortedKeys(t.Post) {
		if !allowed(k, allow, deny) {
			continue
		}
		t.Points = append(t.Points, Point{Name: k, Value: t.Post.Get(k), Location: "POST"})
	}
	if cookie != "" {
		for _, part := range strings.Split(cookie, cookieDel) {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if !ok || !allowed(strings.TrimSpace(k), allow, deny) {
				continue
			}
			t.Points = append(t.Points, Point{Name: strings.TrimSpace(k), Value: v, Location: "COOKIE"})
		}
	}
	if len(t.Points) == 0 {
		return nil, fmt.Errorf("no injectable parameters found in %q", raw)
	}
	return t, nil
}

// splitPairs splits "a=1<b>c=2" with an explicit delimiter, URL-decoding both
// sides the way url.ParseQuery does.
func splitPairs(raw, delim string) url.Values {
	vals := url.Values{}
	if raw == "" {
		return vals
	}
	for _, pair := range strings.Split(raw, delim) {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, v, ok := strings.Cut(pair, "=")
		if !ok {
			continue
		}
		if dk, err := url.QueryUnescape(k); err == nil {
			k = dk
		}
		if dv, err := url.QueryUnescape(v); err == nil {
			v = dv
		}
		if k = strings.TrimSpace(k); k != "" {
			vals.Add(k, v)
		}
	}
	return vals
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			m[x] = true
		}
	}
	return m
}

func allowed(name string, allow, deny map[string]bool) bool {
	if deny[name] {
		return false
	}
	if len(allow) == 0 {
		return true
	}
	return allow[name]
}

func sortedKeys(v url.Values) []string {
	keys := make([]string, 0, len(v))
	for k := range v {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// URLWith returns the request URL with `p` replaced by `value` (and all other
// parameters untouched, in a deterministic order so responses are comparable).
func (t *Target) URLWith(p Point, value string) string {
	if p.Location == "GET" {
		q := url.Values{}
		for k, vs := range t.Query {
			q[k] = append([]string(nil), vs...)
		}
		q.Set(p.Name, value)
		return t.Base + t.Path + "?" + q.Encode()
	}
	// POST/COOKIE injection keeps the URL intact; the body carries the payload.
	if p.Location == "COOKIE" {
		q := url.Values{}
		for k, vs := range t.Query {
			q[k] = append([]string(nil), vs...)
		}
		u := t.Base + t.Path
		if len(q) > 0 {
			u += "?" + q.Encode()
		}
		return u
	}
	return t.URL()
}

// URL is the untouched request URL.
func (t *Target) URL() string {
	if len(t.Query) == 0 {
		return t.Base + t.Path
	}
	return t.Base + t.Path + "?" + t.Query.Encode()
}

// BodyWith returns the POST body with `p` set to value.
func (t *Target) BodyWith(p Point, value string) string {
	if t.Post == nil {
		return ""
	}
	q := url.Values{}
	for k, vs := range t.Post {
		q[k] = append([]string(nil), vs...)
	}
	q.Set(p.Name, value)
	return q.Encode()
}

// CookieWith returns the cookie header with `p` set to value.
func (t *Target) CookieWith(p Point, base string, value string) string {
	parts := strings.Split(base, ";")
	out := make([]string, 0, len(parts))
	found := false
	for _, part := range parts {
		part = strings.TrimSpace(part)
		k, _, ok := strings.Cut(part, "=")
		if ok && strings.TrimSpace(k) == p.Name {
			out = append(out, k+"="+value)
			found = true
			continue
		}
		if part != "" {
			out = append(out, part)
		}
	}
	if !found {
		out = append(out, p.Name+"="+value)
	}
	return strings.Join(out, "; ")
}

// Request renders (url, body, cookie, extraHeaders) for one mutated parameter.
func (t *Target) Request(p Point, value, cookieHeader string) (string, string, string) {
	switch p.Location {
	case "POST":
		return t.URL(), t.BodyWith(p, value), cookieHeader
	case "COOKIE":
		return t.URL(), t.BodyWith(p, t.Post.Get(p.Name)), t.CookieWith(p, cookieHeader, value)
	default:
		return t.URLWith(p, value), t.BodyWith(p, ""), cookieHeader
	}
}

// Duplicate appends `name=value` a second time, which is what HTTP parameter
// pollution (--hpp) does: a backend that joins duplicate parameters then sees
// the injected expression twice and evaluates it.
func Duplicate(rawURL, body, name, value string) (string, string) {
	pair := url.QueryEscape(name) + "=" + url.QueryEscape(value)
	if body != "" {
		return rawURL, body + "&" + pair
	}
	sep := "?"
	if strings.Contains(rawURL, "?") {
		sep = "&"
	}
	return rawURL + sep + pair, body
}

// String is a stable human label: method + url + params.
func (t *Target) String() string {
	var names []string
	for _, p := range t.Points {
		names = append(names, p.Location+":"+p.Name)
	}
	return fmt.Sprintf("%s %s [%s]", t.Method, t.URL(), strings.Join(names, " "))
}

// FilterParams applies the parameter-selection flags:
//
//	--test-parameter  names to test, even when they look static
//	--param-filter    "name=value" style narrowing (value substring match)
//	--skip            names never to test
//	--skip-static     drop parameters whose value does not look user-supplied
//
// The filters are applied together and the result must be non-empty; silently
// testing nothing would look like "the target is clean".
func (t *Target) FilterParams(testParam, paramFilter, skip string, skipStatic bool) error {
	allow := set(testParam)
	if len(allow) > 0 {
		kept := t.Points[:0]
		for _, p := range t.Points {
			if allow[p.Name] {
				kept = append(kept, p)
			}
		}
		t.Points = kept
	}
	if paramFilter != "" {
		name, want, hasVal := strings.Cut(paramFilter, "=")
		kept := t.Points[:0]
		for _, p := range t.Points {
			if !strings.EqualFold(p.Name, strings.TrimSpace(name)) {
				kept = append(kept, p)
				continue
			}
			if !hasVal || strings.Contains(p.Value, want) {
				kept = append(kept, p)
			}
		}
		t.Points = kept
	}
	if skipStatic {
		kept := t.Points[:0]
		for _, p := range t.Points {
			if !looksStatic(p) {
				kept = append(kept, p)
			}
		}
		t.Points = kept
	}
	if len(t.Points) == 0 {
		return fmt.Errorf("no parameter left after --test-parameter/--param-filter/--skip/--skip-static")
	}
	return nil
}

// looksStatic reports a parameter that carries a fixed token rather than user
// input: a long hex/base64 blob, a hash, a version string or an empty value.
func looksStatic(p Point) bool {
	v := strings.TrimSpace(p.Value)
	if v == "" || v == "0" || strings.EqualFold(v, "true") || strings.EqualFold(v, "false") {
		return true
	}
	// A long run of hex or base64 characters is a session id, not an operand.
	if len(v) >= 16 && isSymmetricAlphabet(v, "0123456789abcdefABCDEF") {
		return true
	}
	if len(v) >= 24 && isSymmetricAlphabet(v, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ+/=-_") {
		return true
	}
	return false
}

func isSymmetricAlphabet(s, alphabet string) bool {
	for _, r := range s {
		if !strings.ContainsRune(alphabet, r) {
			return false
		}
	}
	return true
}

// WithParamExclude drops injection points whose name matches the --param-exclude
// pattern. Applied after Parse so the parser stays a pure function of its
// arguments, and so callers that re-parse a finding do not lose their filter.
func (t *Target) WithParamExclude(pattern string) error {
	if pattern == "" {
		return nil
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return fmt.Errorf("--param-exclude is not a valid pattern: %w", err)
	}
	kept := t.Points[:0]
	for _, p := range t.Points {
		if !re.MatchString(p.Name) {
			kept = append(kept, p)
		}
	}
	t.Points = kept
	if len(t.Points) == 0 {
		return fmt.Errorf("every parameter is excluded by --param-exclude=%q", pattern)
	}
	return nil
}
