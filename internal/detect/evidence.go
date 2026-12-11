package detect

// Evidence, not enthusiasm.
//
// Every technique in this file can be fooled by one thing: the target echoing
// our input back. A page that prints `?q=...` verbatim will "reflect" any marker
// we put in the payload, and will answer 200 to any syntactically broken clause
// because it never parsed it. That is how 3.2.2 reported a UNION injection with
// "14 columns, marker in column 1" on a parameter that touched no database.
//
// The primitives here make reflection and indifference observable, so a finding
// has to survive both:
//
//	canaryReflected  — is our own input echoed back? (then a marker proves nothing)
//	ignoresQuery     — does a deliberately broken clause look exactly like the
//	                   benign page? (then a 200 proves nothing)
//	plausibleColumnCount — is the ORDER BY answer discriminating at all?

import (
	"context"
	"fmt"
	"html"
	"net/url"
	"strings"

	"github.com/xqlmap/xqlmap/internal/target"
)

// canaryToken is a marker that survives URL-encoding and HTML-escaping
// untouched, so a hit means the value travelled through the response body
// rather than through our own encoding step.
func canaryToken() string { return "xqc" + randToken() }

// reflectionForms lists every way a target can echo a value back. If any of
// these appears in the page, that value is reflected and cannot serve as proof
// of execution.
func reflectionForms(v string) []string {
	forms := []string{
		v,
		url.QueryEscape(v),
		url.PathEscape(v),
		html.EscapeString(v),
	}
	// Also the double-encoded form: some frameworks echo an already-encoded
	// value into an href.
	forms = append(forms, url.QueryEscape(forms[1]))
	out := make([]string, 0, len(forms))
	seen := map[string]bool{}
	for _, f := range forms {
		if f == "" || seen[f] {
			continue
		}
		seen[f] = true
		out = append(out, f)
	}
	return out
}

// canaryReflected reports whether the target echoes this parameter back at all.
// It sends a benign value containing nothing SQL-like and looks for it in every
// common encoding. A reflected parameter is not automatically a false positive
// (plenty of injectable parameters are also echoed), but a marker found only in
// the reflected region is.
func (e *Engine) canaryReflected(ctx context.Context, t *target.Target, p target.Point) bool {
	if e.reflectKnown == nil {
		return false
	}
	key := reflectKey(t, p)
	e.mu.Lock()
	cached, ok := e.reflectKnown[key]
	e.mu.Unlock()
	if ok {
		return cached
	}
	tok := canaryToken()
	r := e.fire(ctx, t, p, p.Value+tok)
	hit := false
	if r != nil && r.Err == nil && len(r.Body) > 0 {
		body := string(r.Body)
		for _, form := range reflectionForms(tok) {
			if strings.Contains(body, form) {
				hit = true
				break
			}
		}
	}
	e.mu.Lock()
	e.reflectKnown[key] = hit
	e.mu.Unlock()
	if hit {
		e.Log.Infof("parameter %q reflects its input; markers alone will not be accepted as proof", p.Name)
	}
	return hit
}

func reflectKey(t *target.Target, p target.Point) string {
	return t.URL() + "|" + p.Location + "|" + p.Name
}

// markerProvesExecution is the single gate every marker-based technique goes
// through (UNION, stacked, inline). It answers one question: does this response
// prove that our SQL executed, or could the target simply be echoing us?
//
// The caller supplies the negative control that belongs to its own technique
// (wrong arity for UNION, a deliberately broken statement for stacked, a
// neutralised comment for inline). "The target ignored one broken clause" is not
// a reason to reject a marker: a real application may swallow malformed input
// and still execute a well-formed UNION.
func (e *Engine) markerProvesExecution(ctx context.Context, t *target.Target, p target.Point, body []byte, payloadValue, marker string, negativeOK bool) (bool, string) {
	s := string(body)
	if !strings.Contains(s, marker) {
		return false, "marker absent"
	}
	if !negativeOK {
		return false, "the negative control produced the marker too, so the marker does not prove execution"
	}
	if e.canaryReflected(ctx, t, p) {
		// The parameter echoes values back. Accept the marker only when it shows
		// up in a place the raw payload cannot reach: i.e. the payload text
		// itself is *not* in the body while the marker is. That pattern means
		// something parsed and re-rendered our input instead of copying it.
		if !containsAny(s, reflectionForms(payloadValue)) {
			return true, "marker present while the payload text is not reflected"
		}
		return false, "marker present, but the parameter reflects our input (reflection, not execution)"
	}
	return true, "marker present, absent from all negative controls"
}

// ignoresQuery reports whether a deliberately broken clause produces the same
// page as a benign value. If it does, the parameter is not reaching a SQL
// parser at all, and every "no error, so it worked" conclusion is invalid.
func (e *Engine) ignoresQuery(ctx context.Context, t *target.Target, p target.Point) bool {
	if e.ignoresKnown == nil {
		return false
	}
	key := reflectKey(t, p)
	// The caches are shared by techniques that run in parallel goroutines.
	e.mu.Lock()
	cached, ok := e.ignoresKnown[key]
	e.mu.Unlock()
	if ok {
		return cached
	}
	// The probe opens a paren nobody closes, which no database accepts, and
	// carries no quote characters of its own.
	broken := p.Value + "' AND (1=1"
	rb := e.fire(ctx, t, p, broken)
	// Benign reference: the untouched value.
	ro := e.fire(ctx, t, p, p.Value)
	same := false
	if rb != nil && ro != nil && rb.Err == nil && ro.Err == nil {
		same = rb.Status == ro.Status && rb.Hash == ro.Hash
		if !same && rb.Status == ro.Status && rb.Len == ro.Len {
			// Same status and size with a different hash is still "no visible
			// difference" for detection purposes.
			same = abs(rb.Len-ro.Len) == 0
		}
	}
	e.mu.Lock()
	e.ignoresKnown[key] = same
	e.mu.Unlock()
	if same {
		e.Log.Infof("parameter %q answers identically to broken SQL; structural probes cannot prove injection here", p.Name)
	}
	return same
}

// plausibleColumnCount rejects the saturation pattern: if the ORDER BY ladder
// never breaks before its ceiling, the target is not evaluating the clause and
// the count is meaningless.
func plausibleColumnCount(cols, ceiling int, broke bool) bool {
	if !broke {
		return false
	}
	return cols >= 1 && cols < ceiling
}

func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if sub != "" && strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// describeRejection turns a rejection reason into the log line the operator sees
// when a finding is downgraded. Silence is what made 3.2.2 look confident.
func (e *Engine) describeRejection(technique, param, reason string) {
	e.Log.Infof("%s on %q not reported: %s", technique, param, reason)
}

func (e *Engine) initEvidence() {
	if e.reflectKnown == nil {
		e.reflectKnown = map[string]bool{}
	}
	if e.ignoresKnown == nil {
		e.ignoresKnown = map[string]bool{}
	}
}

var _ = fmt.Sprintf
