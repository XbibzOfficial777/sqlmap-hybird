// Package obfuscate is the structural counterpart of `--tamper`: instead of
// string replacement it rewrites the SQL token by token, so it can never
// corrupt a string literal or a versioned comment.
//
// The public tramper-compatible face is `Engine.Chain`, which turns a list of
// strategy names (usable in `--tamper=` just like classic scripts) into an
// ordered structural pipeline.
package obfuscate

import (
	"fmt"
	"strings"
	"sync"

	"github.com/xqlmap/xqlmap/internal/kernel"
)

// Strategy is one named structural transform.
type Strategy struct {
	Name  string
	Apply func(sql, dbms string) (string, error)
	// Strength 0..10 feeds the escalation ladder.
	Strength int
}

// Engine applies an ordered strategy chain.
type Engine struct {
	mu    sync.RWMutex
	DBMS  string
	names []string
}

// SetDBMS updates the dialect after fingerprinting; strategies that are
// dialect-specific (versioned comments are MySQL-only) gate on it.
func (e *Engine) SetDBMS(dbms string) {
	e.mu.Lock()
	e.DBMS = strings.ToLower(dbms)
	e.mu.Unlock()
}

func (e *Engine) dbms() string {
	e.mu.RLock()
	defer e.mu.RUnlock()
	return e.DBMS
}

// New builds an engine for a dialect and a chain of strategy names.
func New(dbms string, chain []string) *Engine {
	return &Engine{DBMS: strings.ToLower(dbms), names: append([]string{}, chain...)}
}

// Structural strategy names, usable anywhere a tamper name is accepted.
const (
	NameCaseRandom   = "struct:case"
	NameCaseUpper    = "struct:upper"
	NameCaseLower    = "struct:lower"
	NameSpaceComment = "struct:spaces"
	NameSpaceHash    = "struct:spaces-hash"
	NameSpaceDash    = "struct:spaces-dash"
	NameVersioned    = "struct:versioned"
	NameHexStrings   = "struct:hex"
	NameSplitStrings = "struct:split"
	NameCollapse     = "struct:collapse"
)

// alias maps short/legacy spellings onto canonical strategy names. A short
// alias only resolves when it is unambiguous, so it can never steal a classic
// tamper script's name (space2comment, randomcase, ...) from the Rust registry.
var alias = map[string]string{
	"struct":      NameCaseRandom,
	"uppercase":   NameCaseUpper,
	"lowercase":   NameCaseLower,
	"spaces":      NameSpaceComment,
	"spaces-hash": NameSpaceHash,
	"spaces-dash": NameSpaceDash,
	"versioned":   NameVersioned,
	"hex":         NameHexStrings,
	"split":       NameSplitStrings,
	"collapse":    NameCollapse,
}

// Strategies lists every structural strategy with its strength.
func Strategies() []Strategy {
	noop := func(s, _ string) (string, error) { return s, nil }
	_ = noop
	mk := func(name, caseMode string, spaces bool, style string, versioned bool, hex, split, collapse bool, strength int) Strategy {
		return Strategy{
			Name:     name,
			Strength: strength,
			Apply: func(sql, dbms string) (string, error) {
				if versioned && dbms != "" && dbms != "mysql" && dbms != "mariadb" {
					return "", fmt.Errorf("struct:versioned is MySQL-only, target dialect is %s", dbms)
				}
				// `space` strategies move a normalised copy of the payload, so
				// they also collapse whitespace first — otherwise a payload
				// containing a newline keeps it and nothing is rewritten.
				r, err := kernel.RewriteSQL(sql, kernel.RewriteOpts{
					KeywordCase:      caseMode,
					CommentSpaces:    spaces,
					CommentStyle:     style,
					VersionedComment: versioned,
					VersionNumber:    "50000",
					HexStrings:       hex,
					SplitStrings:     split,
					DBMS:             dbms,
					CollapseWS:       spaces || collapse,
				})
				if err != nil {
					return "", err
				}
				return r.SQL, nil
			},
		}
	}
	return []Strategy{
		mk(NameCaseRandom, "random", false, "", false, false, false, false, 2),
		mk(NameCaseUpper, "upper", false, "", false, false, false, false, 1),
		mk(NameCaseLower, "lower", false, "", false, false, false, false, 1),
		mk(NameSpaceComment, "", true, "block", false, false, false, false, 3),
		mk(NameSpaceHash, "", true, "hash", false, false, false, false, 4),
		mk(NameSpaceDash, "", true, "dash", false, false, false, false, 4),
		mk(NameVersioned, "random", true, "block", true, false, false, false, 6),
		mk(NameHexStrings, "", false, "", false, true, false, false, 5),
		mk(NameSplitStrings, "", false, "", false, false, true, false, 5),
		mk(NameCollapse, "", false, "", false, false, false, true, 1),
	}
}

// lookup resolves a strategy by name. Only the canonical "struct:..." names and
// explicit aliases resolve here; anything else belongs to the classic tamper
// registry, so the two namespaces never shadow each other.
func lookup(name, dbms string) (func(string) (string, error), bool) {
	n := strings.ToLower(strings.TrimSpace(name))
	if !strings.HasPrefix(n, "struct:") {
		// short aliases are honoured only when they are unambiguous
		alt, ok := alias[n]
		if !ok {
			return nil, false
		}
		n = alt
	}
	for _, s := range Strategies() {
		if strings.EqualFold(s.Name, n) {
			st := s
			return func(in string) (string, error) { return st.Apply(in, dbms) }, true
		}
	}
	return nil, false
}

// IsStructural reports whether a name is handled here (callers can then skip
// the classic Rust tamper registry for it).
func IsStructural(name string) bool {
	_, ok := lookup(name, "")
	return ok
}

// Apply runs the chain over one payload.
func (e *Engine) Apply(sql string) (string, error) {
	cur := sql
	for _, n := range e.names {
		fn, ok := lookup(n, e.dbms())
		if !ok {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(n)), "struct:") {
				return cur, fmt.Errorf("unknown structural strategy %q", n)
			}
			continue // classic tamper name: handled by the caller
		}
		next, err := fn(cur)
		if err != nil {
			return cur, fmt.Errorf("strategy %s: %w", n, err)
		}
		cur = next
	}
	return cur, nil
}

// Split separates structural strategy names from classic tamper names.
func Split(chain []string) (structural, classic []string) {
	for _, n := range chain {
		if IsStructural(n) || strings.HasPrefix(strings.ToLower(strings.TrimSpace(n)), "struct:") {
			structural = append(structural, n)
		} else {
			classic = append(classic, n)
		}
	}
	return
}
