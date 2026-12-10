package detect

import (
	"strings"

	"github.com/xqlmap/xqlmap/internal/cli"
)

// Heuristics is what `--smart`, `--skip-heuristics` and `--extensive-fp` decide:
// how much the engine is allowed to guess before it starts sending payloads.
//
// The distinction matters because a guess that is wrong is a request that is
// wasted (slow) or a WAF entry that is written (noisy).
type Heuristics struct {
	// Smart lets the engine narrow the technique set from the first responses
	// (`--smart`): an error page that mentions MySQL skips the dialect probes.
	Smart bool
	// Skip disables the guesswork (`--skip-heuristics`): every technique runs,
	// which is slower but cannot miss a target because of a wrong guess.
	Skip bool
	// Extensive fingerprints the DBMS with more probes (`--extensive-fp`), which
	// is the honest answer to "are you sure it is MariaDB?".
	Extensive bool
}

// BuildHeuristics reads the flags.
func BuildHeuristics(o *cli.Options) Heuristics {
	return Heuristics{
		Smart:     rawTruthy(o.Raw["smart"]),
		Skip:      rawTruthy(o.Raw["skip-heuristics"]),
		Extensive: rawTruthy(o.Raw["extensive-fp"]),
	}
}

// AllowsNarrowing reports whether a heuristic may drop a technique.
func (h Heuristics) AllowsNarrowing() bool { return h.Smart && !h.Skip }

// FingerprintDepth is how many dialect probes to send: the extensive run asks
// every dialect, the default stops at the first strong match.
func (h Heuristics) FingerprintDepth() int {
	if h.Extensive {
		return 100
	}
	return 1
}

// parseErrorsFlag reports whether `--parse-errors` wants DBMS error messages in
// the output: they are the fastest diagnostic when a payload is rejected.
func parseErrorsFlag(o *cli.Options) bool { return rawTruthy(o.Raw["parse-errors"]) }

// ErrorSnippet pulls the interesting part out of a response body for
// `--parse-errors`: the first line that names a database error.
func ErrorSnippet(body string) string {
	lower := strings.ToLower(body)
	for _, marker := range []string{"sql syntax", "mysql", "postgresql", "ora-", "microsoft ole db",
		"unclosed quotation", "odbc", "sqlite", "syntax error"} {
		if i := strings.Index(lower, marker); i >= 0 {
			start := i
			for start > 0 && body[start-1] != '\n' && body[start-1] != '>' {
				start--
			}
			end := i
			for end < len(body) && body[end] != '\n' && body[end] != '<' {
				end++
			}
			if end-start > 200 {
				end = start + 200
			}
			return strings.TrimSpace(body[start:end])
		}
	}
	return ""
}
