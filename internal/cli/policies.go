package cli

import (
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Policies are the flags that describe how a run should behave over time and
// under failure, resolved into values the engine can act on. Keeping the
// resolution here (rather than scattering string comparisons through the
// pipeline) is what makes each flag testable on its own.

// TimeLimit returns the wall-clock budget from --time-limit (seconds), or 0.
func (o *Options) TimeLimit() (time.Duration, error) {
	raw := strings.TrimSpace(o.Raw["time-limit"])
	if raw == "" {
		return 0, nil
	}
	var secs int
	if _, err := fmt.Sscanf(raw, "%d", &secs); err != nil || secs <= 0 {
		return 0, fmt.Errorf("--time-limit must be a positive number of seconds, got %q", raw)
	}
	return time.Duration(secs) * time.Second, nil
}

// Scope restricts which URLs a scan may touch (`--scope`). A regex that does not
// compile is a usage error: silently scanning everything would be the opposite
// of what the flag asks for.
func (o *Options) Scope() (func(string) bool, error) {
	pat := strings.TrimSpace(o.Raw["scope"])
	if pat == "" {
		return func(string) bool { return true }, nil
	}
	re, err := compileLoose(pat)
	if err != nil {
		return nil, fmt.Errorf("--scope is not a valid pattern: %w", err)
	}
	return func(u string) bool { return re.MatchString(u) }, nil
}

// SafePost reports whether --safe-post asks for the safe URL to be fetched with
// POST instead of GET.
func (o *Options) SafePost() bool { return truthyOpt(o.Raw["safe-post"]) }

// Cleanup reports whether --cleanup should remove everything the run wrote
// locally on exit.
func (o *Options) Cleanup() bool { return truthyOpt(o.Raw["cleanup"]) }

// SkipURLEncode reports --skip-url-encode: payloads go out as written.
func (o *Options) SkipURLEncode() bool { return truthyOpt(o.Raw["skip-url-encode"]) }

// SkipXMLEncode reports --skip-xml-encode.
func (o *Options) SkipXMLEncode() bool { return truthyOpt(o.Raw["skip-xml-encode"]) }

// Forms reports --forms.
func (o *Options) Forms() bool { return truthyOpt(o.Raw["forms"]) }

// CrawlDepth returns --crawl-depth, defaulting to the spider's own default.
func (o *Options) CrawlDepth() (int, error) {
	raw := strings.TrimSpace(o.Raw["crawl-depth"])
	if raw == "" {
		return o.SpiderDepth, nil
	}
	var n int
	if _, err := fmt.Sscanf(raw, "%d", &n); err != nil || n < 1 || n > 10 {
		return 0, fmt.Errorf("--crawl-depth must be 1..10, got %q", raw)
	}
	return n, nil
}

// CrawlExclude returns the URL patterns --crawl-exclude keeps the spider away from.
func (o *Options) CrawlExclude() []string {
	var out []string
	for _, p := range strings.FieldsFunc(o.Raw["crawl-exclude"], func(r rune) bool { return r == ',' || r == ' ' }) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// ParamDel and CookieDel expose the delimiters the target uses. Both are applied
// when a target is parsed, so a non-standard delimiter still yields points.
func (o *Options) ParamDel() string  { return defaultDelim(o.Raw["param-del"]) }
func (o *Options) CookieDel() string { return defaultDelim(o.Raw["cookie-del"]) }

func defaultDelim(s string) string {
	if s == "" {
		return "&"
	}
	return s
}

// Encoding returns the --encoding name, defaulting to utf-8.
func (o *Options) Encoding() string {
	if s := strings.TrimSpace(o.Raw["encoding"]); s != "" {
		return s
	}
	return "utf-8"
}

// compileLoose compiles a pattern, tolerating the escaping people use on a shell
// command line (a `\.` written for a literal dot).
func compileLoose(pat string) (*regexp.Regexp, error) { return regexp.Compile(pat) }

// truthyOpt reads a boolean out of the compatibility store, where a bare flag is
// "true" and an explicit `=false` must stay false.
func truthyOpt(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}
