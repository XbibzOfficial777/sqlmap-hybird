package enum

import (
	"strconv"
	"strings"
	"sync"
)

// frequentChars are the characters a database value is most likely to start
// with or contain. `--predict-output` tries them first: a single request per
// guess is cheaper than a binary search when the guess is right.
const frequentChars = "abcdefghijklmnopqrstuvwxyz0123456789@._- "

// OracleCache answers repeated identical oracle questions from memory. Blind
// extraction re-asks the same predicate surprisingly often (once per candidate
// on a restart, twice per binary-search step); `--optimize` promises not to pay
// for that twice.
type OracleCache struct {
	mu sync.Mutex
	m  map[string]bool
	// hits counts the requests saved, reported in the scan summary.
	hits int
}

// NewOracleCache builds a cache sized for one extraction.
func NewOracleCache() *OracleCache { return &OracleCache{m: map[string]bool{}} }

// Get returns the cached answer for a predicate.
func (c *OracleCache) Get(key string) (bool, bool) {
	if c == nil {
		return false, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	v, ok := c.m[key]
	if ok {
		c.hits++
	}
	return v, ok
}

// Put records an answer.
func (c *OracleCache) Put(key string, v bool) {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.m[key] = v
	c.mu.Unlock()
}

// Hits reports how many requests the cache avoided.
func (c *OracleCache) Hits() int {
	if c == nil {
		return 0
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hits
}

// charRange returns the inclusive [lo, hi] byte range `--first-char/--last-char`
// want searched, defaulting to the printable ASCII range.
func (e *Enumerator) charRange() (int, int) {
	lo, hi := 32, 126
	if v := strings.TrimSpace(e.Opts.Raw["first-char"]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 255 {
			lo = n
		}
	}
	if v := strings.TrimSpace(e.Opts.Raw["last-char"]); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 && n <= 255 {
			hi = n
		}
	}
	if hi < lo {
		lo, hi = hi, lo
	}
	return lo, hi
}

// predictedOrder puts the frequent characters first, so a likely character costs
// one question instead of a bisection.
func predictedOrder(lo, hi int) []int {
	var out []int
	seen := map[int]bool{}
	for _, r := range frequentChars {
		n := int(r)
		if n >= lo && n <= hi && !seen[n] {
			out = append(out, n)
			seen[n] = true
		}
	}
	for n := lo; n <= hi; n++ {
		if !seen[n] {
			out = append(out, n)
		}
	}
	return out
}
