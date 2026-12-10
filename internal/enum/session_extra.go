package enum

import (
	"fmt"
	"os"
	"strings"
	"time"
)

// Honest hashing: sqlmap only spends time on dictionary attacks against a hash it
// recognises. `--disable-hashing` means "just give me the value", so
// ClassifyHash still reports the type but HashingAllowed suppresses the crack.
type HashKind struct {
	Name string
	Bits int
}

var hashPrefixes = []struct {
	prefix string
	kind   HashKind
}{
	{"$2a$", HashKind{"bcrypt", 184}}, {"$2y$", HashKind{"bcrypt", 184}},
	{"$1$", HashKind{"md5-crypt", 128}}, {"$6$", HashKind{"sha512-crypt", 512}},
	{"$5$", HashKind{"sha256-crypt", 256}}, {"$argon2", HashKind{"argon2", 256}},
}

// ClassifyHash names the algorithm of a stored hash, or nil when it is unknown.
func ClassifyHash(v string) *HashKind {
	v = strings.TrimSpace(v)
	for _, h := range hashPrefixes {
		if strings.HasPrefix(v, h.prefix) {
			return &h.kind
		}
	}
	if len(v) == 32 && isHex(v) {
		return &HashKind{"md5", 128}
	}
	if len(v) == 40 && isHex(v) {
		return &HashKind{"sha1", 160}
	}
	if len(v) == 64 && isHex(v) {
		return &HashKind{"sha256", 256}
	}
	return nil
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// HashingAllowed reports whether the cracker may run for this run.
func HashingAllowed(disableHashing bool) bool { return !disableHashing }

// Murphy knobs. sqlmap's --murphy-rate lets an operator make the injector
// deliberately flaky, which is how a WAF that scores "too regular" traffic can be
// studied instead of blocked.
const (
	MurphyMin = 2
	MurphyMax = 100
)

// ParseMurphyRate validates --murphy-rate (an integer in [2,100], where 2 is
// "sometimes fails" and 100 is "almost always fails").
func ParseMurphyRate(raw string) (int, error) {
	if strings.TrimSpace(raw) == "" {
		return 0, nil
	}
	var n int
	if _, err := fmt.Sscanf(strings.TrimSpace(raw), "%d", &n); err != nil {
		return 0, fmt.Errorf("--murphy-rate: %q is not a number", raw)
	}
	if n < MurphyMin || n > MurphyMax {
		return 0, fmt.Errorf("--murphy-rate: %d is outside [%d,%d]", n, MurphyMin, MurphyMax)
	}
	return n, nil
}

// MurphyShouldFail decides (deterministically for a given draw) whether this
// request is the intentionally broken one.
func MurphyShouldFail(rate, draw int) bool {
	if rate < MurphyMin {
		return false
	}
	return draw%(rate+1) == 0
}

// PurgeSession removes a stored session: `--purge` is the documented way to start
// from scratch without hunting for the file.
func PurgeSession(sessionFile string) (bool, error) {
	if strings.TrimSpace(sessionFile) == "" {
		return false, fmt.Errorf("--purge: no session file to remove")
	}
	if err := os.Remove(sessionFile); err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("--purge: %w", err)
	}
	return true, nil
}

// StaleSession reports whether a session file was written long enough before
// `now` that its cached results should not be trusted blindly.
func StaleSession(sessionFile string, now time.Time, maxAge time.Duration) bool {
	st, err := os.Stat(sessionFile)
	if err != nil {
		return false
	}
	return now.Sub(st.ModTime()) > maxAge
}
