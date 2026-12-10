package sqlo

import (
	"sort"
	"strings"
)

// HashEntry is one `user:hash` pair lifted out of a dump.
type HashEntry struct {
	User string
	Hash string
	Kind string // filled in when the hash is recognised
}

// ParseHashDump turns the raw output of the password query into entries. The
// query separates records with newlines and the fields with a colon
// (`user:hash`), so a hash that contains a colon still survives.
func ParseHashDump(raw string) []HashEntry {
	var out []HashEntry
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 || i == len(line)-1 {
			continue
		}
		e := HashEntry{User: line[:i], Hash: strings.TrimSpace(line[i+1:])}
		if e.Hash == "" {
			continue
		}
		e.Kind = kindOf(e.Hash)
		out = append(out, e)
	}
	return out
}

// kindOf recognises the common stored formats. The leading `*` on MySQL's
// password() output is part of the notation, not of the digest.
func kindOf(h string) string {
	v := strings.TrimSpace(h)
	if strings.HasPrefix(v, "*") {
		v = v[1:]
		if len(v) == 40 && isHexStr(v) {
			return "mysql41"
		}
	}
	for _, p := range []struct{ pre, name string }{
		{"$2a$", "bcrypt"}, {"$2y$", "bcrypt"}, {"$1$", "md5-crypt"},
		{"$5$", "sha256-crypt"}, {"$6$", "sha512-crypt"}, {"$argon2", "argon2"},
	} {
		if strings.HasPrefix(v, p.pre) {
			return p.name
		}
	}
	if !isHexStr(v) {
		return ""
	}
	switch len(v) {
	case 32:
		return "md5"
	case 40:
		return "sha1"
	case 64:
		return "sha256"
	}
	return ""
}

func isHexStr(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// HashStats summarises what a dump contains: how many, and how many of each
// recognisable algorithm. This is what a report needs, and it is computed without
// cracking anything.
func HashStats(entries []HashEntry) (total int, byKind map[string]int) {
	byKind = map[string]int{}
	for _, e := range entries {
		total++
		k := e.Kind
		if k == "" {
			k = "unknown"
		}
		byKind[k]++
	}
	return total, byKind
}

// DecoyHashes returns the `--dummy` hashes: plausible-looking values that must
// NOT be sent to a cracking service. They exist so a pipeline can be tested end
// to end without leaking real credentials, and the code keeps them apart from real
// data.
func DecoyHashes() []HashEntry {
	return []HashEntry{
		{User: "dummy-admin", Hash: "5f4dcc3b5aa765d61d8327deb882cf99", Kind: "md5"},
		{User: "dummy-user", Hash: "da39a3ee5e6b4b0d3255bfef95601890afd80709", Kind: "sha1"},
	}
}

// RealOnly drops the decoys before anything leaves the process.
func RealOnly(entries []HashEntry) []HashEntry {
	out := make([]HashEntry, 0, len(entries))
	for _, e := range entries {
		if strings.HasPrefix(e.User, "dummy-") {
			continue
		}
		out = append(out, e)
	}
	return out
}

// FormatHashReport renders the dump the way the console shows it.
func FormatHashReport(entries []HashEntry) string {
	var b strings.Builder
	for _, e := range entries {
		kind := e.Kind
		if kind == "" {
			kind = "unrecognised"
		}
		b.WriteString(e.User + ": " + e.Hash + " (" + kind + ")\n")
	}
	return b.String()
}

// SortedKinds gives a stable order for the summary lines.
func SortedKinds(byKind map[string]int) []string {
	keys := make([]string, 0, len(byKind))
	for k := range byKind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
