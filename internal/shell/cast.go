package shell

import (
	"strconv"
	"strings"
)

// castCell applies sqlmap's type casting to one extracted cell. Without it, a
// numeric/ASCII oracle hands back a dump of byte codes; with --no-cast the cell
// is returned exactly as the oracle produced it, which is what you want when the
// data really is text that happens to look numeric.
//
// Rules, in order:
//  1. --no-cast, or an empty cell: unchanged.
//  2. A space-separated list of byte codes ("104 101 108 108 111") is decoded.
//  3. A cell holding control bytes is treated as a run of decimal codes.
//  4. With strategy "hex", a hex byte dump that decodes to text is decoded.
//  5. Anything else is already the value and is returned untouched.
func castCell(raw string, noCast bool, strategy string) string {
	if noCast || raw == "" {
		return raw
	}
	if isCodeList(raw) || !isPrintable(raw) {
		return decodeCodes(raw)
	}
	if strings.EqualFold(strategy, "hex") && isHexDump(raw) {
		return decodeHex(raw)
	}
	return raw
}

// decodeCodes turns "104 101 108 108 111" into "hello".
func decodeCodes(s string) string {
	var b strings.Builder
	for _, f := range strings.Fields(s) {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 || n > 255 {
			b.WriteString(f)
			continue
		}
		b.WriteByte(byte(n))
	}
	if b.Len() == 0 {
		return s
	}
	return b.String()
}

// decodeHex turns "68656c6c6f" into "hello".
func decodeHex(s string) string {
	out := make([]byte, 0, len(s)/2)
	for i := 0; i+1 < len(s); i += 2 {
		n, err := strconv.ParseUint(s[i:i+2], 16, 8)
		if err != nil {
			return s
		}
		out = append(out, byte(n))
	}
	return string(out)
}

// isCodeList reports a space-separated list of at least two byte codes.
func isCodeList(s string) bool {
	fields := strings.Fields(s)
	// Two numbers ("72 101") are at least as likely to be data as codes.
	if len(fields) < 3 {
		return false
	}
	for _, f := range fields {
		if f[0] < '0' || f[0] > '9' {
			return false
		}
		if n, err := strconv.Atoi(f); err != nil || n < 0 || n > 255 {
			return false
		}
	}
	return true
}

// isHexDump reports a hex byte dump that decodes to printable text. The length
// floor keeps ordinary numeric values out of the conversion.
func isHexDump(s string) bool {
	if len(s) < 8 || len(s)%2 != 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return isPrintable(decodeHex(s))
}

func isPrintable(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 && s[i] != '\t' && s[i] != '\n' && s[i] != '\r' {
			return false
		}
	}
	return true
}
