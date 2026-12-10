package httpx

import (
	"crypto/md5"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
)

// digestAuthHeader builds an RFC 7616 Authorization header from a challenge.
// It returns "" when the challenge is not a digest challenge this client can
// answer, so the caller keeps the original 401 instead of retrying forever.
func digestAuthHeader(challenge, user, pass, method, rawURL string) string {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(challenge)), "digest") {
		return ""
	}
	params := parseChallenge(challenge)
	realm, nonce := params["realm"], params["nonce"]
	if realm == "" || nonce == "" {
		return ""
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	uri := u.RequestURI()
	algorithm := strings.ToUpper(params["algorithm"])
	if algorithm == "" {
		algorithm = "MD5"
	}
	if algorithm != "MD5" {
		// MD5-sess and SHA-256 variants exist; guessing would send a wrong hash
		// and look like a credentials failure.
		return ""
	}
	qop := "auth"
	ha1 := md5hex(user + ":" + realm + ":" + pass)
	ha2 := md5hex(method + ":" + uri)
	cnonce := randomNonce()
	nc := "00000001"
	response := md5hex(ha1 + ":" + nonce + ":" + nc + ":" + cnonce + ":" + qop + ":" + ha2)
	return fmt.Sprintf(`Digest username="%s", realm="%s", nonce="%s", uri="%s", algorithm=%s, qop=%s, nc=%s, cnonce="%s", response="%s"`,
		user, realm, nonce, uri, algorithm, qop, nc, cnonce, response)
}

// parseChallenge splits `Digest realm="x", nonce="y"` into a map.
func parseChallenge(s string) map[string]string {
	out := map[string]string{}
	if i := strings.Index(s, " "); i > 0 {
		s = s[i+1:]
	}
	for _, part := range strings.Split(s, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		out[strings.ToLower(strings.TrimSpace(k))] = strings.Trim(strings.TrimSpace(v), `"`)
	}
	return out
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s)) // #nosec G401 -- digest auth requires MD5 by spec
	return hex.EncodeToString(sum[:])
}

func randomNonce() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// mergeHeader returns extra plus one additional header.
func mergeHeader(extra map[string]string, k, v string) map[string]string {
	out := map[string]string{}
	for key, val := range extra {
		out[key] = val
	}
	out[k] = v
	return out
}
