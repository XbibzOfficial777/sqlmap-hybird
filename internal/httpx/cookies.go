package httpx

import (
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
)

// CookiePolicy implements the cookie flags a scan needs:
//
//	--live-cookies   keep the server's Set-Cookie state across requests
//	--drop-set-cookie ignore Set-Cookie entirely (a stateless scan)
//	--ignore-proxy   bypass the proxy for loopback targets
//
// A scan that ignores Set-Cookie loses its session halfway through and reports a
// false negative, which is exactly what --live-cookies exists to prevent.
type CookiePolicy struct {
	Live      bool
	DropSet   bool
	IgnorePrx bool
}

// Jar returns the cookie jar for this policy, or nil when cookies are not kept.
func (p CookiePolicy) Jar() (http.CookieJar, error) {
	if p.DropSet || !p.Live {
		return nil, nil
	}
	return cookiejar.New(nil)
}

// RequestHeaders renders the Cookie header for a request under this policy.
// With --drop-set-cookie the operator's own -C header still applies; only the
// server-set state is discarded.
func (p CookiePolicy) RequestHeaders(base string) map[string]string {
	if p.DropSet && base != "" {
		return map[string]string{"Cookie": base}
	}
	return nil
}

// ShouldProxy reports whether a URL may go through the configured proxy.
// --ignore-proxy keeps loopback traffic local: proxying 127.0.0.1 through a
// remote proxy would test the proxy's own localhost, not the target's.
func (p CookiePolicy) ShouldProxy(rawURL string) bool {
	if !p.IgnorePrx {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return true
	}
	host := u.Hostname()
	return !(host == "127.0.0.1" || host == "::1" || host == "localhost" ||
		strings.HasPrefix(host, "127."))
}
