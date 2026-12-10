package cli

import (
	"fmt"
	"os"
	"strconv"
	"strings"
)

// CookieFlag is one `--load-cookies` entry. sqlmap accepts a file in
// Netscape/Mozilla (cookies.txt) format, which is what browsers and curl write.
type CookieFlag struct {
	Name, Value, Domain, Path string
	Secure                    bool
}

// LoadCookies parses `--load-cookies`. It understands the Netscape format and a
// simple `name=value` per line, because both are what users actually have.
func LoadCookies(path string) ([]CookieFlag, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--load-cookies: %w", err)
	}
	var out []CookieFlag
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Split(line, "\t")
		if len(fields) >= 7 {
			out = append(out, CookieFlag{
				Domain: fields[0], Path: fields[2], Secure: strings.EqualFold(fields[3], "TRUE"),
				Name: fields[5], Value: fields[6],
			})
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out = append(out, CookieFlag{Name: strings.TrimSpace(k), Value: strings.TrimSpace(v)})
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--load-cookies: no cookies found in %s", path)
	}
	return out, nil
}

// CookieHeader renders the parsed cookies as a Cookie header for the target.
func CookieHeader(cs []CookieFlag, host string) string {
	var parts []string
	for _, c := range cs {
		// A cookies.txt file is global: sending a cookie for another domain
		// would leak credentials to the wrong host.
		if c.Domain != "" && !domainMatches(c.Domain, host) {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

func domainMatches(domain, host string) bool {
	d := strings.TrimPrefix(strings.ToLower(domain), ".")
	h := strings.ToLower(host)
	if i := strings.LastIndex(h, ":"); i > 0 {
		h = h[:i]
	}
	return h == d || strings.HasSuffix(h, "."+d)
}

// ProxyPool reads `--proxy-file`: one proxy per line, `#` comments skipped.
func ProxyPool(path string) ([]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--proxy-file: %w", err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		out = append(out, l)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--proxy-file: no proxies in %s", path)
	}
	return out, nil
}

// TorProxy implements --tor, --tor-port and --tor-type: the proxy URL sqlmap
// would use, so the flags actually route traffic instead of only being parsed.
func (o *Options) TorProxy() string {
	if !o.All["tor"] || !truthy(o.Raw["tor"]) {
		return ""
	}
	typ := strings.ToLower(o.Raw["tor-type"])
	if typ == "" {
		typ = "socks5"
	}
	port := o.Raw["tor-port"]
	if port == "" {
		switch typ {
		case "http":
			port = "8118"
		default:
			port = "9050"
		}
	}
	if _, err := strconv.Atoi(port); err != nil {
		return ""
	}
	// 127.0.0.1, not a hostname: a Tor daemon listens locally, and resolving a
	// name here would add a DNS leak the whole point of --tor is to avoid.
	return typ + "://127.0.0.1:" + port
}

// ParseAuth applies --auth-type/--auth-cred/--auth-file to an Options value.
// Supported types are the ones that mean something to an HTTP client.
func (o *Options) ParseAuth() error {
	typ := strings.ToLower(o.Raw["auth-type"])
	cred := o.Raw["auth-cred"]
	if typ == "" && cred == "" {
		return nil
	}
	if typ == "" {
		typ = "basic"
	}
	switch typ {
	case "basic", "digest":
		if cred != "" && !strings.Contains(cred, ":") {
			return fmt.Errorf("--auth-cred must be user:password for %s auth", typ)
		}
		o.AuthType = typ
		o.AuthCred = cred
	case "bearer":
		if cred == "" {
			return fmt.Errorf("--auth-type=bearer needs --auth-cred=<token>")
		}
		o.AuthType = typ
		o.AuthCred = cred
	case "ntlm", "pkcs12", "ca":
		// These need material this build does not ship (a certificate store or an
		// NTLM handshake). Saying so is the honest behaviour: silently ignoring
		// an auth flag would make every request 401 with no explanation.
		return fmt.Errorf("--auth-type=%s is not supported by this build; use basic, digest or bearer", typ)
	default:
		return fmt.Errorf("--auth-type: unknown type %q (basic, digest, bearer)", typ)
	}
	return nil
}
