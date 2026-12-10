package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadCookiesUnderstandsNetscapeAndPlainFormats(t *testing.T) {
	netscape := "# Netscape HTTP Cookie File\n.example.test\tTRUE\t/\tFALSE\t0\tsid\tabc123\n"
	cs, err := LoadCookies(writeFile(t, "cookies.txt", netscape))
	if err != nil {
		t.Fatal(err)
	}
	if len(cs) != 1 || cs[0].Name != "sid" || cs[0].Value != "abc123" {
		t.Fatalf("parsed = %+v", cs)
	}

	plain := "theme=dark\nlang=en\n"
	cs, err = LoadCookies(writeFile(t, "plain.txt", plain))
	if err != nil {
		t.Fatal(err)
	}
	if got := CookieHeader(cs, "127.0.0.1:8080"); got != "theme=dark; lang=en" {
		t.Errorf("header = %q", got)
	}
}

// A cookie belongs to its domain; sending it elsewhere leaks credentials.
func TestCookieHeaderRespectsDomain(t *testing.T) {
	cs := []CookieFlag{{Name: "sid", Value: "1", Domain: ".example.test"}}
	if got := CookieHeader(cs, "example.test:443"); got != "sid=1" {
		t.Errorf("same domain = %q", got)
	}
	if got := CookieHeader(cs, "other.test"); got != "" {
		t.Errorf("foreign domain leaked a cookie: %q", got)
	}
}

func TestBadCookieAndProxyFilesAreReported(t *testing.T) {
	if _, err := LoadCookies(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("a missing cookie file must be an error")
	}
	if _, err := LoadCookies(writeFile(t, "empty.txt", "# nothing here\n")); err == nil {
		t.Fatal("an empty cookie file must be an error")
	}
	if _, err := ProxyPool(filepath.Join(t.TempDir(), "nope.txt")); err == nil {
		t.Fatal("a missing proxy file must be an error")
	}
	pool, err := ProxyPool(writeFile(t, "proxies.txt", "# rotating\nsocks5://127.0.0.1:9050\nhttp://127.0.0.1:8080\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(pool) != 2 || !strings.HasPrefix(pool[0], "socks5://") {
		t.Errorf("pool = %v", pool)
	}
}

func TestTorFlagsProduceAProxyURL(t *testing.T) {
	o, err := Parse([]string{"-u", "http://127.0.0.1/x", "--tor"})
	if err != nil {
		t.Fatal(err)
	}
	if got := o.TorProxy(); got != "socks5://127.0.0.1:9050" {
		t.Errorf("default tor proxy = %q", got)
	}

	o, _ = Parse([]string{"-u", "http://127.0.0.1/x", "--tor", "--tor-type=http", "--tor-port=8119"})
	if got := o.TorProxy(); got != "http://127.0.0.1:8119" {
		t.Errorf("explicit tor proxy = %q", got)
	}

	o, _ = Parse([]string{"-u", "http://127.0.0.1/x"})
	if got := o.TorProxy(); got != "" {
		t.Errorf("without --tor there must be no proxy, got %q", got)
	}
}

func TestAuthFlags(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--auth-type=basic", "--auth-cred=user:pass"})
	if err := o.ParseAuth(); err != nil {
		t.Fatal(err)
	}
	if o.AuthType != "basic" || o.AuthCred != "user:pass" {
		t.Errorf("auth = %s/%s", o.AuthType, o.AuthCred)
	}

	bad, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--auth-type=basic", "--auth-cred=nopassword"})
	if err := bad.ParseAuth(); err == nil {
		t.Fatal("--auth-cred without a colon must be reported")
	}
	ntlm, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--auth-type=ntlm", "--auth-cred=a:b"})
	if err := ntlm.ParseAuth(); err == nil {
		t.Fatal("an unsupported auth type must say so, not fail silently")
	}
}
