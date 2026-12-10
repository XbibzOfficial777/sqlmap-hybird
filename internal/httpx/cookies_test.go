package httpx

import (
	"net/http"
	"net/url"
	"testing"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestJarOnlyWhenLive(t *testing.T) {
	if jar, err := (CookiePolicy{}).Jar(); err != nil || jar != nil {
		t.Fatal("without --live-cookies there must be no jar")
	}
	jar, err := (CookiePolicy{Live: true}).Jar()
	if err != nil || jar == nil {
		t.Fatal("--live-cookies must provide a jar")
	}
	if jar, _ := (CookiePolicy{Live: true, DropSet: true}).Jar(); jar != nil {
		t.Fatal("--drop-set-cookie must disable the jar")
	}
}

func TestIgnoreProxyKeepsLoopbackLocal(t *testing.T) {
	p := CookiePolicy{IgnorePrx: true}
	for _, u := range []string{"http://127.0.0.1:8080/x", "http://localhost/x", "http://127.5.5.5/x"} {
		if p.ShouldProxy(u) {
			t.Errorf("%s must bypass the proxy", u)
		}
	}
	for _, u := range []string{"http://example.test/x", "https://10.0.0.5/x"} {
		if !p.ShouldProxy(u) {
			t.Errorf("%s should use the proxy", u)
		}
	}
	if !(CookiePolicy{}).ShouldProxy("http://127.0.0.1/") {
		t.Error("without --ignore-proxy everything is proxied")
	}
}

// A server that sets a session cookie mid-scan must keep it when --live-cookies
// is on, otherwise every follow-up request is unauthenticated.
func TestLiveCookiesSurviveAcrossRequests(t *testing.T) {
	jar, _ := (CookiePolicy{Live: true}).Jar()
	u := mustURL(t, "http://target.test/")
	jar.SetCookies(u, []*http.Cookie{{Name: "sid", Value: "abc", Path: "/"}})
	got := jar.Cookies(u)
	if len(got) != 1 || got[0].Name != "sid" {
		t.Fatalf("cookies = %v", got)
	}
}
