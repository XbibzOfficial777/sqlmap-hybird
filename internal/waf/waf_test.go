package waf

import (
	"testing"

	"github.com/xqlmap/xqlmap/internal/kernel"
)

// A vendor header must be named even when the value is capitalised and the
// catalogue (lowercase, substring) or the kernel's status weight disagree.
func TestVendorHeaderIsNamed(t *testing.T) {
	cases := []struct {
		headers map[string]string
		want    string
	}{
		{map[string]string{"Server": "Cloudflare"}, "Cloudflare"},
		{map[string]string{"CF-RAY": "8a1b2c3d-KUL"}, "Cloudflare"},
		{map[string]string{"X-Akamai-Transformed": "9 - 0 pmb=mRUM,1"}, "Akamai"},
		{map[string]string{"X-Iinfo": "9-12345-12346"}, "Imperva Incapsula"},
		{map[string]string{"X-Sucuri-ID": "11016"}, "Sucuri CloudProxy"},
		{map[string]string{"Server": "BaseHTTP/0.6, cloudflare"}, "Cloudflare"},
	}
	for _, c := range cases {
		got := passiveHeaderVendor([]kernel.Response{{Status: 200, Headers: c.headers}})
		if got != c.want {
			t.Errorf("headers %v → %q, want %q", c.headers, got, c.want)
		}
	}
}

// Nothing vendor-specific means nothing is named: a generic 403 is protection,
// but it is not evidence of *which* product.
func TestGenericBlockIsNotNamed(t *testing.T) {
	resps := []kernel.Response{
		{Status: 200, Headers: map[string]string{"Server": "nginx"}, Body: "<p>Widget</p>"},
		{Status: 403, Headers: map[string]string{"Server": "nginx"}, Body: "<h1>Forbidden</h1>"},
	}
	if got := passiveHeaderVendor(resps); got != "" {
		t.Errorf("named %q from a generic server header", got)
	}
	if got := blockBehaviour(resps); got == "" {
		t.Error("a 403 on the hostile probe must be recognised as blocking behaviour")
	}
}

// The kernel must not name a vendor from a status code alone. 403 is what every
// WAF returns; matching it against 29 signature tables is how the tool used to
// report the wrong product with high confidence.
func TestStatusAloneNamesNoVendor(t *testing.T) {
	out, err := kernel.WAFingerprint([]kernel.Response{{Status: 403, Headers: map[string]string{}}}, 20)
	if err != nil {
		t.Fatal(err)
	}
	if out.Detected {
		t.Fatalf("a bare 403 with no body or header was attributed to %q", out.WAF.Name)
	}
}

// Body evidence still names the vendor, and the status then adds weight.
func TestBodyEvidenceStillNames(t *testing.T) {
	resps := []kernel.Response{{Status: 403, Headers: map[string]string{},
		Body: "<html>Attention Required! | Cloudflare</html>"}}
	out, err := kernel.WAFingerprint(resps, 20)
	if err != nil {
		t.Fatal(err)
	}
	if !out.Detected || out.WAF == nil || out.WAF.Name != "Cloudflare" {
		t.Fatalf("body signature lost: %+v", out)
	}
}
