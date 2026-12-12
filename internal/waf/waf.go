// Package waf drives WAF fingerprinting: it collects the passive signals
// (headers + body of the baseline response) plus an active provocation probe,
// then delegates scoring to the Rust engine.
package waf

import (
	"context"
	"fmt"
	"net/url"
	"strings"

	"github.com/xqlmap/xqlmap/internal/httpx"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
)

// Detect performs passive + active fingerprinting.
func Detect(ctx context.Context, h *httpx.Client, l *logx.Logger, baseURL string) (*kernel.WAFResult, error) {
	var resps []kernel.Response

	// Passive: the page as a normal visitor sees it. The URL carries no payload,
	// so this is a plain request — the headers it returns are the honest signal
	// (an X-iinfo, a cf-ray, a lowercase "cloudflare" server token).
	r := h.Get(ctx, baseURL)
	if r.Err != nil {
		return nil, fmt.Errorf("baseline request failed: %w", r.Err)
	}
	resps = append(resps, kernel.Response{URL: r.URL, Status: r.Status, Headers: r.Headers, Body: string(r.Body)})

	// Active provocation: a deliberately hostile query string, added as a
	// real parameter (string concatenation let a #fragment swallow it, and
	// mixing an XSS payload in made block attribution ambiguous).
	probe := baseURL
	if u, err := url.Parse(baseURL); err == nil {
		q := u.Query()
		q.Set("xqlmap_probe", "' OR 1=1-- -")
		u.RawQuery = q.Encode()
		u.Fragment = ""
		probe = u.String()
	}
	pr := h.Get(ctx, probe)
	if pr.Err == nil && pr.Status != 0 {
		resps = append(resps, kernel.Response{URL: pr.URL, Status: pr.Status, Headers: pr.Headers, Body: string(pr.Body)})
	}

	// 40: a lone vendor header (35) is CDN presence, not proof of a WAF;
	// header+body or a body signature clears the floor.
	res, err := kernel.WAFingerprint(resps, 40)
	if err != nil {
		return nil, err
	}
	if res.Detected && res.WAF != nil {
		l.Warnf("WAF detected: %s (%s) confidence=%d%% layer=%s",
			res.WAF.Name, res.WAF.Vendor, res.WAF.Confidence, res.WAF.Layer)
		if len(res.WAF.Bypass) > 0 {
			l.Infof("suggested bypass chain: %s", strings.Join(res.WAF.Bypass, ","))
		}
	} else if v := passiveHeaderVendor(resps); v != "" {
		// A vendor-named header on the very first response is the cheapest
		// correct answer, and the one the catalogue's lowercase, substring
		// matching misses ("Server: Cloudflare" vs the exact token it expects).
		res.Detected = true
		res.WAF = &kernel.WAFMatch{
			Name: v, Vendor: v, Layer: "header", Confidence: 72,
			Evidence: "vendor header on the baseline response",
			Bypass:   []string{"space2comment", "randomcase", "charencode"},
		}
		l.Warnf("WAF detected: %s (header signature) confidence=72%%", v)
	} else if b := blockBehaviour(resps); b != "" {
		// Signature catalogue missed it, but the target plainly blocks us: a
		// 403/406/429 (or a Cloudflare/Akamai edge header) in answer to the
		// hostile probe is protection, whether or not a vendor string matched.
		// Saying "no WAF" here is how a scan walks into a brick wall and reports
		// errors=0.
		res.Detected = true
		// The catalogue did not name it, so the confidence must stay below the
		// threshold that turns a guess into a claim: this is behaviour-based
		// evidence, not a vendor signature.
		res.WAF = &kernel.WAFMatch{
			Name: "unknown WAF", Vendor: "unidentified", Layer: "network",
			Confidence: 40, Evidence: b,
			Bypass: []string{"space2comment", "randomcase", "charencode"},
		}
		l.Warnf("WAF behaviour detected: %s; signature catalogue did not name it (%d signatures checked)", b, res.Signatures)
	} else {
		l.Infof("no WAF signature matched (%d signatures checked)", res.Signatures)
	}
	return res, nil
}

// passiveHeaderVendor names the edge from headers it is safe to trust: a header
// whose value *is* the vendor's own product name. Everything vaguer stays
// behaviour-based, because naming the wrong WAF is worse than naming none.
func passiveHeaderVendor(resps []kernel.Response) string {
	// Longest first: "cloudflare turnstile" must not be reported as "cloudflare".
	rules := []struct{ hdr, needle, name string }{
		{"server", "cloudflare", "Cloudflare"},
		{"cf-ray", "", "Cloudflare"},
		{"x-akamai-transformed", "", "Akamai"},
		{"server", "akamai", "Akamai"},
		{"x-iinfo", "", "Imperva Incapsula"},
		{"x-sucuri-id", "", "Sucuri CloudProxy"},
		{"server", "sucuri", "Sucuri CloudProxy"},
		{"x-amzn-waf-action", "", "AWS WAF"},
		{"server", "barracuda", "Barracuda"},
		{"x-cdn", "incapsula", "Imperva Incapsula"},
		// CloudFront / ELB / Plesk headers prove a CDN, load balancer or
		// hosting panel — not a WAF — so they are deliberately absent.
	}
	// Rules outer, responses inner: map iteration order must not decide
	// which vendor gets named when several headers match.
	for _, rule := range rules {
		for _, r := range resps {
			for k, v := range r.Headers {
				if strings.ToLower(k) != rule.hdr {
					continue
				}
				if rule.needle == "" || strings.Contains(strings.ToLower(v), rule.needle) {
					return rule.name
				}
			}
		}
	}
	return ""
}

// blockBehaviour reports the first concrete sign that the hostile probe was
// rejected rather than evaluated.
func blockBehaviour(resps []kernel.Response) string {
	// Differential only: a baseline that already answers 403 (auth wall,
	// geo block, broken vhost) is not evidence the probe was blocked.
	if len(resps) < 2 {
		return ""
	}
	baseline, probe := resps[0], resps[len(resps)-1]
	blocked := func(status int) bool {
		switch status {
		case 403, 406, 418, 429, 503:
			return true
		}
		return false
	}
	if blocked(probe.Status) && !blocked(baseline.Status) {
		return fmt.Sprintf("baseline %d, hostile probe %d", baseline.Status, probe.Status)
	}
	return ""
}

// ChainFor returns the tamper chain to use given a WAF verdict. A
// user-supplied chain always wins outright; otherwise the WAF's suggested
// bypass chain is used.
func ChainFor(res *kernel.WAFResult, user []string) []string {
	if len(user) > 0 {
		return user
	}
	if res != nil && res.WAF != nil && len(res.WAF.Bypass) > 0 {
		return res.WAF.Bypass
	}
	return nil
}
