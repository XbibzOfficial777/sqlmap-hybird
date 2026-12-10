// Package waf drives WAF fingerprinting: it collects the passive signals
// (headers + body of the baseline response) plus an active provocation probe,
// then delegates scoring to the Rust engine.
package waf

import (
	"context"
	"fmt"
	"strings"

	"github.com/xqlmap/xqlmap/internal/httpx"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
)

// Detect performs passive + active fingerprinting.
func Detect(ctx context.Context, h *httpx.Client, l *logx.Logger, baseURL string) (*kernel.WAFResult, error) {
	var resps []kernel.Response

	// Passive: the page as a normal visitor sees it.
	r := h.Get(ctx, baseURL)
	if r.Err != nil {
		return nil, fmt.Errorf("baseline request failed: %w", r.Err)
	}
	resps = append(resps, kernel.Response{URL: r.URL, Status: r.Status, Headers: r.Headers, Body: string(r.Body)})

	// Active provocation: a deliberately hostile query string.
	probe := baseURL
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	probe += sep + "xqlmap_probe=%27%20OR%201%3D1--%20%3Cscript%3Ealert(1)%3C/script%3E"
	pr := h.Get(ctx, probe)
	if pr.Err == nil && pr.Status != 0 {
		resps = append(resps, kernel.Response{URL: pr.URL, Status: pr.Status, Headers: pr.Headers, Body: string(pr.Body)})
	}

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

// blockBehaviour reports the first concrete sign that the hostile probe was
// rejected rather than evaluated.
func blockBehaviour(resps []kernel.Response) string {
	for _, r := range resps {
		switch r.Status {
		case 403, 406, 418, 429, 503:
			return fmt.Sprintf("status %d on a hostile probe", r.Status)
		}
		for k, v := range r.Headers {
			lk, lv := strings.ToLower(k), strings.ToLower(v)
			switch {
			case lk == "server" && (strings.Contains(lv, "cloudflare") || strings.Contains(lv, "akamai") ||
				strings.Contains(lv, "sucuri") || strings.Contains(lv, "imperva")):
				return fmt.Sprintf("%s edge header", v)
			case strings.Contains(lv, "cloudflare") && (strings.Contains(lk, "cf-") || strings.Contains(lv, "cf-ray")):
				return "cloudflare ray header"
			}
		}
	}
	return ""
}

// ChainFor returns the tamper chain to use given a WAF verdict and any
// user-supplied chain (user chain always wins, appended after the WAF chain).
func ChainFor(res *kernel.WAFResult, user []string) []string {
	if len(user) > 0 {
		return user
	}
	if res != nil && res.WAF != nil && len(res.WAF.Bypass) > 0 {
		return res.WAF.Bypass
	}
	return nil
}
