// Package spider implements v3.0 parameter discovery:
//   - Wayback Machine CDX API harvesting (passive, no contact with the target),
//   - live DOM/JS mining for endpoints and query strings,
//   - ranking + prioritisation delegated to the Rust kernel (xk_param_discover).
package spider

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
)

// Result is one prioritized candidate URL.
type Result struct {
	URL      string   `json:"url"`
	Score    int      `json:"score"`
	Priority string   `json:"priority"`
	Params   []string `json:"params"`
	Reasons  []string `json:"reasons"`
}

type Discoverer struct {
	Log      *logx.Logger
	HTTP     *http.Client
	MaxURLs  int
	MaxCand  int
	MinScore int
	Depth    int
	// Exclude holds patterns (substring or glob) the crawler must not follow,
	// from --crawl-exclude. Applied to both queued and discovered links.
	Exclude []string
}

// WithExclude installs --crawl-exclude patterns.
func (d *Discoverer) WithExclude(pats []string) *Discoverer {
	d.Exclude = append(d.Exclude, pats...)
	return d
}

// excluded reports whether a URL matches any --crawl-exclude pattern.
func (d *Discoverer) excluded(raw string) bool {
	low := strings.ToLower(raw)
	for _, p := range d.Exclude {
		p = strings.ToLower(strings.TrimSpace(p))
		if p == "" {
			continue
		}
		if ok, _ := path.Match(p, low); ok || strings.Contains(low, p) {
			return true
		}
	}
	return false
}

func New(l *logx.Logger, timeout time.Duration, maxURLs, maxCand, minScore, depth int) *Discoverer {
	return &Discoverer{
		Log:     l,
		HTTP:    &http.Client{Timeout: timeout},
		MaxURLs: maxURLs, MaxCand: maxCand, MinScore: minScore, Depth: depth,
	}
}

// Run harvests passive + active sources and returns ranked candidates.
func (d *Discoverer) Run(ctx context.Context, seeds []string) ([]Result, map[string]any, error) {
	stats := map[string]any{}
	var raw []string

	// 1) Wayback CDX per host — cheap, no target traffic.
	for _, seed := range seeds {
		u, err := url.Parse(seed)
		if err != nil || u.Host == "" {
			continue
		}
		cdx, err := d.wayback(ctx, u.Host)
		if err != nil {
			d.Log.Debugf("wayback %s: %v", u.Host, err)
			continue
		}
		stats["wayback_"+u.Host] = len(cdx)
		raw = append(raw, cdx...)
	}

	// 2) Live crawl — DOM + inline scripts + sitemap-ish links.
	if d.Depth > 0 {
		for _, seed := range seeds {
			live := d.crawl(ctx, seed, d.Depth)
			raw = append(raw, live...)
		}
	}
	stats["raw_urls"] = len(raw)

	if len(raw) == 0 {
		return nil, stats, fmt.Errorf("no URLs discovered from %d seed(s)", len(seeds))
	}
	if len(raw) > d.MaxURLs {
		raw = raw[:d.MaxURLs]
	}

	cands, kstats, err := kernel.ParamDiscover(raw, d.MinScore, d.MaxCand)
	if err != nil {
		return nil, stats, fmt.Errorf("kernel ranking failed: %w", err)
	}
	for k, v := range kstats {
		stats["kernel_"+k] = v
	}
	out := make([]Result, 0, len(cands))
	for _, c := range cands {
		out = append(out, Result{URL: c.URL, Score: c.Score, Priority: c.Priority, Params: c.Params, Reasons: c.Reasons})
	}
	return out, stats, nil
}

var cdxLine = regexp.MustCompile(`(?m)^https?://[^\s]+$`)

// wayback queries the CDX index for URLs that already carry parameters.
func (d *Discoverer) wayback(ctx context.Context, host string) ([]string, error) {
	q := fmt.Sprintf(
		"https://web.archive.org/cdx/search/cdx?url=%s/*&output=txt&fl=original&collapse=urlkey&filter=original:.*%%3F.*&limit=%d",
		host, d.MaxURLs)
	req, err := http.NewRequestWithContext(ctx, "GET", q, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "xqlmap-spider/3.1 (+parameter discovery)")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("cdx status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return nil, err
	}
	return cdxLine.FindAllString(string(body), -1), nil
}

var (
	reHref  = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"'>\s]+)`)
	reJSURL = regexp.MustCompile(`(?i)["']((?:/|https?://)[^"'\s<>]{3,200}\?[^"'\s<>]{0,200})["']`)
	reFetch = regexp.MustCompile(`(?i)(?:fetch|axios\.(?:get|post)|open)\s*\(\s*["']([^"']{3,300})["']`)
	reParam = regexp.MustCompile(`[?&]([a-zA-Z_][a-zA-Z0-9_\-]{0,40})=`)
)

// crawl walks same-host pages up to `depth`, mining URLs from HTML and JS.
func (d *Discoverer) crawl(ctx context.Context, seed string, depth int) []string {
	seen := map[string]bool{}
	var out []string
	queue := []string{seed}
	base, err := url.Parse(seed)
	if err != nil {
		return nil
	}
	mu := sync.Mutex{}
	var muSeen sync.Mutex

	for lvl := 0; lvl < depth && len(queue) > 0; lvl++ {
		var next []string
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		for _, u := range queue {
			if u == "" || seen[u] || d.excluded(u) {
				continue
			}
			seen[u] = true
			wg.Add(1)
			sem <- struct{}{}
			go func(u string) {
				defer wg.Done()
				defer func() { <-sem }()
				body, ctype, err := d.fetch(ctx, u)
				if err != nil || !strings.Contains(ctype, "html") && !strings.Contains(ctype, "javascript") {
					return
				}
				var found []string
				for _, m := range reHref.FindAllStringSubmatch(body, -1) {
					if abs := resolve(base, m[1]); abs != "" && !d.excluded(abs) {
						found = append(found, abs)
					}
				}
				for _, m := range reJSURL.FindAllStringSubmatch(body, -1) {
					if abs := resolve(base, m[1]); abs != "" && !d.excluded(abs) {
						found = append(found, abs)
					}
				}
				for _, m := range reFetch.FindAllStringSubmatch(body, -1) {
					if abs := resolve(base, m[1]); abs != "" && !d.excluded(abs) {
						found = append(found, abs)
					}
				}
				mu.Lock()
				for _, f := range found {
					if reParam.MatchString(f) {
						out = append(out, f)
					}
					muSeen.Lock()
					if !seen[f] {
						next = append(next, f)
					}
					muSeen.Unlock()
				}
				mu.Unlock()
			}(u)
		}
		wg.Wait()
		d.Log.Debugf("crawl level %d: %d links found", lvl, len(next))
		queue = next
		if lvl == depth-1 {
			break
		}
	}
	return out
}

func (d *Discoverer) fetch(ctx context.Context, u string) (string, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; xqlmap-spider/3.1)")
	resp, err := d.HTTP.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return string(b), resp.Header.Get("Content-Type"), err
}

func resolve(base *url.URL, ref string) string {
	if strings.HasPrefix(ref, "mailto:") || strings.HasPrefix(ref, "javascript:") ||
		strings.HasPrefix(ref, "tel:") || strings.HasPrefix(ref, "#") {
		return ""
	}
	r, err := url.Parse(ref)
	if err != nil {
		return ""
	}
	abs := base.ResolveReference(r)
	if abs.Host != base.Host || (abs.Scheme != "http" && abs.Scheme != "https") {
		return ""
	}
	abs.Fragment = ""
	return abs.String()
}

// JSON renders candidates for --dump-params --json.
func Render(cands []Result) (string, error) {
	b, err := json.MarshalIndent(map[string]any{"candidates": cands, "count": len(cands)}, "", "  ")
	return string(b), err
}
