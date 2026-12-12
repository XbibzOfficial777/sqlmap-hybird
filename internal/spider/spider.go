// Package spider implements v3.0 parameter discovery:
//   - Wayback Machine CDX API harvesting (passive, no contact with the target),
//   - live DOM/JS mining for endpoints and query strings,
//   - ranking + prioritisation delegated to the Rust kernel (xk_param_discover).
package spider

import (
	"context"
	"encoding/json"
	"fmt"
	"html"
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
		// Globs are written against paths ("*/admin/*"); matching them
		// against the whole URL never fires because of the scheme/host.
		if u, err := url.Parse(raw); err == nil {
			pq := strings.ToLower(u.Path)
			if u.RawQuery != "" {
				pq += "?" + strings.ToLower(u.RawQuery)
			}
			if ok, _ := path.Match(p, pq); ok {
				return true
			}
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
		kept := cdx[:0]
		for _, c := range cdx {
			cu, err := url.Parse(c)
			if err != nil || !strings.EqualFold(cu.Host, u.Host) || d.excluded(c) {
				continue // CDX is not scope-checked by the archive
			}
			kept = append(kept, c)
		}
		stats["wayback_"+u.Host] = len(kept)
		raw = append(raw, kept...)
	}

	// 2) Live crawl — DOM + inline scripts + sitemap-ish links.
	if d.Depth > 0 {
		for _, seed := range seeds {
			live := d.crawl(ctx, seed, d.Depth)
			raw = append(raw, live...)
		}
	}
	{
		seenRaw := map[string]bool{}
		deduped := raw[:0]
		for _, r := range raw {
			if !seenRaw[r] {
				seenRaw[r] = true
				deduped = append(deduped, r)
			}
		}
		raw = deduped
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
		url.QueryEscape(host), d.MaxURLs)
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
	base, err := url.Parse(seed)
	if err != nil || base.Host == "" {
		return nil
	}
	// Redirects must stay on the seed host: following one off-host turns
	// discovery into an SSRF-shaped fetch of wherever the target points.
	client := *d.HTTP
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if !strings.EqualFold(req.URL.Host, base.Host) {
			return http.ErrUseLastResponse
		}
		if len(via) >= 10 {
			return fmt.Errorf("too many redirects")
		}
		return nil
	}
	maxFetch := d.MaxURLs
	if maxFetch <= 0 {
		maxFetch = 2000
	}
	seen := map[string]bool{}
	outSeen := map[string]bool{}
	var out []string
	queue := []string{seed}
	fetched := 0

	for lvl := 0; lvl < depth && len(queue) > 0 && fetched < maxFetch; lvl++ {
		type pageLinks struct{ found []string }
		results := make(chan pageLinks, len(queue))
		var wg sync.WaitGroup
		sem := make(chan struct{}, 8)
		batch := 0
		for _, u := range queue {
			if u == "" || seen[u] || d.excluded(u) || fetched+batch >= maxFetch {
				continue
			}
			seen[u] = true
			batch++
			wg.Add(1)
			sem <- struct{}{}
			go func(u string) {
				defer wg.Done()
				defer func() { <-sem }()
				body, ctype, final, err := d.fetch(ctx, &client, u)
				if err != nil || !minable(ctype) {
					results <- pageLinks{}
					return
				}
				pageBase, perr := url.Parse(final)
				if perr != nil {
					pageBase = base
				}
				var found []string
				collect := func(ref string) {
					if abs := resolve(pageBase, html.UnescapeString(ref)); abs != "" && !d.excluded(abs) {
						found = append(found, abs)
					}
				}
				for _, m := range reHref.FindAllStringSubmatch(body, -1) {
					collect(m[1])
				}
				for _, m := range reJSURL.FindAllStringSubmatch(body, -1) {
					collect(m[1])
				}
				for _, m := range reFetch.FindAllStringSubmatch(body, -1) {
					collect(m[1])
				}
				results <- pageLinks{found}
			}(u)
		}
		wg.Wait()
		close(results)
		fetched += batch
		var next []string
		for r := range results {
			for _, f := range r.found {
				if reParam.MatchString(f) && !outSeen[f] {
					outSeen[f] = true
					out = append(out, f)
				}
				if !seen[f] {
					next = append(next, f)
				}
			}
		}
		d.Log.Debugf("crawl level %d: %d links found", lvl, len(next))
		queue = next
	}
	return out
}

// minable reports whether a content type can carry links worth mining.
// An absent type is mined (many small apps omit it); binary types are not.
func minable(ctype string) bool {
	if ctype == "" {
		return true
	}
	ct := strings.ToLower(ctype)
	for _, ok := range []string{"html", "javascript", "ecmascript", "json", "xml", "text/"} {
		if strings.Contains(ct, ok) {
			return true
		}
	}
	return false
}

func (d *Discoverer) fetch(ctx context.Context, client *http.Client, u string) (string, string, string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", "", u, err
	}
	req.Header.Set("User-Agent", "Mozilla/5.0 (compatible; xqlmap-spider/3.1)")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", u, err
	}
	defer resp.Body.Close()
	final := u
	if resp.Request != nil && resp.Request.URL != nil {
		final = resp.Request.URL.String()
	}
	if resp.StatusCode >= 400 {
		return "", "", final, fmt.Errorf("status %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	return string(b), resp.Header.Get("Content-Type"), final, err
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
	if !strings.EqualFold(abs.Host, base.Host) || (abs.Scheme != "http" && abs.Scheme != "https") {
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
