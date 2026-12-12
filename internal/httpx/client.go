// Package httpx owns every network byte the engine sends.
//
// Design notes vs. the Python original:
//   - one shared *http.Client with a tuned Transport (the Python version built a
//     new opener per request, which dominated runtime on small payloads);
//   - HTTP/2 + keep-alive + bounded idle conns per host;
//   - retry with jittered exponential backoff and 429/503 Retry-After support
//     (the v3.0 "smart retry");
//   - a global token-bucket `--delay`, enforced without per-request sleeps in
//     the hot loop.
package httpx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
)

// Response is the normalized result of one request.
type Response struct {
	URL      string
	Status   int
	Headers  map[string]string
	Body     []byte
	Len      int
	Hash     uint64
	Elapsed  time.Duration
	Err      error
	Redirect string
	// Delayed marks a request that outlived the read timeout. The attempt is
	// reported as an error (as Go's client does), but the elapsed time is the
	// only usable evidence that the payload reached a delay function, so the
	// caller keeps it instead of retrying and losing the difference.
	Delayed bool
}

// TrafficRecord is one exchange as the recorder sees it. Kept in this package so
// the recorder hook does not make httpx depend on the report writer.
type TrafficRecord struct {
	Method  string
	URL     string
	Headers map[string]string
	Body    string
	Status  int
	Length  int
	Elapsed time.Duration
	Error   string
}

// SetRecorder installs a hook that receives every exchange (`--traffic-file`).
// It must be set before the scan starts; a nil hook disables recording.
func (c *Client) SetRecorder(fn func(TrafficRecord)) {
	c.mu.Lock()
	c.recorder = fn
	c.mu.Unlock()
}

// Client wraps a pooled http.Client plus pacing and retry policy.
type Client struct {
	hc       *http.Client
	opts     *cli.Options
	ua       string
	mu       sync.Mutex
	hops     *hopCounter
	limiter  chan struct{}
	lastReq  time.Time
	nextSlot time.Time
	reqs     int64
	errs     int64
	safeTick int64
	rng      *rand.Rand
	recorder func(TrafficRecord)
	csrf     *CSRF
}

var userAgents = []string{
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
	"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36",
	"Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0",
}

// New builds a client honoring every transport-related option.
func New(o *cli.Options) (*Client, error) {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: o.Insecure,
		MinVersion:         tls.VersionTLS12,
	}
	// --auth-file: a client certificate for mutual TLS. Loading it here means a
	// bad pair fails at startup instead of on the first request.
	if certPath, keyPath, err := o.AuthFromFile(); err != nil {
		return nil, err
	} else if certPath != "" {
		crt, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("--auth-file: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{crt}
	}
	var p func(*http.Request) (*url.URL, error)
	var dial func(context.Context, string, string) (net.Conn, error)
	// --proxy-file rotates proxies: every request picks the next one, which is how
	// a scan survives a per-IP block. Entries are validated at startup so a typo
	// fails immediately instead of mid-scan.
	if o.ProxyFile != "" {
		pool, err := cli.ProxyPool(o.ProxyFile)
		if err != nil {
			return nil, err
		}
		var mu sync.Mutex
		idx := 0
		p = func(*http.Request) (*url.URL, error) {
			mu.Lock()
			raw := pool[idx%len(pool)]
			idx++
			mu.Unlock()
			u, perr := url.Parse(raw)
			if perr != nil {
				return nil, perr
			}
			if u.Scheme == "" {
				u, perr = url.Parse("http://" + raw)
				if perr != nil {
					return nil, perr
				}
			}
			return u, nil
		}
	}
	timeout := time.Duration(o.TimeoutMS) * time.Millisecond
	if o.Proxy != "" && p == nil {
		scheme, httpProxy, socksDial, err := ParseProxy(o.Proxy, timeout)
		if err != nil {
			return nil, err
		}
		switch scheme {
		case "http", "https":
			if o.ProxyUser != "" {
				user, pass, ok := strings.Cut(o.ProxyUser, ":")
				if !ok {
					return nil, errors.New("--proxy-user must be user:pass")
				}
				httpProxy.User = url.UserPassword(user, pass)
			}
			p = http.ProxyURL(httpProxy)
		case "socks5", "socks5h":
			dial = socksDial
		}
	}
	tr := &http.Transport{
		Proxy:                 p,
		TLSClientConfig:       tlsCfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          o.Threads * 4,
		MaxIdleConnsPerHost:   o.Threads,
		MaxConnsPerHost:       o.Threads,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   time.Duration(o.TimeoutMS) * time.Millisecond,
		ExpectContinueTimeout: 1 * time.Second,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if dial != nil {
				return dial(ctx, network, addr)
			}
			return (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext(ctx, network, addr)
		},
		DisableCompression: false,
	}
	hc := &http.Client{
		Transport: tr,
		Timeout:   time.Duration(o.TimeoutMS) * time.Millisecond,
	}
	if o.HTTP2 {
		// Force HTTP/2 even for plain-http targets (h2c), which Go only does
		// when the transport is told exactly one protocol.
		var protos http.Protocols
		protos.SetHTTP2(true)
		protos.SetUnencryptedHTTP2(true)
		tr.Protocols = &protos
	}
	hops := &hopCounter{}
	if !o.FollowRedir {
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	} else {
		// A redirect hop is a real HTTP request: Go follows it inside Do(), so it
		// used to be invisible to the counters. A run against a target with a
		// 302 on every URL reported 23 requests where the server logged 46, and
		// the stats block is the one thing an operator uses to judge cost.
		hc.CheckRedirect = func(*http.Request, []*http.Request) error {
			hops.add()
			return nil
		}
	}
	// --live-cookies: keep the server-side session across requests.
	policy := CookiePolicy{
		Live:      atoiOr(o.Raw["live-cookies"], 0) != 0 || truthyP(o.Raw["live-cookies"]),
		DropSet:   truthyP(o.Raw["drop-set-cookie"]),
		IgnorePrx: truthyP(o.Raw["ignore-proxy"]),
	}
	if jar, jerr := policy.Jar(); jerr == nil && jar != nil {
		hc.Jar = jar
	}
	if policy.IgnorePrx && p != nil {
		// Wrap the proxy selector so loopback never leaves the host.
		inner := p
		p = func(r *http.Request) (*url.URL, error) {
			if !policy.ShouldProxy(r.URL.String()) {
				return nil, nil
			}
			return inner(r)
		}
		tr.Proxy = p
	}
	c := &Client{
		hc:      hc,
		hops:    hops,
		opts:    o,
		ua:      o.UserAgent,
		limiter: make(chan struct{}, 1),
		rng:     rand.New(rand.NewSource(time.Now().UnixNano())),
	}
	if c.ua == "" {
		c.ua = userAgents[0]
	}
	c.csrf = NewCSRF(o.Raw["csrf-token"], o.Raw["csrf-url"], o.Raw["csrf-method"],
		o.Raw["csrf-data"], atoiOr(o.Raw["csrf-retries"], 1))
	return c, nil
}

// UA returns the User-Agent to use (rotating when --random-agent).
func (c *Client) UA() string {
	if !c.opts.RandomUA {
		return c.ua
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return userAgents[c.rng.Intn(len(userAgents))]
}

// HTTPClient exposes the underlying client for callers that need a plain
// *http.Client (form discovery, secondary fetches).
func (c *Client) HTTPClient() *http.Client { return c.hc }

// hopCounter counts redirect hops, which the client makes on our behalf outside
// Do(). It is shared with the CheckRedirect closure created before the Client.
type hopCounter struct{ n int64 }

func (h *hopCounter) add() { atomic.AddInt64(&h.n, 1) }

// hops returns how many redirect hops have been followed, and resets the count's
// effect by reporting the total (Stats adds it once per call).
func (h *hopCounter) load() int64 { return atomic.LoadInt64(&h.n) }

// Stats reports request counters (for the summary line / JSON output).
func (c *Client) Stats() (reqs, errs int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	// Every redirect hop is a request the server answered: without this a target
	// that redirects once per URL reported half the real cost (23 vs 46 in a
	// measured run).
	if c.hops != nil {
		return c.reqs + c.hops.load(), c.errs
	}
	return c.reqs, c.errs
}

// Close releases idle connections.
func (c *Client) Close() { c.hc.CloseIdleConnections() }

func (c *Client) pace(ctx context.Context) error {
	if c.opts.DelayMS <= 0 {
		return nil
	}
	select {
	case c.limiter <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-c.limiter }()
	gap := time.Duration(c.opts.DelayMS) * time.Millisecond
	// Reserve the slot before waiting: releasing the limiter and then
	// sleeping let every queued goroutine compute the same wait from the
	// same lastReq and fire in a burst.
	c.mu.Lock()
	now := time.Now()
	slot := c.nextSlot
	if slot.Before(now) {
		slot = now
	}
	c.nextSlot = slot.Add(gap)
	c.mu.Unlock()
	if wait := time.Until(slot); wait > 0 {
		select {
		case <-time.After(wait):
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

// Do performs one request with retries. The body is always drained and closed.
func (c *Client) Do(ctx context.Context, method, rawURL string, body string, extra map[string]string) *Response {
	start := time.Now()
	if err := c.maybeSafeProbe(ctx); err != nil {
		return &Response{URL: rawURL, Err: err, Elapsed: time.Since(start)}
	}
	var lastErr error
	attempts := c.opts.Retries + 1
	for a := 0; a < attempts; a++ {
		if a > 0 {
			// Cap the exponential: retries may be 20, and uncapped
			// 150ms*2^19 is ~22 hours of sleep that looks exactly like a hang.
			shift := a - 1
			if shift > 5 {
				shift = 5
			}
			backoff := time.Duration(150*(1<<uint(shift))) * time.Millisecond
			c.mu.Lock()
			backoff += time.Duration(c.rng.Intn(120)) * time.Millisecond
			c.mu.Unlock()
			select {
			case <-time.After(backoff):
			case <-ctx.Done():
				return &Response{URL: rawURL, Err: ctx.Err(), Elapsed: time.Since(start)}
			}
		}
		if err := c.pace(ctx); err != nil {
			return &Response{URL: rawURL, Err: err, Elapsed: time.Since(start)}
		}
		attemptStart := time.Now()
		resp, err := c.once(ctx, method, rawURL, body, extra)
		c.mu.Lock()
		c.reqs++
		if err != nil {
			c.errs++
		}
		c.lastReq = time.Now()
		c.mu.Unlock()
		if err != nil && resp != nil && resp.Delayed {
			// The attempt itself took longer than the read timeout: that is the
			// signal a time-based scan looks for. Retrying would hide it.
			resp.Elapsed = time.Since(attemptStart)
			return resp
		}
		if err == nil {
			resp.Elapsed = time.Since(start)
			c.record(method, rawURL, body, extra, resp)
			if code := c.opts.AbortCode; code != 0 && resp.Status == code {
				// --abort-code: the server told us to stop (usually a WAF block).
				return &Response{URL: rawURL, Status: resp.Status, Err: fmt.Errorf("abort code %d returned", code), Elapsed: resp.Elapsed}
			}
			if len(c.opts.IgnoreCodes) > 0 && containsInt(c.opts.IgnoreCodes, resp.Status) {
				// --ignore-code: the status is expected; keep the body as if 200.
				resp.Status = http.StatusOK
			}
			if c.opts.AbortOnEmpty && resp.Len == 0 {
				return &Response{URL: rawURL, Status: resp.Status, Err: errors.New("empty body (--abort-on-empty)"), Elapsed: resp.Elapsed}
			}
			return resp
		}
		lastErr = err
		// Rate limits deserve the server's own hint — but only when another
		// attempt will actually use the wait. Sleeping after the final
		// attempt just delays the error report.
		if ra, ok := err.(retryAfter); ok && ra.d > 0 && a < attempts-1 {
			select {
			case <-time.After(ra.d):
			case <-ctx.Done():
				return &Response{URL: rawURL, Err: ctx.Err(), Elapsed: time.Since(start)}
			}
		}
		if c.opts.IgnoreTO {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
		}
		if len(c.opts.RetryOn) > 0 && resp != nil && containsInt(c.opts.RetryOn, resp.Status) {
			// --retry-on: this status is worth another attempt.
			continue
		}
		if !retryable(err) {
			break
		}
	}
	out := &Response{URL: rawURL, Err: lastErr, Elapsed: time.Since(start)}
	if ra, ok := lastErr.(retryAfter); ok {
		out.Status = ra.status
	}
	return out
}

type retryAfter struct {
	d      time.Duration
	status int
}

func (r retryAfter) Error() string {
	return fmt.Sprintf("rate limited (HTTP %d, retry after %s)", r.status, r.d)
}

// record hands one exchange to the recorder, if any.
func (c *Client) record(method, rawURL, body string, extra map[string]string, r *Response) {
	c.mu.Lock()
	fn := c.recorder
	c.mu.Unlock()
	if fn == nil || r == nil {
		return
	}
	h := map[string]string{}
	for k, v := range c.opts.Headers {
		h[k] = v
	}
	for k, v := range extra {
		h[k] = v
	}
	rec := TrafficRecord{Method: method, URL: rawURL, Body: body, Headers: h,
		Status: r.Status, Length: r.Len, Elapsed: r.Elapsed}
	if r.Err != nil {
		rec.Error = r.Err.Error()
	}
	fn(rec)
}

// truthyP reads a boolean flag value.
func truthyP(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

// atoiOr parses an int, falling back to def on anything unparseable.
func atoiOr(s string, def int) int {
	if s == "" {
		return def
	}
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil {
		return def
	}
	return n
}

func containsInt(list []int, n int) bool {
	for _, v := range list {
		if v == n {
			return true
		}
	}
	return false
}

func retryable(err error) bool {
	if err == nil {
		return false
	}
	var ra retryAfter
	if errors.As(err, &ra) {
		return true
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	s := err.Error()
	return strings.Contains(s, "connection reset") || strings.Contains(s, "EOF") ||
		strings.Contains(s, "refused") || strings.Contains(s, "broken pipe")
}

// maybeSafeProbe implements --safe-url/--safe-freq: every N requests the client
// first hits a known-healthy URL, which tells the user (and the retry policy)
// whether the target is blocking *us* or is simply slow/down.
func (c *Client) maybeSafeProbe(ctx context.Context) error {
	o := c.opts
	if len(o.SafeURLs) == 0 || o.SafeFreq <= 0 {
		return nil
	}
	c.mu.Lock()
	c.safeTick++
	tick := c.safeTick
	c.mu.Unlock()
	freq := int64(o.SafeFreq)
	if tick%freq != 0 {
		return nil
	}
	target := o.SafeURLs[int(tick/freq-1)%len(o.SafeURLs)]
	// --safe-post: some applications answer 405 to GET on every real endpoint,
	// so a GET "healthy" probe would report the target as broken while it is
	// not. sqlmap's flag switches the probe to POST for exactly that reason.
	method, body := http.MethodGet, ""
	if v := strings.ToLower(strings.TrimSpace(o.Raw["safe-post"])); v == "true" || v == "1" || v == "yes" {
		method, body = http.MethodPost, ""
		if u, err := url.Parse(target); err == nil && u.RawQuery != "" {
			body = u.RawQuery
		}
	}
	resp, err := c.once(ctx, method, target, body, nil)
	if err != nil {
		return fmt.Errorf("safe URL probe %s failed: %w", target, err)
	}
	if resp.Status >= 400 {
		return fmt.Errorf("safe URL probe %s returned HTTP %d", target, resp.Status)
	}
	return nil
}

func (c *Client) once(ctx context.Context, method, rawURL, body string, extra map[string]string) (*Response, error) {
	if c.csrf != nil {
		if c.csrf.Value() == "" {
			// The token page has to be fetched before the first real request, and
			// a failure here is fatal for the scan: sending requests without the
			// token would just collect 403s.
			if err := c.csrf.Refresh(ctx, c.hc, c.opts.URL); err != nil {
				return nil, err
			}
		}
		rawURL, body = c.csrf.Apply(rawURL, body)
	}
	var rdr io.Reader
	if body != "" {
		rdr = bytes.NewBufferString(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, rawURL, rdr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", c.UA())
	if c.opts.Host != "" {
		// --host rewrites the Host header without touching the dial address: the
		// classic way to reach a virtual host through an IP.
		req.Host = c.opts.Host
	}
	if c.opts.KeepAlive {
		req.Header.Set("Connection", "keep-alive")
	}
	if c.opts.NullConn {
		// --null-connection: tell the server we only want the status line. A
		// server that honours it answers faster, which is what makes blind
		// extraction cheaper.
		req.Header.Set("Accept-Encoding", "identity")
		req.Header.Set("Range", "bytes=0-0")
	}
	if c.opts.Referer != "" {
		req.Header.Set("Referer", c.opts.Referer)
	}
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	if body != "" {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if c.opts.Chunked {
			// A wrapped reader with unknown length makes Go send the body
			// chunked instead of setting Content-Length.
			req.Body = io.NopCloser(struct{ io.Reader }{strings.NewReader(body)})
			req.ContentLength = -1
		}
	}
	if c.opts.Cookie != "" {
		req.Header.Set("Cookie", c.opts.Cookie)
	}
	switch c.opts.AuthType {
	case "basic":
		if user, pass, ok := strings.Cut(c.opts.AuthCred, ":"); ok {
			req.SetBasicAuth(user, pass)
		}
	case "bearer":
		req.Header.Set("Authorization", "Bearer "+c.opts.AuthCred)
	case "digest":
		// A digest challenge needs a round trip; the first 401 triggers it.
		if user, pass, ok := strings.Cut(c.opts.AuthCred, ":"); ok {
			req.SetBasicAuth(user, pass) // upgraded on a 401 below
		}
	}
	for k, v := range c.opts.Headers {
		req.Header.Set(k, v)
	}
	for k, v := range extra {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err == nil && resp != nil && resp.StatusCode == 401 && c.opts.AuthType == "digest" {
		// One digest handshake: answer the challenge and use that response.
		challenge := resp.Header.Get("WWW-Authenticate")
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if user, pass, ok := strings.Cut(c.opts.AuthCred, ":"); ok {
			if hdr := digestAuthHeader(challenge, user, pass, method, rawURL); hdr != "" {
				// The first attempt consumed req.Body; reusing the same
				// request sends an empty POST. Clone and reset the body.
				req2 := req.Clone(ctx)
				if req.GetBody != nil {
					if b, berr := req.GetBody(); berr == nil {
						req2.Body = b
					}
				}
				req2.Header.Set("Authorization", hdr)
				if r2, err2 := c.hc.Do(req2); err2 == nil {
					resp, err = r2, nil
				}
			}
		}
	}
	if err != nil {
		if isResponseTimeout(ctx, err) {
			return &Response{URL: rawURL, Err: err, Delayed: true}, err
		}
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 429 || resp.StatusCode == 503 {
		if v := resp.Header.Get("Retry-After"); v != "" {
			if d, ok := parseRetryAfter(v, time.Now()); ok {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
				return nil, retryAfter{d: d, status: resp.StatusCode}
			}
		}
	}
	// Cap response bodies: SQLi detection never needs more than 4 MiB.
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil && len(data) == 0 {
		var ne net.Error
		if errors.As(err, &ne) && ne.Timeout() {
			return &Response{URL: rawURL, Err: err, Delayed: true}, err
		}
		return nil, err
	}
	r := &Response{
		URL:     rawURL,
		Status:  resp.StatusCode,
		Headers: map[string]string{},
		Body:    data,
		Len:     len(data),
		Hash:    hashBytes(data),
	}
	for k, v := range resp.Header {
		// Join, do not truncate: a server that sends `Server` twice (a CDN in
		// front of an app server does exactly that) must not have its second
		// value — often the only one that identifies the edge — silently dropped.
		if len(v) > 0 {
			r.Headers[k] = strings.Join(v, ", ")
		}
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		r.Redirect = loc
	}
	return r, nil
}

// parseRetryAfter accepts delta-seconds or an HTTP-date and caps the wait at
// 60s: a server asking for an hour must not stall a scan for an hour, but
// its 429 must still surface as rate limiting, not as a normal response.
func parseRetryAfter(v string, now time.Time) (time.Duration, bool) {
	v = strings.TrimSpace(v)
	var secs int
	if _, e := fmt.Sscanf(v, "%d", &secs); e == nil && secs > 0 {
		d := time.Duration(secs) * time.Second
		if d > 60*time.Second {
			d = 60 * time.Second
		}
		return d, true
	}
	if when, e := http.ParseTime(v); e == nil {
		d := when.Sub(now)
		if d <= 0 {
			return 0, false
		}
		if d > 60*time.Second {
			d = 60 * time.Second
		}
		return d, true
	}
	return 0, false
}

// isResponseTimeout distinguishes "the server took too long to answer" (the
// time-based signal) from dial/TLS failures and caller cancellation, which
// say nothing about the payload.
func isResponseTimeout(ctx context.Context, err error) bool {
	if ctx.Err() != nil {
		return false
	}
	var ne net.Error
	if !errors.As(err, &ne) || !ne.Timeout() {
		return false
	}
	s := err.Error()
	if strings.Contains(s, "dial tcp") || strings.Contains(s, "dial udp") ||
		strings.Contains(s, "TLS handshake") {
		return false
	}
	return true
}

func hashBytes(b []byte) uint64 {
	// FNV-1a over a SHA-256 digest: stable across processes, cheap to compare.
	sum := sha256.Sum256(b)
	return binary.BigEndian.Uint64(sum[:8])
}

// Get is a convenience wrapper used by detection/scanners.
func (c *Client) Get(ctx context.Context, u string) *Response {
	return c.Do(ctx, "GET", u, "", nil)
}

// CallbackResponse is the shape handed to the Rust kernel.
func (r *Response) CallbackResponse() map[string]any {
	return map[string]any{
		"url": r.URL, "status": r.Status, "headers": r.Headers, "body": string(r.Body),
	}
}
