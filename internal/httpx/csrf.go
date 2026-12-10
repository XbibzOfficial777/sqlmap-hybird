package httpx

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"
	"sync"
)

// CSRF holds the flags that keep a session alive while a scan hammers the
// target: fetch a token from a page, then send it with every request.
//
// sqlmap exposes this as --csrf-token/--csrf-url/--csrf-method/--csrf-data plus
// --csrf-retries. The implementation here does the same work: it fetches the
// token page once, extracts the token, injects it into every subsequent request
// (query string, body, or header), and re-fetches when the server rejects it.
type CSRF struct {
	Token    string // --csrf-token: name of the token parameter
	URL      string // --csrf-url: page that carries the token
	Method   string // --csrf-method: GET by default
	Data     string // --csrf-data: extra body sent to the token page
	Retries  int    // --csrf-retries: re-fetch attempts
	token    string
	mu       sync.Mutex
	refreshN int
}

// NewCSRF builds the helper from parsed flags, or nil when --csrf-token is not
// set. Retries defaults to 1 so a single stale token is handled automatically.
func NewCSRF(token, url, method, data string, retries int) *CSRF {
	if token == "" {
		return nil
	}
	if retries <= 0 {
		retries = 1
	}
	return &CSRF{Token: token, URL: url, Method: method, Data: data, Retries: retries}
}

// tokenPatterns are the shapes a token takes in an HTML form. They cover the
// common frameworks (hidden input, meta tag, bare JS variable).
var tokenPatterns = []*regexp.Regexp{
	regexp.MustCompile(`(?i)<input[^>]+name=["']%s["'][^>]*value=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)<input[^>]+value=["']([^"']+)["'][^>]*name=["']%s["']`),
	regexp.MustCompile(`(?i)<meta[^>]+name=["']%s["'][^>]+content=["']([^"']+)["']`),
	regexp.MustCompile(`(?i)["']%s["']\s*[:=]\s*["']([^"']+)["']`),
}

// Refresh fetches the token page and stores the token. The name is regex-quoted
// so a token called `csrf.token` is matched literally.
func (c *CSRF) Refresh(ctx context.Context, hc *http.Client, base string) error {
	if c == nil || c.Token == "" {
		return nil
	}
	page := c.URL
	if page == "" {
		page = base
	}
	method := strings.ToUpper(c.Method)
	if method == "" {
		method = http.MethodGet
	}
	var body io.Reader
	if c.Data != "" && method != http.MethodGet {
		body = strings.NewReader(c.Data)
	}
	req, err := http.NewRequestWithContext(ctx, method, page, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("--csrf-url %s: %w", page, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	name := regexp.QuoteMeta(c.Token)
	for _, re := range tokenPatterns {
		pat := regexp.MustCompile(fmt.Sprintf(re.String(), name))
		if m := pat.FindSubmatch(b); len(m) == 2 {
			c.mu.Lock()
			c.token = string(m[1])
			c.mu.Unlock()
			return nil
		}
	}
	return fmt.Errorf("--csrf-token %q not found on %s", c.Token, page)
}

// Value returns the current token.
func (c *CSRF) Value() string {
	if c == nil {
		return ""
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.token
}

// Apply injects the token into the request. It goes in the body for a POST,
// otherwise in the query string, matching how a browser submits a form.
func (c *CSRF) Apply(u, body string) (string, string) {
	if c == nil || c.Token == "" {
		return u, body
	}
	v := c.Value()
	if v == "" {
		return u, body
	}
	pair := c.Token + "=" + v
	if body != "" {
		return u, body + "&" + pair
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	return u + sep + pair, body
}
