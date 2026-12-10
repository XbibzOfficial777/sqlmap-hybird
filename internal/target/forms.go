package target

import (
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
)

// Form is one <form> found on a page, reduced to what the engine needs: where to
// send it, how, and which parameters it carries.
type Form struct {
	Action string
	Method string
	Params []Point
}

var formRe = regexp.MustCompile(`(?is)<form\b([^>]*)>(.*?)</form>`)
var inputRe = regexp.MustCompile(`(?is)<(?:input|select|textarea)\b([^>]*)>`)
var attrRe = regexp.MustCompile(`(?is)([a-zA-Z_:][-a-zA-Z0-9_:.]*)\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))`)

// ParseForms extracts every form from an HTML page. `base` is used to resolve a
// relative action attribute, which is how most real pages write it.
//
// `--forms` exists because a target with no query string (a search box, a login
// page) is otherwise invisible to the engine: the injection lives in the form.
func ParseForms(html, base string) []Form {
	baseURL, err := url.Parse(base)
	if err != nil {
		return nil
	}
	var out []Form
	for _, m := range formRe.FindAllStringSubmatch(html, -1) {
		attrs := parseAttrs(m[1])
		f := Form{Method: strings.ToUpper(attrs["method"]), Action: attrs["action"]}
		if f.Method == "" {
			f.Method = http.MethodGet
		}
		if f.Action == "" {
			f.Action = base
		} else if au, err := url.Parse(f.Action); err == nil {
			f.Action = baseURL.ResolveReference(au).String()
		}
		for _, im := range inputRe.FindAllStringSubmatch(m[2], -1) {
			ia := parseAttrs(im[1])
			name := ia["name"]
			if name == "" {
				continue
			}
			// Submit buttons and CSRF tokens are not injection points.
			typ := strings.ToLower(ia["type"])
			if typ == "submit" || typ == "button" || typ == "image" || typ == "reset" {
				continue
			}
			f.Params = append(f.Params, Point{Name: name, Value: ia["value"], Location: locationFor(f.Method)})
		}
		if len(f.Params) > 0 {
			out = append(out, f)
		}
	}
	return out
}

func locationFor(method string) string {
	if method == http.MethodPost {
		return "POST"
	}
	return "GET"
}

func parseAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(s, -1) {
		val := m[3]
		if val == "" {
			val = m[4]
		}
		if val == "" {
			val = m[5]
		}
		out[strings.ToLower(m[1])] = val
	}
	return out
}

// FormsFromURL fetches a page and returns its forms. Used by `--forms` when the
// target is a page rather than a form submission.
func FormsFromURL(client *http.Client, page string) ([]Form, error) {
	req, err := http.NewRequest(http.MethodGet, page, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("--forms: %w", err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return ParseForms(string(b), page), nil
}

// FormsFromFile reads a saved page (for tests and offline use).
func FormsFromFile(path, base string) ([]Form, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseForms(string(b), base), nil
}
