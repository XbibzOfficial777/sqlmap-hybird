package target

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"strings"
)

// harFile is the subset of the HTTP Archive format worth reading: the request
// URLs. A HAR is what a browser's devtools exports, so `--har-file` is how a
// session recorded by hand becomes a target list.
type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				Method  string `json:"method"`
				URL     string `json:"url"`
				Headers []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"headers"`
				Cookies []struct {
					Name  string `json:"name"`
					Value string `json:"value"`
				} `json:"cookies"`
				PostData struct {
					Text   string `json:"text"`
					Params []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"params"`
				} `json:"postData"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

// Entry is one HAR request with everything needed to replay it as a target.
type Entry struct {
	Method string
	URL    string
	Body   string
	Cookie string
}

// EntriesFromHAR returns de-duplicated http(s) requests that carry
// parameters in the query or the body. Method and body are preserved: a
// recorded POST login reduced to a bare URL has no injection points.
func EntriesFromHAR(path string) ([]Entry, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("--har-file: %w", err)
	}
	if fi.Size() > 64<<20 {
		return nil, fmt.Errorf("--har-file: %s is %d bytes, over the 64MiB cap", path, fi.Size())
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("--har-file: %w", err)
	}
	var h harFile
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("--har-file %s is not valid HAR JSON: %w", path, err)
	}
	if len(h.Log.Entries) == 0 {
		return nil, fmt.Errorf("--har-file: no entries in %s", path)
	}
	seen := map[string]bool{}
	var out []Entry
	for _, e := range h.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			continue
		}
		body := e.Request.PostData.Text
		if body == "" && len(e.Request.PostData.Params) > 0 {
			vals := url.Values{}
			for _, prm := range e.Request.PostData.Params {
				vals.Add(prm.Name, prm.Value)
			}
			body = vals.Encode()
		}
		if u.RawQuery == "" && body == "" {
			continue
		}
		method := strings.ToUpper(e.Request.Method)
		if method == "" {
			method = "GET"
		}
		key := method + " " + e.Request.URL + " " + body
		if seen[key] {
			continue
		}
		seen[key] = true
		var cookies []string
		for _, c := range e.Request.Cookies {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
		out = append(out, Entry{Method: method, URL: e.Request.URL, Body: body, Cookie: strings.Join(cookies, "; ")})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--har-file: no request with parameters in %s", path)
	}
	return out, nil
}

// URLsFromHAR returns just the URLs of EntriesFromHAR.
func URLsFromHAR(path string) ([]string, error) {
	entries, err := EntriesFromHAR(path)
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.URL)
	}
	return out, nil
}
