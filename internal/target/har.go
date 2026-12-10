package target

import (
	"encoding/json"
	"fmt"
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
				Method   string `json:"method"`
				URL      string `json:"url"`
				PostData struct {
					Text string `json:"text"`
				} `json:"postData"`
			} `json:"request"`
		} `json:"entries"`
	} `json:"log"`
}

// URLsFromHAR returns the request URLs in a HAR file, de-duplicated in order.
// Only URLs with a query string are returned: a page with no parameters cannot
// be tested, and including it would just add noise.
func URLsFromHAR(path string) ([]string, error) {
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
	var out []string
	for _, e := range h.Log.Entries {
		u := e.Request.URL
		if u == "" || seen[u] {
			continue
		}
		if !strings.Contains(u, "?") && e.Request.PostData.Text == "" {
			continue
		}
		seen[u] = true
		out = append(out, u)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("--har-file: no request with parameters in %s", path)
	}
	return out, nil
}
