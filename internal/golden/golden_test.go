// Package golden replays recorded fixtures instead of touching the network.
//
// Each fixture is a small JSON document describing how a target answers a given
// request (ordered rules, first match wins) plus the techniques the engine is
// expected to report. This is the regression net: when detection logic changes,
// these fixtures catch both new false positives and lost true positives without
// needing a vulnerable host.
package golden

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
)

// Rule matches on the raw query string (and optional body).
type Rule struct {
	Contains string `json:"contains"`
	Status   int    `json:"status"`
	Body     string `json:"body"`
	DelayMS  int    `json:"delay_ms"`
}

// Fixture is one recorded target.
type Fixture struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	DefaultBody string   `json:"default_body"`
	DefaultCode int      `json:"default_status"`
	Rules       []Rule   `json:"rules"`
	Techniques  []string `json:"expect_techniques"`
	NotExpected []string `json:"expect_none"`
	Level       int      `json:"level"`
	Risk        int      `json:"risk"`
	ScanWith    string   `json:"technique_flag"`
}

func loadFixtures(t *testing.T) []Fixture {
	t.Helper()
	files, err := filepath.Glob("fixtures/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no fixtures found: %v", err)
	}
	var out []Fixture
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		var fx Fixture
		if err := json.Unmarshal(b, &fx); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if fx.Name == "" {
			fx.Name = filepath.Base(f)
		}
		if fx.DefaultCode == 0 {
			fx.DefaultCode = 200
		}
		if fx.Level == 0 {
			fx.Level = 2
		}
		if fx.Risk == 0 {
			fx.Risk = 1
		}
		if fx.ScanWith == "" {
			fx.ScanWith = "BEU"
		}
		if fx.DefaultBody == "" {
			fx.DefaultBody = "<html><body><h1>Shop</h1><ul><li>Widget</li></ul></body></html>"
		}
		out = append(out, fx)
	}
	return out
}

// emulateUnion reflects a marker when a UNION with the declared arity is sent.
// `columns` is how many result columns the emulated query has.
func emulateUnion(value string, columns int) (string, bool) {
	up := strings.ToUpper(value)
	i := strings.Index(up, "UNION SELECT")
	if i < 0 {
		return "", false
	}
	// MySQL executable comments are executable: strip the wrapper first.
	clean := strings.NewReplacer("/*!50000UNION*/", "UNION", "/*!50000SELECT*/", "SELECT").Replace(value)
	up = strings.ToUpper(clean)
	if i = strings.Index(up, "UNION SELECT"); i >= 0 {
		value = clean
	}
	sel := value[i+len("UNION SELECT"):]
	if j := strings.Index(sel, "--"); j >= 0 {
		sel = sel[:j]
	}
	parts := strings.Split(sel, ",")
	if len(parts) != columns {
		return "", false // wrong arity: the emulated DB errors out
	}
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, "'") && strings.HasSuffix(p, "'") && len(p) > 2 {
			return strings.Trim(p, "'"), true
		}
	}
	return "", true
}

// serverFor emulates the fixture. Rules are matched against the *decoded*
// parameter value, because encoding differs per boundary shape.
func serverFor(fx Fixture) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		decoded := q.Get("id")
		if decoded == "" {
			decoded = q.Get("item")
		}
		// generic UNION emulation for fixtures that expect it
		for _, want := range fx.Techniques {
			if want == "UNION query" {
				if marker, arityOK := emulateUnion(decoded, 3); arityOK {
					fmt.Fprintf(w, "<html><body><p>~%s~</p></body></html>", marker)
					return
				}
				if strings.Contains(strings.ToUpper(decoded), "UNION SELECT") {
					w.WriteHeader(500)
					fmt.Fprint(w, "<html>The used SELECT statements have a different number of columns</html>")
					return
				}
			}
		}
		for _, rule := range fx.Rules {
			if strings.Contains(decoded, rule.Contains) || strings.Contains(r.URL.RawQuery, rule.Contains) {
				if rule.Status != 0 {
					w.WriteHeader(rule.Status)
				}
				fmt.Fprint(w, rule.Body)
				return
			}
		}
		w.WriteHeader(fx.DefaultCode)
		fmt.Fprint(w, fx.DefaultBody)
	}))
}

func TestGoldenFixtures(t *testing.T) {
	fixtures := loadFixtures(t)
	if len(fixtures) < 6 {
		t.Fatalf("expected a meaningful corpus, got %d fixture(s)", len(fixtures))
	}
	for _, fx := range fixtures {
		fx := fx
		t.Run(fx.Name, func(t *testing.T) {
			srv := serverFor(fx)
			defer srv.Close()

			o, err := cli.Parse([]string{"-u", srv.URL + "/item?id=1", "--batch", "--silent"})
			if err != nil {
				t.Fatal(err)
			}
			o.Level = fx.Level
			o.Risk = fx.Risk
			o.Technique = fx.ScanWith
			o.WAFDetect = false // WAF behaviour has its own fixtures/tests

			runner, err := scan.New(o, logx.New(logx.Critical, false, 0))
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60e9)
			defer cancel()
			rep, err := runner.Run(ctx, "golden")
			if err != nil {
				t.Fatalf("scan: %v", err)
			}

			found := map[string]bool{}
			for _, f := range rep.Findings {
				found[f.Technique] = true
			}
			for _, want := range fx.Techniques {
				if !found[want] {
					t.Errorf("%s: expected technique %q, findings=%s", fx.Description, want, keys(found))
				}
			}
			for _, bad := range fx.NotExpected {
				if found[bad] {
					t.Errorf("%s: false positive, technique %q reported", fx.Description, bad)
				}
			}
		})
	}
}

func keys(m map[string]bool) string {
	var k []string
	for x := range m {
		k = append(k, x)
	}
	if len(k) == 0 {
		return "none"
	}
	return strings.Join(k, ",")
}
