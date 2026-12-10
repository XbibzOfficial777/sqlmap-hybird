package detect

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/httpx"
)

// A page where the true and false branches have the SAME length: only an
// explicit marker can tell them apart.
const pageA = `<html><title>Shop</title><body>Widget A$9 in stock</body></html>`
const pageB = `<html><title>Shop</title><body>Widget A$9 sold_out</body></html>`

func TestSameLengthBranchesAreNotDistinguishableByLength(t *testing.T) {
	if len(pageA) != len(pageB) {
		t.Fatalf("fixture is not length-equal: %d vs %d", len(pageA), len(pageB))
	}
}

func TestStringMatcherPicksTheTrueBranch(t *testing.T) {
	m := &Matcher{String: "in stock"}
	rTrue := &httpx.Response{Status: 200, Body: []byte(pageA)}
	rFalse := &httpx.Response{Status: 200, Body: []byte(pageB)}
	if yes, ok := m.IsTrue(rTrue); !ok || !yes {
		t.Fatal("--string should mark the true branch")
	}
	if yes, ok := m.IsTrue(rFalse); !ok || yes {
		t.Fatal("--string must not mark the false branch")
	}
}

func TestNotStringInverts(t *testing.T) {
	m := &Matcher{NotString: "sold_out"}
	if yes, _ := m.IsTrue(&httpx.Response{Body: []byte(pageA)}); !yes {
		t.Error("a page without the marker is the true branch")
	}
	if yes, _ := m.IsTrue(&httpx.Response{Body: []byte(pageB)}); yes {
		t.Error("a page with the marker is the false branch")
	}
}

func TestRegexpAndCode(t *testing.T) {
	m, err := BuildMatcher(&cli.Options{Raw: map[string]string{"regexp": `stock|sold`, "code": "200"}})
	if err != nil {
		t.Fatal(err)
	}
	if yes, ok := m.IsTrue(&httpx.Response{Status: 200, Body: []byte(pageA)}); !ok || !yes {
		t.Error("regexp+code should match")
	}
	if yes, ok := m.IsTrue(&httpx.Response{Status: 500, Body: []byte(pageA)}); !ok || yes {
		t.Error("--code=200 must reject a 500 response even when the pattern matches")
	}
}

func TestInvalidPatternIsAUsageError(t *testing.T) {
	if _, err := BuildMatcher(&cli.Options{Raw: map[string]string{"regexp": "([unclosed"}}); err == nil {
		t.Fatal("an invalid --regexp must be reported, not ignored")
	}
	if _, err := BuildMatcher(&cli.Options{Raw: map[string]string{"code": "abc"}}); err == nil {
		t.Fatal("a non-numeric --code must be reported")
	}
}

func TestTitlesAndTextOnlySelectWhatIsCompared(t *testing.T) {
	noisy := `<html><title>Admin</title><body><b>in stock</b> <!-- noise --></body></html>`
	if got := titleOf(noisy); got != "Admin" {
		t.Errorf("titleOf = %q", got)
	}
	if got := stripTags(noisy); got != "Admin in stock" {
		t.Errorf("stripTags = %q", got)
	}
	// A tag-only marker must not match when --text-only is on.
	m := &Matcher{String: "<b>", TextOnly: true}
	if yes, ok := m.IsTrue(&httpx.Response{Body: []byte(noisy)}); !ok || yes {
		t.Error("--text-only must compare text, not markup")
	}
}

func TestInactiveMatcherDefersToTheStructuralComparison(t *testing.T) {
	m := &Matcher{}
	if _, ok := m.IsTrue(&httpx.Response{Body: []byte(pageA)}); ok {
		t.Fatal("without criteria the matcher must not decide")
	}
}

// End-to-end over a real server: the matcher sees what the HTTP client returns.
func TestMatcherOverARealResponse(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("id") == "1" {
			_, _ = w.Write([]byte(pageA))
			return
		}
		_, _ = w.Write([]byte(pageB))
	}))
	defer srv.Close()
	c, err := httpx.New(cli.Defaults())
	if err != nil {
		t.Fatal(err)
	}
	m := &Matcher{String: "in stock"}
	r1 := c.Do(t.Context(), "GET", srv.URL+"/p?id=1", "", nil)
	r2 := c.Do(t.Context(), "GET", srv.URL+"/p?id=2", "", nil)
	if yes, _ := m.IsTrue(r1); !yes {
		t.Fatal("id=1 should be the true branch")
	}
	if yes, _ := m.IsTrue(r2); yes {
		t.Fatal("id=2 should not be the true branch")
	}
}

// --prefix/--suffix must reach the wire: a payload inside a quoted context needs
// them, and a silent no-op would look like "the target is not injectable".
func TestPrefixAndSuffixWrapThePayload(t *testing.T) {
	o := cli.Defaults()
	o.Prefix = "')"
	o.Suffix = "-- -"
	e := &Engine{Opts: o}
	if got := e.payload("1 AND 1=1"); got != "')1 AND 1=1-- -" {
		t.Errorf("payload = %q", got)
	}
	if got := (&Engine{Opts: cli.Defaults()}).payload("x"); got != "x" {
		t.Errorf("without prefix/suffix the payload must be untouched, got %q", got)
	}
}
