package cli

import (
	"testing"
	"time"
)

func TestTimeLimit(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x"})
	if d, err := o.TimeLimit(); err != nil || d != 0 {
		t.Fatalf("no flag must mean no limit: %v %v", d, err)
	}
	o, _ = Parse([]string{"-u", "http://127.0.0.1/x", "--time-limit=90"})
	if d, err := o.TimeLimit(); err != nil || d != 90*time.Second {
		t.Fatalf("limit = %v (%v)", d, err)
	}
	o, _ = Parse([]string{"-u", "http://127.0.0.1/x", "--time-limit=soon"})
	if _, err := o.TimeLimit(); err == nil {
		t.Fatal("a non-numeric --time-limit must be reported")
	}
}

func TestScopeCompilesAndFilters(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--scope=127\\.0\\.0\\.1/product"})
	in, err := o.Scope()
	if err != nil {
		t.Fatal(err)
	}
	if !in("http://127.0.0.1/product?id=1") {
		t.Error("in-scope URL rejected")
	}
	if in("http://127.0.0.1/admin") {
		t.Error("out-of-scope URL accepted")
	}

	bad, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--scope=([unclosed"})
	if _, err := bad.Scope(); err == nil {
		t.Fatal("an invalid --scope must be reported")
	}
}

func TestDelimitersAndEncodingDefaults(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x"})
	if o.ParamDel() != "&" || o.CookieDel() != "&" {
		t.Errorf("default delimiters = %q/%q", o.ParamDel(), o.CookieDel())
	}
	if o.Encoding() != "utf-8" {
		t.Errorf("default encoding = %q", o.Encoding())
	}
	o, _ = Parse([]string{"-u", "http://127.0.0.1/x", "--param-del=;", "--cookie-del=:", "--encoding=latin1"})
	if o.ParamDel() != ";" || o.CookieDel() != ":" || o.Encoding() != "latin1" {
		t.Errorf("explicit values lost: %q/%q/%q", o.ParamDel(), o.CookieDel(), o.Encoding())
	}
}

func TestCrawlKnobs(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--crawl-depth=4",
		"--crawl-exclude=logout,delete"})
	d, err := o.CrawlDepth()
	if err != nil || d != 4 {
		t.Fatalf("depth = %d (%v)", d, err)
	}
	ex := o.CrawlExclude()
	if len(ex) != 2 || ex[0] != "logout" || ex[1] != "delete" {
		t.Fatalf("exclude = %v", ex)
	}
	bad, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--crawl-depth=99"})
	if _, err := bad.CrawlDepth(); err == nil {
		t.Fatal("an out-of-range --crawl-depth must be reported")
	}
}

func TestBooleanPolicies(t *testing.T) {
	o, _ := Parse([]string{"-u", "http://127.0.0.1/x", "--cleanup", "--forms", "--skip-url-encode"})
	if !o.Cleanup() || !o.Forms() || !o.SkipURLEncode() {
		t.Fatalf("policies not set: cleanup=%v forms=%v url=%v", o.Cleanup(), o.Forms(), o.SkipURLEncode())
	}
	plain, _ := Parse([]string{"-u", "http://127.0.0.1/x"})
	if plain.Cleanup() || plain.Forms() || plain.SkipURLEncode() || plain.SkipXMLEncode() {
		t.Fatal("defaults must be off")
	}
}
