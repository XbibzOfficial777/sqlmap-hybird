package target

import (
	"strings"
	"testing"
)

func TestParseGetAndSubstitute(t *testing.T) {
	tg, err := Parse("http://shop.test/product.php?id=1&cat=2", "GET", "", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tg.Points) != 2 {
		t.Fatalf("expected 2 points, got %d", len(tg.Points))
	}
	u := tg.URLWith(pointNamed(t, tg, "id"), "1'")
	if !strings.Contains(u, "id=1%27") {
		t.Fatalf("payload not encoded: %s", u)
	}
	if !strings.Contains(u, "cat=2") {
		t.Fatalf("other params must be preserved: %s", u)
	}
}

func TestParsePost(t *testing.T) {
	tg, err := Parse("http://shop.test/login", "GET", "user=admin&pass=x", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if tg.Method != "POST" {
		t.Fatalf("data should force POST, got %s", tg.Method)
	}
	u, body, _ := tg.Request(tg.Points[0], "admin'--", "")
	if u != "http://shop.test/login" {
		t.Fatalf("URL must stay clean for POST injection: %s", u)
	}
	if !strings.Contains(body, "admin%27--") {
		t.Fatalf("body must carry payload: %s", body)
	}
}

func TestParseCookie(t *testing.T) {
	tg, err := Parse("http://shop.test/a", "GET", "", "sid=abc; theme=dark", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tg.Points) != 2 || tg.Points[0].Location != "COOKIE" {
		t.Fatalf("cookie points missing: %+v", tg.Points)
	}
	_, _, ck := tg.Request(tg.Points[0], "abc'", "sid=abc; theme=dark")
	if !strings.Contains(ck, "sid=abc'") {
		t.Fatalf("cookie payload not applied: %s", ck)
	}
	if !strings.Contains(ck, "theme=dark") {
		t.Fatalf("other cookies must survive: %s", ck)
	}
}

func TestOnlySkipFilters(t *testing.T) {
	tg, err := Parse("http://shop.test/a?id=1&cat=2&page=3", "GET", "", "", "id,page", "cat")
	if err != nil {
		t.Fatal(err)
	}
	// --param id,page means "test these", --skip cat removes cat.
	if len(tg.Points) != 2 {
		t.Fatalf("filter wrong: %+v", tg.Points)
	}
	for _, p := range tg.Points {
		if p.Name == "cat" {
			t.Fatalf("skipped param leaked through: %+v", tg.Points)
		}
	}
}

func TestNoParamsIsError(t *testing.T) {
	if _, err := Parse("http://shop.test/a", "GET", "", "", "", ""); err == nil {
		t.Fatal("expected an error when no parameters exist")
	}
}

func pointNamed(t *testing.T, tg *Target, name string) Point {
	t.Helper()
	for _, p := range tg.Points {
		if p.Name == name {
			return p
		}
	}
	t.Fatalf("point %q not found", name)
	return Point{}
}
