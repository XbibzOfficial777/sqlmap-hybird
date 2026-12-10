package target

import "testing"

const page = `<html><body>
<form action="/search" method="get">
  <input name="q" value="">
  <input type="submit" name="go" value="Search">
</form>
<form action="/login.php" method="POST">
  <input name="user">
  <input name="pass" type="password">
  <input type="hidden" name="csrf" value="t0k">
  <button>Sign in</button>
</form>
<form action=""><input name="x"></form>
</body></html>`

func TestParseFormsFindsBothForms(t *testing.T) {
	forms := ParseForms(page, "http://127.0.0.1:8080/index.php")
	if len(forms) != 3 {
		t.Fatalf("expected 3 forms, got %d: %+v", len(forms), forms)
	}
	// Relative action resolved against the page.
	if forms[0].Action != "http://127.0.0.1:8080/search" || forms[0].Method != "GET" {
		t.Errorf("form 0 = %+v", forms[0])
	}
	if len(forms[0].Params) != 1 || forms[0].Params[0].Name != "q" {
		t.Errorf("submit button leaked into the parameters: %+v", forms[0].Params)
	}
	// POST form: hidden inputs are injection points (a CSRF token is a parameter
	// like any other as far as testing goes).
	if forms[1].Method != "POST" || len(forms[1].Params) != 3 {
		t.Errorf("form 1 = %+v", forms[1])
	}
	if forms[1].Params[0].Location != "POST" {
		t.Errorf("POST form parameters must be body parameters: %+v", forms[1].Params[0])
	}
	// No action: the page itself.
	if forms[2].Action != "http://127.0.0.1:8080/index.php" {
		t.Errorf("empty action not resolved: %+v", forms[2])
	}
}

func TestParseFormsIgnoresGarbage(t *testing.T) {
	if got := ParseForms("<html>no forms", "http://127.0.0.1/"); len(got) != 0 {
		t.Fatalf("got %+v", got)
	}
	if got := ParseForms(page, "://bad"); len(got) != 0 {
		t.Fatalf("a bad base URL must yield nothing, got %+v", got)
	}
}

// A form must become a usable target: this is what makes `--forms` more than a
// listing.
func TestFormBecomesATarget(t *testing.T) {
	forms := ParseForms(page, "http://127.0.0.1:8080/index.php")
	f := forms[1]
	var post string
	for i, p := range f.Params {
		if i > 0 {
			post += "&"
		}
		post += p.Name + "=" + p.Value
	}
	tg, err := Parse(f.Action, f.Method, post, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(tg.Points) != 3 {
		t.Fatalf("points = %+v", tg.Points)
	}
}
