package report

import (
	"os"
	"testing"
)

func TestBarePayload(t *testing.T) {
	cases := map[string]string{
		`sqlmap -u "http://x/?id=1" --dbs`:                     "--dbs",
		`python sqlmap.py -u http://x/?id=1 --batch -v3 --dbs`: "--dbs",
		`sqlmap -u http://x/?id=1 --batch`:                     "",
		`sqlmap -u http://x/?id=1`:                             "",
		`nothing here`:                                         "",
	}
	for in, want := range cases {
		if got := BarePayload(in); got != want {
			t.Errorf("%q → %q, want %q", in, got, want)
		}
	}
}

func TestOfflineNoteDescribesWithoutSending(t *testing.T) {
	got := OfflineNote(OfflineOpts{URL: "http://t/?id=1", Payload: "--dbs"})
	if !containsStr([]string{}, "") && !contains(got, "no request will be sent") {
		t.Fatalf("note = %q", got)
	}
	if !contains(got, "http://t/?id=1") || !contains(got, "--dbs") || !contains(got, "GET") {
		t.Fatalf("note = %q", got)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

func TestParseGooglePage(t *testing.T) {
	html := `<input name="q" value="inurl:view.php?id=">` +
		`<a href="/url?q=http://a.example/v.php%3Fid%3D1&sa=U">a</a>` +
		`<a href="/url?q=http://b.example/v.php%3Fid%3D2&sa=U">b</a>` +
		`<a href="/url?q=http://b.example/v.php%3Fid%3D2&sa=U">dup</a>`
	ctx := ParseGooglePage(html)
	if ctx.Dork != "inurl:view.php?id=" {
		t.Errorf("dork = %q", ctx.Dork)
	}
	if len(ctx.Results) != 2 {
		t.Errorf("results = %v", ctx.Results)
	}
}

func TestMSFPath(t *testing.T) {
	dir := t.TempDir()
	if got, err := MSFPath(dir); err != nil || got != dir {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err := MSFPath(""); err != nil {
		t.Errorf("empty path is allowed: %v", err)
	}
	if _, err := MSFPath(dir + "/nope"); err == nil {
		t.Error("a missing path must be reported")
	}
	f := dir + "/file"
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MSFPath(f); err == nil {
		t.Error("a file is not a directory")
	}
}

func TestForceDNSPar(t *testing.T) {
	if ForceDNSPar("", "id") != "id" {
		t.Error("fallback")
	}
	if ForceDNSPar(" 3 ", "id") != "3" {
		t.Error("trimming")
	}
}
