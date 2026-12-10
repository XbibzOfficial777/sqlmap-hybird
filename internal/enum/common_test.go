package enum

import (
	"os"
	"testing"
)

func TestCommonListsAreUsable(t *testing.T) {
	if len(CommonTables()) < 20 {
		t.Errorf("only %d common table names", len(CommonTables()))
	}
	if len(CommonColumns()) < 15 {
		t.Errorf("only %d common column names", len(CommonColumns()))
	}
	if len(CommonFiles()) < 5 {
		t.Errorf("only %d common file paths", len(CommonFiles()))
	}
	// A copy is returned: a caller must not be able to rewrite the shared list.
	tb := CommonTables()
	tb[0] = "mutated"
	if CommonTables()[0] == "mutated" {
		t.Error("CommonTables leaks its backing array")
	}
}

func TestFindishFilters(t *testing.T) {
	got := Findish(func(p string) bool { return p == "/etc/passwd" })
	if len(got) != 1 || got[0] != "/etc/passwd" {
		t.Fatalf("got %v", got)
	}
	if len(Findish(func(string) bool { return false })) != 0 {
		t.Error("nothing exists, nothing should be reported")
	}
}

func TestDummyRun(t *testing.T) {
	if got := DummyRun(0); len(got) != 10 {
		t.Errorf("default iteration count = %d", len(got))
	}
	if got := DummyRun(3); len(got) != 3 || got[2] != "SELECT 2" {
		t.Errorf("got %v", got)
	}
}

func TestResolveTmpDir(t *testing.T) {
	dir, err := ResolveTmpDir("")
	if err != nil || dir == "" {
		t.Fatalf("default tmp dir: %q %v", dir, err)
	}
	custom := os.TempDir() + "/xqlmap-test-tmp"
	defer os.RemoveAll(custom)
	got, err := ResolveTmpDir(custom)
	if err != nil || got != custom {
		t.Fatalf("got %q (%v)", got, err)
	}
	if st, err := os.Stat(custom); err != nil || !st.IsDir() {
		t.Fatal("--tmp-dir must be created")
	}
}
