package enum

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestClassifyHash(t *testing.T) {
	cases := map[string]string{
		"5f4dcc3b5aa765d61d8327deb882cf99":                                 "md5",
		"da39a3ee5e6b4b0d3255bfef95601890afd80709":                         "sha1",
		"2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae": "sha256",
		"$2y$10$abcdefghijklmnopqrstuv":                                    "bcrypt",
	}
	for in, want := range cases {
		got := ClassifyHash(in)
		if got == nil || got.Name != want {
			t.Errorf("%s → %+v, want %s", in, got, want)
		}
	}
	if ClassifyHash("not-a-hash") != nil {
		t.Error("plain text is not a hash")
	}
	if !HashingAllowed(false) || HashingAllowed(true) {
		t.Error("--disable-hashing must suppress cracking")
	}
}

func TestMurphyRate(t *testing.T) {
	for _, bad := range []string{"1", "101", "abc"} {
		if _, err := ParseMurphyRate(bad); err == nil {
			t.Errorf("%q should be rejected", bad)
		}
	}
	if n, err := ParseMurphyRate("50"); err != nil || n != 50 {
		t.Fatalf("got %d %v", n, err)
	}
	if MurphyShouldFail(0, 0) {
		t.Error("no rate, no failure")
	}
	if !MurphyShouldFail(2, 0) || MurphyShouldFail(2, 1) {
		t.Error("rate 2 should fail every third draw")
	}
}

func TestPurgeAndStale(t *testing.T) {
	dir := t.TempDir()
	f := filepath.Join(dir, "sess.sqlite")
	if _, err := PurgeSession(f); err != nil {
		t.Fatalf("purging a missing session is not an error: %v", err)
	}
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if removed, err := PurgeSession(f); !removed || err != nil {
		t.Fatalf("removed=%v err=%v", removed, err)
	}
	if _, err := PurgeSession(""); err == nil {
		t.Error("--purge with no session must complain")
	}

	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := os.Chtimes(f, old, old); err != nil {
		t.Fatal(err)
	}
	if !StaleSession(f, time.Now(), 24*time.Hour) {
		t.Error("a 2-day-old session is stale")
	}
	if StaleSession(f, time.Now(), 72*time.Hour) {
		t.Error("not stale within the window")
	}
}
