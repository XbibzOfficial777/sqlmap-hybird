package sqlo

import (
	"strings"
	"testing"
)

func TestParseHashDump(t *testing.T) {
	raw := "root:*81F5E21E35407D884A6CD4A731AEBFB6AF209E1B\nalice:5f4dcc3b5aa765d61d8327deb882cf99\n\nmalformed\nnohash:\n"
	got := ParseHashDump(raw)
	if len(got) != 2 {
		t.Fatalf("got %d entries: %+v", len(got), got)
	}
	if got[0].User != "root" || !strings.Contains(got[0].Hash, "81F5E2") {
		t.Errorf("first = %+v", got[0])
	}
	if got[1].User != "alice" || got[1].Kind != "md5" {
		t.Errorf("a plain md5 must be recognised: %+v", got[1])
	}
}

func TestHashStatsAndReport(t *testing.T) {
	entries := ParseHashDump("a:5f4dcc3b5aa765d61d8327deb882cf99\nb:\nc:zzz")
	entries = append(entries, HashEntry{User: "c", Hash: "zzz"})
	total, byKind := HashStats(entries)
	if total != 3 || byKind["md5"] != 1 || byKind["unknown"] != 2 {
		t.Fatalf("total=%d byKind=%v", total, byKind)
	}
	if kinds := SortedKinds(byKind); kinds[0] != "md5" || kinds[1] != "unknown" {
		t.Errorf("kinds = %v", kinds)
	}
	rep := FormatHashReport(entries)
	if !strings.Contains(rep, "alice") && !strings.Contains(rep, "a: ") {
		t.Errorf("report = %q", rep)
	}
	if !strings.Contains(rep, "unrecognised") {
		t.Errorf("an unknown hash must say so: %q", rep)
	}
}

// --dummy data must never be mistaken for real credentials.
func TestDecoysAreKeptApart(t *testing.T) {
	real := []HashEntry{{User: "root", Hash: "x"}}
	mixed := append(DecoyHashes(), real...)
	if got := RealOnly(mixed); len(got) != 1 || got[0].User != "root" {
		t.Fatalf("RealOnly = %+v", got)
	}
	if _, byKind := HashStats(DecoyHashes()); byKind["md5"] == 0 {
		t.Error("decoys should look like real hashes")
	}
}
