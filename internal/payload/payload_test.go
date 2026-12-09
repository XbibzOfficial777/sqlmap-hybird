package payload

import (
	"strings"
	"testing"
)

func TestBuildGeneratesFamilies(t *testing.T) {
	s, err := Build("mysql", 3, 5)
	if err != nil {
		t.Fatal(err)
	}
	fams := s.Families()
	for _, want := range []string{"boolean", "error", "union", "time"} {
		found := false
		for _, f := range fams {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Errorf("missing family %q in %v", want, fams)
		}
	}
	if s.Count()["time"] < 2 {
		t.Errorf("expected several time payloads, got %d", s.Count()["time"])
	}
}

func TestRiskGating(t *testing.T) {
	low, _ := Build("mysql", 1, 5)
	high, _ := Build("mysql", 3, 5)
	if len(high.Payloads) <= len(low.Payloads) {
		t.Fatalf("risk 3 should expose more payloads (%d vs %d)", len(high.Payloads), len(low.Payloads))
	}
	if len(low.For("stacked", "1", 0)) != 0 {
		t.Fatal("stacked payloads must be risk-gated")
	}
	if len(high.For("stacked", "1", 0)) == 0 {
		t.Fatal("risk 3 should include stacked payloads")
	}
}

func TestRenderingSubstitutesValueAndColumns(t *testing.T) {
	s, _ := Build("mysql", 1, 5)
	u := s.For("union", "42", 3)
	if len(u) == 0 {
		t.Fatal("no union payloads")
	}
	if !strings.Contains(u[0].SQL, "42") {
		t.Fatalf("value not substituted: %s", u[0].SQL)
	}
	if !strings.Contains(u[0].SQL, "NULL,NULL,NULL") {
		t.Fatalf("columns not substituted: %s", u[0].SQL)
	}
	// without a known column count, union payloads are skipped
	if got := s.For("union", "42", 0); len(got) != 0 {
		t.Fatalf("union should need a column count, got %d", len(got))
	}
}

func TestUnionMarkerAlignment(t *testing.T) {
	q := Union("1", 3, 1, "tok")
	if !strings.Contains(q, "NULL,'tok',NULL") {
		t.Fatalf("marker in wrong position: %s", q)
	}
}

func TestDialectDifferences(t *testing.T) {
	pg, _ := Build("postgresql", 1, 4)
	found := false
	for _, p := range pg.For("time", "1", 0) {
		if strings.Contains(p.SQL, "pg_sleep(4)") {
			found = true
		}
	}
	if !found {
		t.Fatal("postgres time payload should use pg_sleep")
	}
	my, _ := Build("mysql", 1, 4)
	for _, p := range my.For("time", "1", 0) {
		if strings.Contains(p.SQL, "pg_sleep") {
			t.Fatalf("mysql payload leaked postgres syntax: %s", p.SQL)
		}
	}
}
