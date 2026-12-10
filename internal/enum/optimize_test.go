package enum

import (
	"testing"

	"github.com/xqlmap/xqlmap/internal/cli"
)

func TestCharRangeDefaultsToPrintableASCII(t *testing.T) {
	e := &Enumerator{Opts: cli.Defaults()}
	lo, hi := e.charRange()
	if lo != 32 || hi != 126 {
		t.Fatalf("range = %d..%d", lo, hi)
	}
}

func TestFirstAndLastCharNarrowTheSearch(t *testing.T) {
	o := cli.Defaults()
	o.Raw["first-char"] = "48"
	o.Raw["last-char"] = "57"
	e := &Enumerator{Opts: o}
	lo, hi := e.charRange()
	if lo != 48 || hi != 57 {
		t.Fatalf("range = %d..%d", lo, hi)
	}
	// A reversed range is normalised instead of producing an empty search.
	o.Raw["first-char"], o.Raw["last-char"] = "57", "48"
	if lo, hi = e.charRange(); lo != 48 || hi != 57 {
		t.Fatalf("reversed range = %d..%d", lo, hi)
	}
}

func TestPredictedOrderPutsLikelyCharactersFirst(t *testing.T) {
	order := predictedOrder(32, 126)
	if len(order) != 126-32+1 {
		t.Fatalf("the order must contain every character once, got %d", len(order))
	}
	if order[0] != 'a' {
		t.Errorf("the first guess should be a common character, got %q", order[0])
	}
	seen := map[int]bool{}
	for _, n := range order {
		if seen[n] {
			t.Fatalf("duplicate %d in the predicted order", n)
		}
		seen[n] = true
	}
	if got := predictedOrder('x', 'z'); len(got) != 3 {
		t.Fatalf("a narrow range must stay narrow: %v", got)
	}
}

func TestOracleCacheCountsSavedRequests(t *testing.T) {
	c := NewOracleCache()
	if _, ok := c.Get("k"); ok {
		t.Fatal("empty cache returned a hit")
	}
	c.Put("k", true)
	if v, ok := c.Get("k"); !ok || !v {
		t.Fatal("cache did not return the stored answer")
	}
	if c.Hits() != 1 {
		t.Fatalf("hits = %d", c.Hits())
	}
	// A nil cache is safe: --optimize off must not need a special path.
	var nilCache *OracleCache
	nilCache.Put("x", true)
	if _, ok := nilCache.Get("x"); ok {
		t.Fatal("nil cache returned a hit")
	}
	if nilCache.Hits() != 0 {
		t.Fatal("nil cache reported hits")
	}
}
