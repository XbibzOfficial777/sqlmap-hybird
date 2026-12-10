//go:build cgo

package kernel

import (
	"fmt"
	"sync"
	"testing"
)

// The kernel keeps per-call context on the C side and a handler registry in Go.
// If either is shared unsafely, parallel scans corrupt each other — and this is
// the failure mode that only shows up in production, under --threads.
func TestConcurrentKernelCallsAreIsolated(t *testing.T) {
	const workers = 16
	const perWorker = 40

	var wg sync.WaitGroup
	errs := make(chan error, workers*perWorker)

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			for i := 0; i < perWorker; i++ {
				payload := fmt.Sprintf("1 UNION SELECT %d,%d -- ", w, i)
				got, err := TamperApply(payload, []string{"space2comment"}, 0)
				if err != nil {
					errs <- fmt.Errorf("worker %d call %d: %w", w, i, err)
					return
				}
				if got == "" {
					errs <- fmt.Errorf("worker %d call %d: empty payload", w, i)
					return
				}
				// the numbers must survive tampering untouched
				if want := fmt.Sprintf("%d,%d", w, i); !contains(got, want) {
					errs <- fmt.Errorf("worker %d call %d: %q lost %q", w, i, got, want)
					return
				}
			}
		}(w)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
}

// Dialect normalisation is called from every worker; it must be total and
// stable under concurrency.
func TestConcurrentDialectNormalisation(t *testing.T) {
	names := []string{"MySQL", "postgres", "PostgreSQL", "MSSQL", "sqlite", "Oracle"}
	want := map[string]string{
		"MySQL": "mysql", "postgres": "postgresql", "PostgreSQL": "postgresql",
		"MSSQL": "mssql", "sqlite": "sqlite", "Oracle": "oracle",
	}
	var wg sync.WaitGroup
	for i := 0; i < 200; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			n := names[i%len(names)]
			got, _, _, err := NormalizeDialect(n)
			if err != nil {
				t.Errorf("%s: %v", n, err)
				return
			}
			if got != want[n] {
				t.Errorf("%s normalised to %q, want %q", n, got, want[n])
			}
		}(i)
	}
	wg.Wait()
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
