//go:build integration

// Integration test: spins up the vulnerable local target and asserts the
// engine actually finds each technique (and does NOT flag the clean page).
//
//	go test -tags integration ./internal/... -run Integration -v
package scan_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"testing"
	"time"

	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
)

func startTarget(t *testing.T) string {
	t.Helper()
	cmd := exec.Command("go", "run", "./internal/testserver")
	cmd.Env = append(os.Environ(), "PORT=0")
	if err := cmd.Start(); err != nil {
		t.Fatalf("start target: %v", err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill() })
	// The testserver binds :8099; wait briefly for it.
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if r, err := http.Get("http://127.0.0.1:8099/product?id=1"); err == nil {
			r.Body.Close()
			return "http://127.0.0.1:8099"
		}
		time.Sleep(200 * time.Millisecond)
	}
	t.Fatal("target did not start")
	return ""
}

func runScan(t *testing.T, url string, mutate func(*cli.Options)) *scan.Report {
	t.Helper()
	o, err := cli.Parse([]string{"-u", url, "--batch", "--silent"})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if mutate != nil {
		mutate(o)
	}
	log := logx.New(logx.Warning, false, 0)
	r, err := scan.New(o, log)
	if err != nil {
		t.Fatalf("runner: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
	defer cancel()
	rep, err := r.Run(ctx, "test")
	if err != nil {
		t.Fatalf("run: %v", err)
	}
	return rep
}

func TestIntegrationBoolean(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) { o.Technique = "B" })
	requireFinding(t, rep, "boolean-based blind")
}

func TestIntegrationError(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) { o.Technique = "E" })
	requireFinding(t, rep, "error-based")
	if rep.Findings[0].DBMS == "" {
		t.Error("error-based finding should carry a DBMS")
	}
}

func TestIntegrationUnion(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "U"
		o.Level = 2
	})
	requireFinding(t, rep, "UNION query")
}

func TestIntegrationStacked(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "S"
		o.Risk = 3
	})
	requireFinding(t, rep, "stacked queries")
}

func TestIntegrationInline(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "Q"
		o.Level = 3
		o.Risk = 2
	})
	requireFinding(t, rep, "inline query")
}

func TestIntegrationTimeBlind(t *testing.T) {
	if testing.Short() {
		t.Skip("time-based detection waits for real delays")
	}
	base := startTarget(t)
	rep := runScan(t, base+"/product?id=1", func(o *cli.Options) {
		o.Technique = "T"
		o.Level = 2
		o.Risk = 2
	})
	requireFinding(t, rep, "time-based blind")
}

func TestIntegrationCleanPageNoFalsePositive(t *testing.T) {
	base := startTarget(t)
	rep := runScan(t, base+"/clean?id=1", func(o *cli.Options) {
		o.Technique = "BEU"
		o.Level = 3
		o.Risk = 3
	})
	if len(rep.Findings) != 0 {
		t.Fatalf("false positive on clean page: %+v", rep.Findings)
	}
}

func requireFinding(t *testing.T, rep *scan.Report, technique string) {
	t.Helper()
	for _, f := range rep.Findings {
		if f.Technique == technique && f.Confidence >= 60 {
			return
		}
	}
	t.Fatalf("expected a %q finding, got %+v", technique, rep.Findings)
}

var _ = httptest.NewServer
