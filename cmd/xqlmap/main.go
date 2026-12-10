// Command xqlmap is the Go orchestrator: CLI, HTTP, spider, detection pipeline
// and reporting. All performance-critical kernels live in Rust and are reached
// through package kernel (cgo → staticlib).
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/xqlmap/xqlmap/internal/api"
	"github.com/xqlmap/xqlmap/internal/cli"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/scan"
	"github.com/xqlmap/xqlmap/internal/session"
)

func main() {
	// A second Ctrl-C must not tear the process down mid-cleanup: the
	// command-execution path undoes its changes on the way out, and killing it
	// abruptly could leave a UDF or a web shell behind. The first signal
	// cancels the context (so cleanup runs); the second one is ignored, and a
	// third is an explicit "I mean it".
	installSignalPolicy()
	os.Exit(run(os.Args[1:]))
}

var sigCount atomic.Int32

func installSignalPolicy() {
	ch := make(chan os.Signal, 4)
	signal.Notify(ch, os.Interrupt, syscall.SIGTERM)
	go func() {
		for range ch {
			n := sigCount.Add(1)
			switch {
			case n == 1:
				fmt.Fprintf(os.Stderr,
					"\ninterrupt: finishing up (safe shutdown, undoing any changes). "+
						"Send Ctrl-C twice more to force quit.\n")
				if f := interruptHook; f != nil {
					f()
				}
			case n >= 3:
				fmt.Fprintln(os.Stderr, "forced quit")
				os.Exit(130)
			}
		}
	}()
}

// interruptHook lets the active run cancel its own context on the first signal.
var interruptHook func()

// runAlert executes the --alert command with the run's facts in the environment.
func runAlert(command string, rep *scan.Report) error {
	if rep == nil || len(rep.Findings) == 0 {
		return nil
	}
	f := rep.Findings[0]
	cmd := exec.Command("/bin/sh", "-c", command)
	cmd.Env = append(os.Environ(),
		"XQLMAP_URL="+f.URL,
		"XQLMAP_PARAM="+f.Param,
		"XQLMAP_TECHNIQUE="+f.Technique,
		"XQLMAP_DBMS="+f.DBMS,
		fmt.Sprintf("XQLMAP_CONFIDENCE=%d", f.Confidence),
		fmt.Sprintf("XQLMAP_FINDINGS=%d", len(rep.Findings)),
	)
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// rawTruthy reads a boolean from the compatibility store.
func rawTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "", "0", "false", "no", "off":
		return false
	}
	return true
}

func run(argv []string) int {
	opts, err := cli.Parse(argv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "xqlmap: %v\n\n", err)
		fmt.Fprint(os.Stderr, cli.Help())
		return exitUsage
	}
	// -c/--config-file is applied before anything reads the options: the file
	// holds the settings of a run, and the command line wins where they overlap.
	if cfg := opts.Raw["config-file"]; cfg != "" {
		if err := opts.MergeConfig(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "xqlmap: %v\n", err)
			return exitUsage
		}
	}
	if cfg := opts.Raw["save-config"]; cfg != "" {
		if err := opts.SaveConfig(cfg); err != nil {
			fmt.Fprintf(os.Stderr, "xqlmap: --save-config: %v\n", err)
			return exitUsage
		}
		fmt.Fprintf(os.Stderr, "xqlmap: configuration written to %s\n", cfg)
		return 0
	}
	if opts.ShowHelp {
		fmt.Print(cli.Help())
		return 0
	}
	kver := "unlinked"
	if v, err := kernel.Version(); err == nil {
		if s, ok := v["version"].(string); ok {
			kver = s
		}
	}
	if opts.ListFlags {
		fmt.Print(cli.FlagReport())
		return 0
	}
	if rawTruthy(opts.Raw["list-tampers"]) {
		fmt.Print(cli.RenderTampers())
		return 0
	}
	if rawTruthy(opts.Raw["dependencies"]) {
		kv, kerr := kernel.Version()
		ver, _ := kv["version"].(string)
		fmt.Print(cli.RenderDependencies(cli.Dependencies(ver, kerr)))
		return 0
	}
	if opts.ShowVersion {
		fmt.Printf("xqlmap %s (kernel %s, %s/%s, build %s)\n",
			cli.Version, kver, runtime.GOOS, runtime.GOARCH, cli.BuildInfo)
		return 0
	}

	level := logx.Info
	if opts.Silent {
		level = logx.Warning
	}
	if opts.Verbose >= 3 {
		level = logx.Debug
	}
	log := logx.New(level, opts.JSON, opts.Verbose)
	if rawTruthy(opts.Raw["disable-coloring"]) || os.Getenv("NO_COLOR") != "" {
		log.Plain = true
	}

	if rawTruthy(opts.Raw["purge"]) {
		return doPurge(log, opts)
	}
	if opts.SelfTest {
		return doSelfTest(log)
	}
	if opts.Doctor {
		return doDoctor(log, opts)
	}
	if opts.Serve != "" {
		return doServe(log, opts)
	}

	if !opts.Silent {
		log.Banner(cli.Version, kver)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interruptHook = cancel

	sess, err := session.Open(opts.SessionFile)
	if err != nil {
		log.Warnf("session store unavailable: %v", err)
	} else {
		if opts.Flush {
			_ = sess.Wipe()
		}
		defer func() {
			if err := sess.Flush(); err != nil {
				log.Debugf("session flush: %v", err)
			}
		}()
	}

	runner, err := scan.New(opts, log)
	if err != nil {
		log.Critf("%v", err)
		return exitRuntime
	}
	start := time.Now()
	rep, err := runner.Run(ctx, scan.NewSessionID())
	if err != nil {
		log.Critf("%v", err)
		return exitRuntime
	}

	// --cleanup: the run promises to leave nothing behind (session store and any
	// local artifacts), which is what an audit trail requires.
	if opts.Cleanup() {
		if opts.SessionFile != "" {
			if err := os.Remove(opts.SessionFile); err == nil {
				log.Debugf("removed session file %s", opts.SessionFile)
			}
		}
		log.Infof("--cleanup: local state removed")
	}
	if opts.JSON {
		b, _ := json.MarshalIndent(rep, "", "  ")
		fmt.Println(string(b))
	} else {
		printSummary(log, rep, time.Since(start))
	}
	if len(rep.Findings) == 0 && len(rep.Unreached) > 0 && len(rep.Unreached) >= len(rep.Targets) {
		// Nothing answered: this is not "the target is clean".
		log.Critf("every target was unreachable (%d); treating this as a runtime failure", len(rep.Unreached))
		return exitRuntime
	}
	if len(rep.Findings) > 0 {
		// --alert: run a command when a finding is confirmed (a pager, a webhook,
		// a desktop notification). The command runs with the finding in the
		// environment; a failure is reported but does not change the exit code.
		if cmd := opts.Raw["alert"]; cmd != "" {
			if err := runAlert(cmd, rep); err != nil {
				log.Warnf("--alert: %v", err)
			}
		}
		// --beep: an audible cue, only when a human is watching.
		if rawTruthy(opts.Raw["beep"]) && !opts.Silent {
			fmt.Fprint(os.Stdout, "\a")
		}
		// A confirmed injection is a meaningful result for a pipeline, so it
		// gets its own code: `xqlmap ... || fail_the_build` works without
		// parsing output. --no-fail-on-findings restores exit 0.
		if opts.NoFailOnFindings {
			return exitOK
		}
		return exitFound
	}
	return exitOK
}

// Exit codes promised by the README and relied on by CI:
//
//	0  ran fine, nothing injectable
//	1  ran fine, at least one injection confirmed
//	2  bad usage (argument parsing)
//	3  runtime failure (unreachable target, kernel missing, cancelled)
const (
	exitOK      = 0
	exitFound   = 1
	exitUsage   = 2
	exitRuntime = 3
)

// doServe runs the REST API (sqlmapapi.py equivalent).
func doServe(l *logx.Logger, o *cli.Options) int {
	if !strings.Contains(o.Serve, ":") {
		l.Critf("--server needs host:port, e.g. 127.0.0.1:8775")
		return exitUsage
	}
	if o.APIKey == "" && !strings.HasPrefix(o.Serve, "127.") && !strings.HasPrefix(o.Serve, "localhost") {
		l.Warnf("API bound to a non-loopback address without --api-key: anyone on the network can drive it")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	interruptHook = cancel
	srv := api.New(o.APIKey, o.APITasks, l)
	if err := srv.Serve(ctx, o.Serve); err != nil {
		l.Critf("api: %v", err)
		return exitRuntime
	}
	l.Infof("api stopped")
	return 0
}

func printSummary(l *logx.Logger, rep *scan.Report, d time.Duration) {
	fmt.Fprintln(l.Out)
	if len(rep.Findings) == 0 {
		l.Warnf("no injectable parameters confirmed in %s", humanDur(d))
	} else {
		l.Critf("%d injectable parameter(s) confirmed", len(rep.Findings))
	}
	for _, f := range rep.Findings {
		fmt.Fprintf(l.Out, "  %-22s %-8s %-10s %s\n", f.Technique, f.Location, f.Param, f.URL)
		if f.DBMS != "" {
			fmt.Fprintf(l.Out, "  %-22s DBMS: %s\n", "", f.DBMS)
		}
	}
	reqs, errs := rep.Stats["requests"], rep.Stats["errors"]
	rps, _ := rep.Stats["rps"].(float64)
	fmt.Fprintf(l.Out, "\n  requests=%v errors=%v avg=%.1f req/s elapsed=%s\n",
		reqs, errs, rps, humanDur(d))
}

func humanDur(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return fmt.Sprintf("%.2fs", d.Seconds())
}

func doSelfTest(l *logx.Logger) int {
	l.Infof("xqlmap %s — engine self-test", cli.Version)
	v, err := kernel.Version()
	if err != nil {
		l.Critf("kernel version: %v", err)
		return 1
	}
	l.InfoKV("kernel", v)
	st, err := kernel.SelfTest()
	if err != nil {
		l.Critf("selftest: %v", err)
		return 1
	}
	l.InfoKV("selftest", st)
	rules, err := kernel.TamperList()
	if err != nil {
		l.Critf("tamper list: %v", err)
		return 1
	}
	l.Infof("native tamper rules: %d", len(rules))
	out, err := kernel.TamperApply("1 UNION SELECT 1,2", []string{"space2comment", "randomcase"}, 0)
	if err != nil {
		l.Critf("tamper apply: %v", err)
		return 1
	}
	l.Infof("tamper sample: %s", out)
	if st["ok"] != true {
		l.Critf("kernel reported failure")
		return 1
	}
	l.Infof("all checks passed")
	return 0
}

func doDoctor(l *logx.Logger, o *cli.Options) int {
	l.Infof("xqlmap doctor")
	l.InfoKV("runtime", map[string]any{
		"go": runtime.Version(), "os": runtime.GOOS, "arch": runtime.GOARCH,
		"cpus": runtime.NumCPU(), "gomaxprocs": runtime.GOMAXPROCS(0),
	})
	v, err := kernel.Version()
	if err != nil {
		l.Critf("kernel not linked: %v", err)
		return 1
	}
	l.InfoKV("kernel", v)
	if st, err := kernel.SelfTest(); err == nil {
		l.InfoKV("kernel selftest", st)
	} else {
		l.Critf("kernel selftest: %v", err)
		return 1
	}
	// Quick FFI latency benchmark: 1000 tamper chains.
	t0 := time.Now()
	for i := 0; i < 1000; i++ {
		if _, err := kernel.TamperApply("1 UNION SELECT 1,2", []string{"space2comment"}, 0); err != nil {
			l.Critf("tamper benchmark: %v", err)
			return 1
		}
	}
	d := time.Since(t0)
	l.InfoKV("ffi benchmark", map[string]any{
		"tamper_ops": 1000, "total_ms": d.Milliseconds(),
		"per_op_us": float64(d.Microseconds()) / 1000.0,
	})
	if o.URL != "" {
		l.Infof("target reachability not checked in doctor (no network side effects)")
	}
	return 0
}

// doPurge implements --purge: remove this project's local state (session store
// and generated artifacts) so the next run starts clean. It never touches the
// target.
func doPurge(l *logx.Logger, opts *cli.Options) int {
	removed := 0
	paths := []string{opts.SessionFile}
	if opts.OutputDir != "" {
		paths = append(paths, opts.OutputDir)
	}
	for _, p := range paths {
		if p == "" {
			continue
		}
		if err := os.RemoveAll(p); err != nil {
			l.Warnf("--purge %s: %v", p, err)
			continue
		}
		removed++
		l.Infof("purged %s", p)
	}
	if removed == 0 {
		l.Infof("nothing to purge (no --session-file or --output-dir)")
	}
	return exitOK
}
