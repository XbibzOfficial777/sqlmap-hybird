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
	"github.com/xqlmap/xqlmap/internal/enum"
	"github.com/xqlmap/xqlmap/internal/kernel"
	"github.com/xqlmap/xqlmap/internal/logx"
	"github.com/xqlmap/xqlmap/internal/report"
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
		if cli.IsMnemonicsOnly(err) {
			// -z with no target (or -z help) asks for the table, not a scan.
			cli.WriteMnemonics(os.Stdout)
			return exitOK
		}
		fmt.Fprintf(os.Stderr, "xqlmap: %v\n\n", err)
		fmt.Fprint(os.Stderr, cli.Help())
		return exitUsage
	}
	// --wizard: ask for what is missing. It runs only when something actually is
	// missing, so `--wizard -u <url>` behaves like a confirmation rather than an
	// interrogation.
	if opts.Wizard && opts.URL == "" {
		if err := opts.RunWizard(os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "xqlmap: %v\n", err)
			return exitUsage
		}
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
	// --check-tor proves the anonymity the operator asked for before a single
	// request reaches the target.
	if rawTruthy(opts.Raw["check-tor"]) {
		msg, ok := cli.CheckTor(context.Background(), opts.TorProxy(), "")
		if ok {
			log.Infof("%s", msg)
		} else {
			log.Critf("%s", msg)
			return exitRuntime
		}
	}
	// --check-internet answers "is my host even online" before a scan explains a
	// target as unreachable, which is the usual reason for a failed run.
	if rawTruthy(opts.Raw["check-internet"]) {
		msg, ok := cli.CheckInternet(context.Background())
		if ok {
			log.Infof("%s", msg)
		} else {
			log.Warnf("%s", msg)
			return exitRuntime
		}
	}

	// --purge: throw the stored session away before anything is reused from it.
	if rawTruthy(opts.Raw["purge"]) {
		if removed, err := enum.PurgeSession(opts.SessionFile); err != nil {
			log.Warnf("%v", err)
		} else if removed {
			log.Infof("session purged")
		}
	}
	// --offline: describe the run without sending anything. It is the only mode
	// that makes a plan reviewable before it touches a live host.
	if rawTruthy(opts.Raw["offline"]) {
		fmt.Fprint(os.Stdout, report.OfflineNote(report.OfflineOpts{
			URL:         opts.URL,
			Method:      opts.Method,
			Payload:     report.BarePayload(strings.Join(os.Args, " ")),
			Description: opts.Raw["offline"],
		}))
		return exitOK
	}
	// --google-page: a saved result page is read as context for the dork, never
	// fetched. Reading it is enough to list the candidate targets.
	if page := opts.Raw["google-page"]; page != "" {
		html, err := os.ReadFile(page)
		if err != nil {
			log.Critf("--google-page: %v", err)
			return exitUsage
		}
		g := report.ParseGooglePage(string(html))
		log.Infof("dork: %s (%d result(s))", g.Dork, len(g.Results))
		for _, u := range g.Results {
			log.Debugf("candidate: %s", u)
		}
		if len(g.Results) == 0 {
			log.Warnf("no result URLs in %s", page)
		}
		if len(g.Results) > 0 {
			// The saved page already names the targets, so the scan proceeds
			// against them without a -u on the command line.
			opts.URLs = append(opts.URLs, g.Results...)
		}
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
	// A resumed run must cost less than the one it resumes: without this the
	// session file was written but never read, and every run re-tested the same
	// target from scratch (the 3.2.0 report measured exactly that).
	if sess != nil {
		runner.Session = sess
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
	// A target that was reached but could not be judged is not a clean target.
	// Exit 4 keeps it out of both "clean" (0) and "findings" (1) so a pipeline
	// never reads an inconclusive run as a pass.
	if len(rep.Findings) == 0 && len(rep.Inconclusive) > 0 {
		log.Critf("%d target(s) could not be judged (inconclusive), not reporting them as clean", len(rep.Inconclusive))
		return exitInconclusive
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
//	4  reached but inconclusive (target answered 5xx to its own baseline)
const (
	exitOK           = 0
	exitFound        = 1
	exitUsage        = 2
	exitRuntime      = 3
	exitInconclusive = 4
)

// doServe runs the REST API (sqlmapapi.py equivalent).
func doServe(l *logx.Logger, o *cli.Options) int {
	if !strings.Contains(o.Serve, ":") {
		l.Critf("--server needs host:port, e.g. 127.0.0.1:8775")
		return exitUsage
	}
	// Loopback enforcement without a key lives in api.Serve (a prefix
	// check here was spoofable by 127.evil.example).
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
		// Findings are per technique; parameters are per point. Reporting
		// the finding count as parameters double-counts one point proven
		// by two techniques.
		points := map[string]bool{}
		for _, f := range rep.Findings {
			points[f.URL+"|"+f.Location+"|"+f.Param] = true
		}
		l.Critf("%d injectable parameter(s) confirmed (%d finding(s))", len(points), len(rep.Findings))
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

// writeResults renders the findings as JSONL (or CSV when the name ends in .csv)
// for `--results-file`.
func writeResults(path string, rep *scan.Report) error {
	var b strings.Builder
	if strings.HasSuffix(strings.ToLower(path), ".csv") {
		b.WriteString("url,param,technique,dbms,confidence,payload\n")
		for _, f := range rep.Findings {
			fmt.Fprintf(&b, "%q,%q,%q,%q,%d,%q\n", f.URL, f.Param, f.Technique, f.DBMS, f.Confidence, f.Payload)
		}
		return os.WriteFile(path, []byte(b.String()), 0o640)
	}
	for _, f := range rep.Findings {
		line, err := json.Marshal(f)
		if err != nil {
			return err
		}
		b.Write(line)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o640)
}
