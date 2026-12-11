// Command shy is the short, opinionated entry point: `shy` wraps the engine
// with the presets and guards a human actually wants at a terminal, so the
// long flag list is only needed when you are doing something unusual.
//
//	shy <url>                     # scan (auto WAF → detect → escalate)
//	shy -u <url> --dbs            # enumeration preset
//	shy <url> --shell             # SQL console on the confirmed injection
//	shy doctor | selftest | update
//
// It does NOT add capability: every flag is forwarded to xqlmap, and the
// command-execution gate there still applies (see OPERATIONS.md).
package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

const version = "0.1.0"

const usage = `shy ` + version + ` — short interface to sqlmap-hybird (xqlmap)

USAGE
  shy <url> [flags]              scan one target (adds --auto, safe defaults)
  shy -u <url> [flags]           same, sqlmap-compatible form
  shy scan <url> [flags]         explicit form
  shy doctor                     environment + kernel diagnostics
  shy selftest                   verify the Rust kernel link
  shy update                     reinstall the latest release
  shy version

PRESETS
  (default)        --auto --batch --level 2 --risk 2 --escalate 2
  --dbs/--tables/--columns/--dump
                   enumeration: --batch --level 2 --risk 2
  --shell          SQL console after a finding
  --quick          boolean-only, level/risk 1 (fastest triage)

EXAMPLES
  shy "https://target/item.php?id=1"
  shy "https://target/item.php?id=1" --dbs
  shy "https://target/item.php?id=1" --tamper=struct:spaces,struct:case
  shy "https://target/item.php?id=1" --dry-run-os --os-cmd=id    # preview only

Every flag after the URL is passed straight through; run 'xqlmap --help' for the
full list. Command execution (--os-cmd/--os-shell) requires --i-am-authorized.
`

func main() {
	args := os.Args[1:]
	if len(args) == 0 {
		fmt.Print(usage)
		os.Exit(2)
	}

	switch strings.ToLower(args[0]) {
	case "-h", "--help", "help":
		fmt.Print(usage)
		return
	case "-v", "--version", "version":
		fmt.Printf("shy %s (%s/%s)\n", version, runtime.GOOS, runtime.GOARCH)
		return
	case "doctor":
		run(withEngine(nil, "doctor", "--doctor"))
		return
	case "selftest":
		run(withEngine(nil, "selftest", "--selftest"))
		return
	case "update":
		// Re-run the installer rather than inventing a self-update path: one
		// code path installs and upgrades, so they cannot drift.
		//
		// The prefix has to survive the round trip. A user who installed with
		// --prefix (or $PREFIX) and then ran `shy update` used to get a second
		// copy in ~/.local, with the old binary still first on PATH.
		prefix := os.Getenv("PREFIX")
		for i := 1; i < len(args); i++ {
			if strings.HasPrefix(args[i], "--prefix=") {
				prefix = strings.TrimPrefix(args[i], "--prefix=")
			} else if args[i] == "--prefix" && i+1 < len(args) {
				prefix = args[i+1]
			}
		}
		script := "https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh"
		var cmd string
		if prefix != "" {
			fmt.Printf("updating sqlmap-hybird via install.sh (prefix %s)…\n", prefix)
			cmd = fmt.Sprintf(`curl -fsSL %s | bash -s -- --prefix %q`, script, prefix)
		} else {
			fmt.Println("updating sqlmap-hybird via install.sh…")
			cmd = "curl -fsSL " + script + " | bash"
		}
		run([]string{"sh", "-c", cmd})
		return
	}

	argv := buildArgs(args)
	run(withEngine(nil, "scan", argv...))
}

// buildArgs turns shy's arguments into the engine's argv. Keeping it pure makes
// the presets testable without spawning a process.
func buildArgs(args []string) []string {
	var pass []string // flags shy understands and forwards
	var rest []string // everything else, forwarded verbatim
	quick, enumerate := false, false

	for _, a := range args {
		switch {
		case a == "scan":
			// accepted for symmetry, carries no preset of its own
		case a == "--quick":
			quick = true
		case a == "--dbs" || a == "--tables" || a == "--columns" || a == "--dump" ||
			strings.HasPrefix(a, "--db=") || strings.HasPrefix(a, "--table="):
			enumerate = true
			pass = append(pass, a)
		default:
			rest = append(rest, a)
		}
	}

	// A bare first argument is the URL unless -u/--url was given.
	hasURL := false
	for _, a := range rest {
		if a == "-u" || strings.HasPrefix(a, "--url") {
			hasURL = true
		}
	}
	if !hasURL && len(rest) > 0 && !strings.HasPrefix(rest[0], "-") {
		rest = append([]string{"-u", rest[0]}, rest[1:]...)
	}

	// A preset is a default, not a policy: anything the user passed wins.
	explicit := map[string]bool{}
	for _, a := range rest {
		if strings.HasPrefix(a, "--level") {
			explicit["--level"] = true
		}
		if strings.HasPrefix(a, "--risk") {
			explicit["--risk"] = true
		}
		if strings.HasPrefix(a, "--technique") || a == "-t" {
			explicit["--technique"] = true
		}
		if strings.HasPrefix(a, "--batch") {
			explicit["--batch"] = true
		}
	}

	var presets []string
	switch {
	case quick:
		// fastest triage: one request shape, no escalation
		presets = []string{"--batch", "--level", "1", "--risk", "1", "--technique", "B"}
	case enumerate:
		// enumeration implies a confirmed target; keep it quiet and cheap
		presets = []string{"--batch", "--level", "2", "--risk", "2"}
	default:
		presets = []string{"--auto", "--batch", "--level", "2", "--risk", "2", "--escalate", "2"}
	}
	kept := make([]string, 0, len(presets))
	for _, p := range presets {
		if explicit[p] {
			continue
		}
		kept = append(kept, p)
	}
	return append(append(append([]string{}, kept...), pass...), rest...)
}

// withEngine locates xqlmap and builds the final argv.
func withEngine(_ []string, what string, argv ...string) []string {
	bin, err := findEngine()
	if err != nil {
		fmt.Fprintf(os.Stderr, "shy: %v\n", err)
		fmt.Fprintln(os.Stderr, "shy: install it with:")
		fmt.Fprintln(os.Stderr, "  curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash")
		os.Exit(127)
	}
	return append([]string{bin}, argv...)
}

// findEngine looks next to shy first (so a checkout works without installing),
// then on PATH, then in the usual install prefixes.
func findEngine() (string, error) {
	if v := os.Getenv("XQLMAP_BIN"); v != "" {
		if _, err := os.Stat(v); err == nil {
			return v, nil
		}
	}
	names := []string{"xqlmap"}
	if runtime.GOOS == "windows" {
		names = []string{"xqlmap.exe"}
	}
	if self, err := os.Executable(); err == nil {
		dir := filepath.Dir(self)
		for _, n := range names {
			for _, cand := range []string{filepath.Join(dir, n), filepath.Join(dir, "..", "bin", n)} {
				if fi, err := os.Stat(cand); err == nil && !fi.IsDir() {
					return cand, nil
				}
			}
		}
	}
	for _, n := range names {
		if p, err := exec.LookPath(n); err == nil {
			return p, nil
		}
	}
	for _, dir := range []string{
		filepath.Join(os.Getenv("HOME"), ".local", "bin"),
		"/usr/local/bin",
		"/usr/bin",
	} {
		for _, n := range names {
			cand := filepath.Join(dir, n)
			if _, err := os.Stat(cand); err == nil {
				return cand, nil
			}
		}
	}
	return "", fmt.Errorf("engine binary 'xqlmap' not found")
}

// run execs the engine with the terminal attached, and exits with its code so
// shy is transparent in pipelines (0 clean · 1 found · 2 usage · 3 runtime).
func run(argv []string) {
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintf(os.Stderr, "shy: %v\n", err)
		os.Exit(3)
	}
}
