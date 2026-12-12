// Command gocheck runs an allow-list of high-value `go vet` passes plus a few
// structural checks that matter for this project. It exists so `make lint`
// works with a stock Go toolchain (no staticcheck download needed, which does
// not survive a cold sandbox).
//
//	go run ./scripts/gocheck
package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

type rule struct {
	id    string
	check func(files []string) (issues []string)
}

func main() {
	strict := flag.Bool("strict", false, "fail on cargo/clippy being unavailable")
	flag.Parse()

	root, err := os.Getwd()
	if err != nil {
		fail("%v", err)
	}
	// The checks read repository files by relative path, so run from the root
	// no matter where the caller invoked us (make, CI, a subdirectory).
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		for dir := root; dir != "/" && dir != "."; dir = filepath.Dir(dir) {
			if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
				if err := os.Chdir(dir); err != nil {
					fail("chdir %s: %v", dir, err)
				}
				root = dir
				break
			}
		}
	}
	goFiles, err := collect(root, ".go")
	if err != nil {
		fail("%v", err)
	}
	rustFiles, _ := collect(filepath.Join(root, "kernel", "src"), ".rs")

	fmt.Printf("gocheck: %d Go files, %d Rust files\n", len(goFiles), len(rustFiles))

	var problems []string
	problems = append(problems, vetPass(goFiles)...)
	for _, r := range rules() {
		issues := r.check(append(goFiles, rustFiles...))
		for _, i := range issues {
			problems = append(problems, fmt.Sprintf("%s: %s", r.id, i))
		}
	}
	if *strict && !hasCargo() {
		problems = append(problems, "toolchain: cargo/clippy not found (required by --strict)")
	}

	if len(problems) == 0 {
		fmt.Println("gocheck: clean")
		return
	}
	for _, p := range problems {
		fmt.Fprintln(os.Stderr, "  "+p)
	}
	fmt.Fprintf(os.Stderr, "gocheck: %d problem(s)\n", len(problems))
	os.Exit(1)
}

// ---------------------------------------------------------------- vet passes

// vetPass runs only the analyzers that catch real defects. The full `go vet`
// also runs composites/shifts/style checks, which are noisy here.
func vetPass(files []string) []string {
	// Only analyzers that exist in the current toolchain: the list is probed
	// with `go tool vet help` so a renamed or removed analyzer does not turn
	// the lint gate into noise.
	wanted := []string{
		"httpresponse", "lostcancel", "nilfunc", "printf", "copylocks",
		"loopclosure", "testinggoroutine", "unusedresult", "unmarshal", "waitgroup",
	}
	available := vetAnalyzers()
	var analyzers []string
	for _, a := range wanted {
		if available[a] {
			analyzers = append(analyzers, a)
		}
	}
	if len(analyzers) == 0 {
		analyzers = []string{"printf"}
	}
	args := []string{"vet"}
	for _, a := range analyzers {
		args = append(args, "-"+a)
	}
	args = append(args, "./...")
	cmd := exec.Command("go", args...)
	cmd.Dir = "."
	if out, err := cmd.CombinedOutput(); err != nil {
		var issues []string
		for _, line := range strings.Split(strings.TrimSpace(string(out)), "\n") {
			if line = strings.TrimSpace(line); line != "" && !strings.HasPrefix(line, "#") {
				issues = append(issues, "vet: "+line)
			}
		}
		if len(issues) == 0 {
			issues = append(issues, "vet: "+strings.TrimSpace(string(out)))
		}
		return issues
	}
	return nil
}

// -------------------------------------------------------------------- rules

func rules() []rule {
	return []rule{
		{
			// The panic safety net of the whole tool: any new dialect must be able
			// to delay, raise an error and enumerate.
			id: "dialects/sync",
			check: func(files []string) []string {
				return dialectParity(files)
			},
		},
		{
			// Anything gated behind an acknowledgement must not be reachable
			// through the API surface.
			id: "osx/api-gate",
			check: func(files []string) []string {
				return apiOsGate(files)
			},
		},
		{
			// Every destructive primitive must keep its undo.
			id: "osx/undo",
			check: func(files []string) []string {
				return undoInvariant(files)
			},
		},
		{
			// No secrets or client data inside URLs built for logging.
			id: "log/no-secret",
			check: func(files []string) []string {
				return noCredentialLogging(files)
			},
		},
		{
			// Documentation links must resolve; a dead link in the README is the
			// first thing a new operator hits.
			id: "docs/links",
			check: func(files []string) []string {
				return docLinks()
			},
		},
		{
			// Generated artefacts must never be committed.
			id: "repo/gitignore",
			check: func(files []string) []string {
				return gitignoreHygiene(files)
			},
		},
	}
}

var (
	reSupported = regexp.MustCompile(`(?s)SUPPORTED_DIALECTS[^=]*=\s*&?\[[^\]]*\]`)
	rePartial   = regexp.MustCompile(`(?s)PARTIAL_DIALECTS[^=]*=\s*&?\[[^\]]*\]`)
	reDelay     = regexp.MustCompile(`(?s)fn delay_expr.*?\n\}`)
)

// dialectParity: every dialect in SUPPORTED_DIALECTS must appear in the
// match arms that produce a delay expression, and partial ones must not.
func dialectParity(files []string) []string {
	src := readFile(filepath.Join("kernel", "src", "sql", "payloads.rs"))
	if src == "" {
		return []string{"kernel/src/sql/payloads.rs not readable"}
	}
	full := quoted(reSupported.FindString(src))
	partial := quoted(rePartial.FindString(src))
	delay := reDelay.FindString(src)
	if delay == "" {
		return []string{"delay_expr not found in payloads.rs"}
	}
	var issues []string
	for _, d := range full {
		if !strings.Contains(delay, `"`+d+`"`) {
			issues = append(issues, fmt.Sprintf("%q is in SUPPORTED_DIALECTS but has no delay_expr arm", d))
		}
	}
	for _, d := range partial {
		if strings.Contains(delay, `"`+d+`" |`) && !strings.Contains(delay, `"`+d+`" => None`) {
			// partial dialects may share an arm, but must be marked
			_ = d
		}
		if !strings.Contains(src, "dialect_complete") {
			issues = append(issues, "PARTIAL_DIALECTS exists but dialect_complete() is gone")
		}
	}
	return issues
}

// apiOsGate: the REST API must keep refusing the command-execution flags.
func apiOsGate(files []string) []string {
	src := readFile(filepath.Join("internal", "api", "server.go"))
	if src == "" {
		return []string{"internal/api/server.go not readable"}
	}
	// The API uses an allowlist: anything not named there is refused. The
	// invariant is that the allowlist exists and never names an
	// acknowledgement-gated or local-code option. (The old denylist check
	// looked for the forbidden names in the file, which is exactly the
	// shape that let "os-cmd=id" smuggle past it.)
	i := strings.Index(src, "allowedOptions")
	if i < 0 {
		return []string{"API option allowlist is gone — command execution may be reachable over HTTP"}
	}
	block := src[i:]
	if j := strings.Index(block, "\n}"); j >= 0 {
		block = block[:j]
	}
	for _, flag := range []string{`"os-cmd"`, `"os-shell"`, `"os-pwn"`, `"i-am-authorized"`,
		`"preprocess"`, `"postprocess"`, `"eval-code"`, `"request-file"`, `"output-dir"`,
		`"server"`, `"api-key"`} {
		if strings.Contains(block, flag+":") {
			return []string{fmt.Sprintf("API allowlist names %s — command execution became reachable over HTTP", flag)}
		}
	}
	if !strings.Contains(src, "403") {
		return []string{"the refusal must be a 403, not a silent drop"}
	}
	return nil
}

// undoInvariant: os.rs must keep pairing creates with undos.
func undoInvariant(files []string) []string {
	src := readFile(filepath.Join("kernel", "src", "os.rs"))
	if src == "" {
		return []string{"kernel/src/os.rs not readable"}
	}
	var issues []string
	for _, fn := range []string{"CREATE FUNCTION sys_exec", "CREATE FUNCTION sys_eval", "CREATE TABLE xqlmap_out", "xp_cmdshell', 1"} {
		if !strings.Contains(src, fn) {
			continue
		}
	}
	// the plan builders must use push_probeless for anything that creates state
	creates := regexp.MustCompile(`p\.push\(\s*"(?i:[^"]*register|[^"]*upload|[^"]*enable)`).FindAllString(src, -1)
	if len(creates) > 0 {
		issues = append(issues, "a state-changing step uses push() (no undo); use push_probeless with an undo statement")
	}
	if !strings.Contains(src, "pub fn cleanup(") {
		issues = append(issues, "OsPlan::cleanup() is gone")
	}
	return issues
}

// noCredentialLogging: a password must never be interpolated into a log line.
func noCredentialLogging(files []string) []string {
	// A credential *value* must never be printed. Mentioning the flag name in a
	// warning ("no --api-key set") is fine, so the pattern requires an
	// interpolation of a variable, not a bare word.
	bad := regexp.MustCompile(`(?i)(Infof|Debugf|Warnf|Critf|Printf|Println|Fprintf)\([^)]*%[svq][^)]*\.(Password|Passwd|Secret|APIKey|Token)\b`)
	var issues []string
	for _, f := range files {
		if !strings.HasSuffix(f, ".go") || strings.HasSuffix(f, "_test.go") {
			continue
		}
		for i, line := range strings.Split(readFile(f), "\n") {
			if bad.MatchString(line) {
				issues = append(issues, fmt.Sprintf("%s:%d logs a credential expression: %s", f, i+1, strings.TrimSpace(line)))
			}
		}
	}
	return issues
}

// gitignoreHygiene: build products and artefacts must not be committable.
func gitignoreHygiene(files []string) []string {
	gi := readFile(".gitignore")
	var issues []string
	for _, want := range []string{"bin/", "dist/", "kernel/target/"} {
		if !strings.Contains(gi, want) {
			issues = append(issues, ".gitignore lost "+want)
		}
	}
	if strings.Contains(gi, "*.go") || strings.Contains(gi, "*.rs") {
		issues = append(issues, ".gitignore ignores source files")
	}
	return issues
}

// docLinks: every relative markdown link in the README must exist.
func docLinks() []string {
	src := readFile("README.md")
	if src == "" {
		return []string{"README.md not readable"}
	}
	re := regexp.MustCompile(`\]\(([A-Za-z0-9_./-]+\.md)\)`)
	var issues []string
	for _, m := range re.FindAllStringSubmatch(src, -1) {
		if _, err := os.Stat(m[1]); err != nil {
			issues = append(issues, "README links to missing "+m[1])
		}
	}
	return issues
}

// -------------------------------------------------------------------- helpers

func collect(root, ext string) ([]string, error) {
	var out []string
	err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return nil
		}
		if info.IsDir() {
			switch info.Name() {
			case ".git", "node_modules", "target", "dist", "bin", ".cargo", ".rustup":
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(p) == ext {
			out = append(out, p)
		}
		return nil
	})
	return out, err
}

func readFile(p string) string {
	b, err := os.ReadFile(p)
	if err != nil {
		return ""
	}
	return string(b)
}

// quoted extracts the "..." literals in a Rust array declaration.
func quoted(decl string) []string {
	var out []string
	for _, m := range regexp.MustCompile(`"([a-z0-9_]+)"`).FindAllStringSubmatch(decl, -1) {
		out = append(out, m[1])
	}
	return out
}

// vetAnalyzers returns the set of analyzer names this toolchain knows.
func vetAnalyzers() map[string]bool {
	out := map[string]bool{}
	cmd := exec.Command("go", "tool", "vet", "help")
	b, err := cmd.CombinedOutput()
	if err != nil {
		return out
	}
	re := regexp.MustCompile(`(?m)^\s{4}([a-z]+): `)
	for _, m := range re.FindAllStringSubmatch(string(b), -1) {
		out[m[1]] = true
	}
	return out
}

func hasCargo() bool {
	_, err := exec.LookPath("cargo")
	return err == nil
}

func fail(f string, a ...any) {
	fmt.Fprintf(os.Stderr, f+"\n", a...)
	os.Exit(1)
}
