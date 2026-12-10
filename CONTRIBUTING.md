# Contributing to xqlmap

<p align="center">
  <a href="CONTRIBUTING.md">English</a> ·
  <a href="docs/i18n/CONTRIBUTING.id.md">Bahasa Indonesia</a> ·
  <a href="docs/i18n/CONTRIBUTING.zh.md">中文</a>
</p>

Thanks for being here. This document is written so that a first-time contributor
can land a change without asking a single question first. If something here is
unclear, that is a bug in the document — please open an issue with the
`documentation` label.

> **Scope reminder.** xqlmap is an offensive testing tool. Every contribution must
> assume it is used on systems the operator owns or has written permission to
> test. A change that makes the tool easier to point at a stranger's host will be
> declined.

---

## 1. Five ways to contribute (pick the easiest one)

| If you want to… | Do this |
| --- | --- |
| Report something broken | Open a **Bug report** issue (3 languages available) |
| Ask for a feature | Open a **Feature request** issue |
| Ask "how do I…" | Open a **Discussion** (Q&A), not an issue |
| Share a setup that worked | Add it to `docs/` and send a PR |
| Fix something | Look for `good first issue` / `help wanted` |

You do not need to be a Go or Rust expert. Documentation, translations, example
targets (the intentionally vulnerable test apps in `internal/testserver/`), and
triage are all real contributions.

---

## 2. Set up in about five minutes

Requirements: **Go 1.24+**, **Rust 1.85+** (stable), a C toolchain, and `make`.

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird.git
cd sqlmap-hybird

make kernel        # build the Rust kernel staticlib (cgo links against it)
make build         # build ./bin/xqlmap
make test          # go test ./... plus cargo test
./bin/xqlmap --version
./bin/xqlmap --selftest
```

If your platform cannot build the Rust kernel, the engine still compiles with
`-tags nocgo`, but detection is degraded. CI runs both paths; your PR must not
break either.

### Everyday commands

```bash
go test ./...                                   # unit tests
go test -tags integration ./internal/scan/      # full pipeline against the local test server
cargo test --manifest-path kernel/Cargo.toml    # kernel tests
cargo fmt --manifest-path kernel/Cargo.toml     # format Rust
go run ./scripts/gocheck                        # structural checks CI enforces
python3 scripts/gen-parity-doc.py --check       # PARITY.md must match the flag table
```

Run the same checks CI runs, in this order, before you push:

```bash
gofmt -l . | tee /dev/stderr | wc -l          # must print 0
go vet ./... && go run ./scripts/gocheck
go test ./...
go test -tags integration ./internal/scan/ -timeout 10m
./scripts/check-repo-hygiene.sh
```

---

## 3. Where things live

```
cmd/xqlmap/          entry point, exit codes, signal handling
internal/cli/        flag table (flags_gen.go), Options, policies, validation
internal/detect/     technique engines: boolean, error, union, stacked, time, inline
internal/enum/       enumeration and dump heuristics
internal/payload/    payload construction, encodings, tamper wrappers
internal/httpx/      HTTP client, proxy, cookies, hooks
internal/osx/        command execution (gated, always cleaned up)
internal/sqlo/       statement-level actions (--sql-query, metadata, dumps)
internal/shell/      the statement channel everything above talks through
internal/scan/       the pipeline that wires it all together
internal/testserver/ intentionally vulnerable fixtures used by integration tests
kernel/              Rust: tamper, blind inference, WAF fingerprint, SQL front-end
scripts/             generators and CI checks
```

Read `ARCHITECTURE.md` before touching `detect`/`shell`; the layering is
deliberate and the tests assume it.

---

## 4. Adding a flag (the parity promise)

`PARITY.md` claims every sqlmap parameter is accepted **and wired**. That claim is
only worth something if it is mechanical, so it is generated, not typed.

1. Regenerate the table from upstream:
   ```bash
   python3 scripts/gen-flags.py /path/to/sqlmap-xbibz
   ```
2. Give the flag real behaviour. Adding an entry to `flags_gen.go` and marking it
   `done` without a code path that executes it is not accepted — this is the one
   rule we enforce strictly, because it is the rule that keeps the claim honest.
3. Wire it (usually `internal/cli/options.go` plus the package that owns the
   behaviour), and route it from `internal/scan/runner.go` or `cmd/xqlmap/main.go`
   if it is a top-level action.
4. Add a test that fails if the behaviour disappears.
5. `python3 scripts/gen-parity-doc.py` — the state must not go backwards.

Spelling matters: `--gpage`, `--har`, `--hex`, `--force-ssl` are upstream
spellings and must be accepted exactly as documented. Aliases live in
`internal/cli/options.go`.

---

## 5. Code standards

- **Comments explain why, not what.** A comment that restates the code is noise;
  a comment that records the trade-off or the reason for a guard is what we want.
- **Fail loudly.** A flag that is accepted and silently ignored is worse than a
  flag that errors out. Return an error with the flag name in it.
- **No new dependency without a reason in the PR description.** We ship a single
  static binary and a small supply chain on purpose.
- **Tests are part of the change.** Behaviour without a test is behaviour that
  will regress.
- **Error strings** are lowercase, no trailing punctuation, and start with the
  flag or package name (`"--tmp-dir: ..."`).
- **Exit codes are API.** `0` clean, `1` finding, `2` usage, `3` runtime. Never
  repurpose one.

### Commit messages

Conventional-ish, imperative, scoped:

```
detect: skip the UNION probe when the error engine already confirmed
cli: accept the documented --gpage spelling
kernel: bound the blind extractor's sleep to the remaining time budget
```

One logical change per commit. If your PR changes behaviour, say what a user will
notice in the description.

---

## 6. Pull requests

Before opening:

- [ ] `gofmt`, `go vet`, `gocheck`, `cargo fmt`, `cargo clippy -D warnings` are clean
- [ ] `go test ./...` and `go test -tags integration ./internal/scan/` pass
- [ ] new behaviour has a test that would fail without the change
- [ ] if you touched flags: `PARITY.md` regenerated and no state downgraded
- [ ] the PR title says what changed; the description says why

The PR template asks for the same list in three languages — fill in whichever one
you are comfortable with. English, Indonesian and Chinese reviews are all
available.

**Review SLA.** This is a small project. Expect a first human response within
about 72 hours. If a PR sits longer than a week with CI green and no review,
comment `@XbibzOfficial777` on it — that is a nudge, not rudeness.

### What makes a PR easy to merge

- Small and focused.
- Reproduction steps for the bug, or a failing test in the diff.
- No unrelated formatting churn in files you did not need to touch.
- Green CI before you ask for review.

---

## 7. Bugs that are security vulnerabilities

Do **not** open a public issue for these. Follow `SECURITY.md` and report
privately. That includes: a way to make the tool send traffic to a host it was
not pointed at, any request-injection through a flag value, and anything that
could leak one user's session data into another run.

Ordinary bugs — a crash, a wrong result, a flag that does not work — belong in the
public tracker.

---

## 8. Translation policy

The README, CONTRIBUTING, CODE_OF_CONDUCT, the issue forms and the PR template
exist in **English (canonical), Bahasa Indonesia, and 中文**. English wins when
they disagree; fix the translation rather than the English unless the English is
the thing that is wrong. Machine translation is fine as a starting point, but a
translated document carries the same standard as code: if it is wrong, it is a
bug.

---

## 9. Recognition

Everyone who lands a PR is credited in the release notes for that version.
There is no CLA. By contributing you agree your work is licensed under GPL-2.0,
the same licence as the project.

Thank you — genuinely. Every test, every translation and every reproducible bug
report makes the tool worth using.
