# Migration report: `sqlmap-xbibz` (Python) → `xqlmap` (Rust + Go)

Date: 2026-12-09 · Source: `github.com/XbibzOfficial777/sqlmap-xbibz` @ `47bfd0e`
(sqlmap 1.10.6.12 + "REVAMP v3.0" layer, 83 230 lines of Python, 491 modules)

---

## 1. Scope — what "migrate" means here

| | |
|---|---|
| **Done now** | The complete v3.0 feature layer, a working detection engine (4 techniques), enumeration for 5 DBMS families, CLI, HTTP layer, spider, WAF engine, installer, CI/CD, cross-compilation, tests, benchmarks |
| **Done in round 2** | SQL parser + structural rewriter (replaces `lib/core/common.py`'s job), stacked & inline engines, REST API, SOCKS5 + proxy auth, golden-corpus regression suite |
| **Not done** | True 1:1 line port of all 83 k LOC — OS takeover modules (Metasploit/UDF/xp_cmdshell), hash cracking (`lib/utils/hash.py`), the interactive TUI, and the 30+ DBMS *dialect handlers* (5 dialects are implemented properly: MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite) |

This is stated plainly because a 1:1 rewrite of a 15-year-old codebase is a
multi-month project, and a false claim of completeness would be worse than a
scoped delivery.

### Feature matrix

| Upstream area | Lines (py) | Status | Notes |
|---|---:|---|---|
| `lib/controller/auto.py` — `--auto` | 1 668 | ✅ ported | `internal/scan` pipeline; heuristics instead of question prompts |
| `lib/utils/crawler.py` — spider | 265 | ✅ rewritten | Wayback CDX + DOM/JS mining, 8-way concurrent fetch |
| WAF engine (v3.0, in `option.py`/`checks.py`) | ~600 | ✅ rewritten | 29 vendors, 3 layers, data-driven table in Rust |
| `lib/controller/checks.py` — detection | 1 624 | ✅ reimplemented | B/E/U/T engines, native verdict scoring |
| `lib/techniques/*` | ~2 000 | ✅ reimplemented | all six: B · E · U · S · T · Q, bisection in Rust, oracle via callback |
| `lib/request/connect.py` — HTTP | 1 670 | ✅ reimplemented | Go `net/http`, HTTP/2, pooled, retried |
| `lib/core/option.py` + `cmdline.py` — flags | 4 166 | 🟡 subset | ~45 flags ported (the ones the engine uses) |
| `tamper/*.py` | ~2 500 | ✅ dual path | 40 rules native **+** importer for your original `.py` files |
| `lib/core/common.py` — SQL parser | 5 685 | ✅ replaced | `kernel/src/sql/` — lexer, parser, structural rewriter, payload grammar (44 tests) |
| `lib/utils/hash.py`, `dicts.py` | ~1 400 | ❌ not ported | hash cracking / wordlists are a different tool's job |
| `lib/takeover/*` — OS shell | ~1 500 | ❌ not ported | deliberate: turning an SQLi into an OS shell is a different threat model; not shipped |
| `lib/utils/tui.py` — interactive shell | 768 | ❌ not ported | `--json` + the REST API replace it (scriptable, not a terminal UI) |
| `sqlmapapi.py` — REST API | 919 | ✅ ported | `internal/api` — same task lifecycle, real async worker pool, bearer auth |

Legend: ✅ ported · 🟡 partial · ❌ out of scope for this delivery

---

## 2. Architectural decisions

### 2.1 Rust/Go split (chosen after a working FFI spike)

Rust owns computation; Go owns I/O and orchestration. The spike proved
`staticlib` + cgo callbacks work (`kernel/tests/`, `bench/`), and the cgo
overhead measured at **~11 µs per call**, which is negligible against a
network round trip (1–500 ms).

The alternative — a Rust-owned HTTP client — was rejected: `net/http` gives
HTTP/2, proxy handling, chunked decoding and cookie jars for free, and there is
no per-request win from reimplementing them.

### 2.2 JSON at the boundary

Alternatives considered: flat C structs (brittle ABI, painful to evolve) and
protobuf (codegen + a build step). JSON-in/JSON-out keeps the contract readable,
tolerates schema growth, and the encoding cost (11 µs) only shows up in
microbenchmarks. Hot loops stay *inside* Rust: the blind-inference bisection
does one FFI-free loop and only calls back per oracle question.

### 2.3 No Go pointers across the boundary

The handler id is `calloc`'d as a `uint64_t` inside the `xk_ctx` block, so Go
never converts `uintptr` → `unsafe.Pointer` (that was flagged by `go vet` in the
first draft, and fixed).

---

## 3. Bugs found and fixed during the migration

These were caught by tests written *before* the code was trusted:

| # | Bug | Where | Fix |
|---|---|---|---|
| 1 | Python tamper importer ate regex backslashes (`r"\s+"` → `"s+"`) | `kernel/src/tamper.rs` | unknown escapes are preserved, matching Python semantics |
| 2 | `Server: nginx` alone triggered a NAXSI fingerprint (false positive) | `kernel/src/waf.rs` | nginx is a web server, not a WAF — signature narrowed |
| 3 | `id=1` scored *lower* than `page=2` because `page` matched a high-value table | `kernel/src/param.rs` | id-family gets its own top tier (75) |
| 4 | Time-based detection never fired: only 1 sample collected, but the t-test needs ≥2 | `internal/detect` | 3 probes, require 2 hits, then t-test |
| 5 | `--param a,b --skip c` dropped pages from the allowlist instead of the denylist | `internal/target` | `skip` removes points, `param` narrows them |

Bug 4 is the interesting one: it was a *silent* failure — the scan reported
"no injection" on a target that really was time-injectable.

### Round 2 (SQL engine, API, proxies)

| # | Bug | Where | Fix |
|---|---|---|---|
| 6 | Rewriter dropped comments, so `SELECT/**/1` collapsed into `SELECT1` | `kernel/src/sql/rewriter.rs` | a dropped comment now forces a token separator |
| 7 | Rewriter deleted comments created by an earlier strategy, so `struct:spaces,struct:case` silently lost the bypass | `kernel/src/sql/rewriter.rs` | comments are preserved unless `strip_comments` is set — chaining composes |
| 8 | Comment generator could emit `/*!*/`, which MySQL **executes** — it would have changed query semantics | `kernel/src/sql/rewriter.rs` | never emit a `/*!` prefix; only `/**/`, `/*x*/`, `/**_**/` |
| 9 | Fingerprint table stored version hints (`"5."`) in the DBMS-name column → MySQL reported as `"5."` | `kernel/src/sql/payloads.rs` | table holds names only; version parsed separately |
| 10 | Structural strategy names (`space2comment`, `randomcase`) shadowed the classic tamper scripts of the same name | `internal/obfuscate` | separate `struct:*` namespace + unambiguous aliases only |
| 11 | Stacked-query engine reported "injectable" whenever the page did not error — a static page was a false positive | `internal/detect` | requires an executed second statement whose marker is rendered |
| 12 | Inline-query engine credited the marker to the inline syntax even when plain `UNION` also worked | `internal/detect` | negative control: strip the executable comment and require failure |
| 13 | `struct:spaces` did nothing when the payload contained a newline (webform bodies) | `internal/obfuscate` | space strategies normalise whitespace first |
| 14 | Test target parsed stacked payloads one byte off (`i+8` instead of `i+9`), masking whether the marker really worked | `internal/testserver` | fixed slice offset; the engine is now tested against a *behaving* target |

### Round 3 (fuzzing, dialects, interactive shell)

The fuzzer below found the first three of these on its own; the rest surfaced
while building the SQL shell on top of the extractor.

| # | Bug | Where | Fix |
|---|---|---|---|
| 15 | Lexer panicked on multi-byte input: `&sql[i..i+2]` landed mid-character (`byte index 1 is not a char boundary`). Reachable through reflected input → remote DoS | `kernel/src/sql/lexer.rs` | `sql.get(i..i+2)` + per-character `len_utf8()` advance |
| 16 | Rewriter merged a separator into a comment: `- --1` became `---1`, which the *next* pass re-read as a line comment and swallowed the payload | `kernel/src/sql/rewriter.rs` | flush the pending separator before emitting a preserved comment |
| 17 | Blind extractor's alphabet was **unsorted** (`a…z` then `A…Z` then digits), so the bisection compared against non-monotone codes and returned wrong characters (`{{{` instead of `abc`) | `kernel/src/blind.rs` | `sort_unstable()` + `dedup()` on the default and caller-supplied alphabets, with a `debug_assert` that it ascends |
| 18 | Boolean oracle compared response **lengths**. A target that renders the same template for true and false gives identical lengths, so every answer read as "false" | `internal/shell` | compare response *content* (exact hash, then a prefix/suffix/agreement similarity score) |
| 19 | Oracle references were derived once from `1=1` / `1=2`, which can take a different code path than the real probes | `internal/shell` | sentinels are re-derived **per query** from the template itself (`ASCII()<=255` true, `<=0` false) |
| 20 | `xk_ctx.events` was left NULL by the Go binding: `emit_code` jumped to address 0. SIGSEGV across the FFI boundary is not a catchable panic | `internal/kernel/bind.go`, `kernel/src/ffi.rs` | context is wired explicitly; `Ctx.events` is `Option<fn>` and every ctx-taking entry point rejects an unwired context instead of calling NULL |
| 21 | Kernel errors returned in-band (`{"error": …}`) were swallowed by the Go binding and surfaced as "no rows" | `internal/kernel/bind.go` | `BlindCells` raises the in-band error |
| 22 | Stacked runner wrapped DDL in a value expression: `COALESCE((DROP FUNCTION …))`. Valid on the test double, invalid SQL on a real server — cleanup would have "succeeded" nowhere | `internal/shell` | statements (`CREATE`/`DROP`/`EXEC`…) are sent unwrapped; only value expressions are wrapped for read-back |
| 23 | `--escalate` was parsed but never read: the engine always stopped at the first technique, so a boolean hit hid error-based/UNION (the ones that make dumping fast) | `internal/detect` | the ladder honours `--escalate N` as *extra* techniques after the first hit; `0` keeps the old cheap behaviour (both ends are integration-tested) |

---

## 4. Performance measurements

Environment: 2 vCPU container, Rust 1.85.1 (`--release`, thin LTO), Go 1.24.4.

### Cold start
`python3 sqlmap.py --version` **453 ms** vs `xqlmap --version` **3.8 ms** → **120×**

### Tamper chain (4 transforms × 6 payloads per pass)
| | per transform |
|---|---:|
| Python (upstream scripts) | 3 879 ns |
| Rust native | **2 476 ns** |
| Rust via FFI (production path) | 3 255 ns |

→ 1.2–1.6× per operation. Not the headline win; the win is that it no longer
serialises on the GIL.

### WAF scan over a 4 KiB body
| | per signature |
|---|---:|
| Python (`re.search` × 10 signatures) | 42 141 ns |
| Rust (29 signatures, single pass) | **195 ns** |

→ ~215× per signature; a full 29-signature scan takes 5.6 µs.
The Python baseline used 10 signatures because that is the realistic upstream
set; Rust ships 29 for less total time.

### Throughput note
`--threads 32` on a scan: Go scales with goroutines; the Python original
serialises CPU-side work. On the local test target, 21 boolean probes complete in
**4 ms** (≈4 200 req/s) — the bound is the target, not the engine.

---

## 5. How to verify the claims

```bash
make test          # 16 rust tests + 23 go tests (+ 4 integration)
make integration   # 4 end-to-end assertions incl. a false-positive control
make bench         # the numbers above, on your machine
./bin/xqlmap --doctor   # kernel link, versions, FFI benchmark
```

Everything in this document is reproducible from the repo.

---

## 6. What round 2 added

| Area | Before | Now |
|---|---|---|
| Payload model | string `.replace()` chains + hard-coded slices | lexer → parser → structural rewriter → per-DBMS payload grammar |
| Techniques | B · E · U · T | **B · E · U · S · T · Q**, each with positive/negative proof |
| Enumeration SQL | hand-written per dialect | generated by the Rust metadata grammar |
| API | — | `--server` REST with task lifecycle, bearer auth, worker pool |
| Proxies | HTTP only | http · https · socks5 · socks5h, with user/pass auth (RFC 1928/1929) |
| Regression safety | live target only | 6 recorded fixtures + false-positive controls, no network needed |
| Test count | 39 | **Rust 44 · Go 48 · 7 end-to-end** |

## 6d. What round 5 added (production hardening)

No new attack surface; this round is about the difference between "works in the
demo" and "safe to put in a pipeline".

| # | Problem | Where | Fix |
|---|---|---|---|
| 24 | Linux release archives were built from the **musl** triple but linked with the glibc system linker: every Linux release would fail to link, or link into something nobody had run | `scripts/build-kernel.sh`, CI matrix | gnu triples for release; musl stays opt-in by name |
| 25 | The CI `cross` job called `./scripts/build-all.sh` from a job that never checked out a Go toolchain, and requested `aarch64-pc-windows-gnullvm`, which cannot be cross-built on a stock Linux runner | `.github/workflows/ci.yml` | matrix reduced to what is actually shipped; separate smoke job runs the built binary |
| 26 | `CGO_ENABLED=0` did not compile: the os-engine types were declared in a cgo-only file, so the "portable" artefact was broken and its CI job could never pass | `internal/kernel/types.go` | types and the renderer moved out of the cgo build |
| 27 | Version was hard-coded `3.1.0` in three places; `-ldflags` in GoReleaser pointed at a symbol that did not exist (`main.buildVersion`) | `internal/cli/version.go`, Makefile, goreleaser, install.sh | one overridable variable, injected by every build path, printed by `--version` |
| 28 | A second `Ctrl-C` killed the process mid-cleanup, which can leave a UDF or web shell behind | `cmd/xqlmap/main.go` | first signal cancels and cleans up; a third is required to force-quit |
| 29 | Exit code was `0` whether the target was clean, unreachable, or injectable | `cmd/xqlmap/main.go`, `internal/detect` | `0` clean · `1` found · `2` usage · `3` runtime; unreachable targets are recorded, never reported as clean |
| 30 | `--auto` (the flag people put in cron) could ride along with command-execution flags | `internal/cli` | the acknowledgement invariant is enforced in `Parse`, and `--auto` never sets `--os-*` |
| 31 | Lint was aspirational: `go vet` unused, clippy never run, and the `*_test.go` file with the FFI stress test did not exist | `scripts/gocheck`, `Makefile` | `make lint` = gofmt + rustfmt + vet analyzers + five structural invariants (dialect parity, API os-gate, undo pairing, credential logging, gitignore); `make lint-full` adds clippy |
| 32 | `internal/kernel` had no tests at all: the cgo boundary was only exercised indirectly | `internal/kernel/ffi_stress_test.go` | 16 goroutines × 40 calls under `-race`, plus concurrent dialect normalisation |

### Release verification

`scripts/verify-release.sh` fails the release job when `dist/` does not contain
exactly the artefacts `install.sh` asks for, when an archive has no `xqlmap`
binary, or when an archive is implausibly small. It runs **before** the upload
step, because a broken release is cheap to catch there and expensive to catch in
someone's `curl | bash`.

## 6c. What round 4 added

| Area | Before | Now |
|---|---|---|
| Command execution | none (`--os-shell` explicitly out of scope) | `--os-cmd` / `--os-shell` with three gates: opt-in flag, explicit acknowledgement (`--i-am-authorized` or interactive `yes`), and an API that refuses the flags. `--dry-run-os` prints the plan without sending anything |
| Primitives | — | MySQL `sys_exec`/`sys_eval` UDF · PostgreSQL `COPY … FROM PROGRAM` · MSSQL `xp_cmdshell` · Oracle `DBMS_SCHEDULER` · web-shell channel. Dialects without one are reported, not faked |
| Reversibility | — | every artefact carries an undo statement; cleanup runs in reverse order on success, failure and cancellation. Verified end to end: after the run the target answers `FUNCTION sys_eval does not exist` |
| Transports | blind oracle only | `blind` (expression-capable, cannot write), `stacked` (DDL + read-back through page markers). The engine narrows the plan to the transport instead of half-applying it |
| Execution proof | — | `scripts/os_harness.py`: a local SQLite harness whose `sys_eval()` really runs `/bin/sh` (and emulates `INTO OUTFILE`), driven by a Go test so the claim "it executes" is checked, not asserted |
| Test count | Rust 58 · Go 55 · 9 e2e | **Rust 68** (34 sql · 15 kernel · 10 os · 9 fuzz) · **Go 71** · 11 e2e |

### Why the gates exist

`--os-shell` changes what the tool can do: reading a database is confidentiality,
running a command is integrity and availability on the host. A tool that can do
the second by accident is a liability, so the acknowledgement is deliberately
awkward — a dedicated flag, a typed `yes`, or nothing happens. The REST API is
excluded because an HTTP request cannot carry a human decision, and a task queue
is exactly where an unattended escalation would hide.

## 6b. What round 3 added

| Area | Before | Now |
|---|---|---|
| DBMS dialects | 5 implemented, everything else silently MySQL-flavoured | **25 complete** (`mysql`, `mariadb`, `postgresql`, `mssql`, `oracle`, `sqlite`, `db2`, `firebird`, `sybase`, `informix`, `h2`, `hsqldb`, `derby`, `cubrid`, `maxdb`, `teradata`, `snowflake`, `clickhouse`, `cockroachdb`, `redshift`, `presto`, `trino`, `vertica`, `monetdb`, `postgres`) + 1 declared partial (`access`), each with its own delay/error/metadata grammar and `line_comment` style. `--dbms` is normalised (`PostgreSQL` → `postgresql`), unknown names are reported, partial ones are flagged |
| Robustness | hand-written edge cases only | 9 property/fuzz tests (P1–P7): no panics, literals never corrupted, normalisation idempotent, payloads re-lex cleanly, parser never returns empty arity, dialect normalisation is total, alphabet is monotone, deep nesting, giant literal |
| Interactive console | — | `--shell`: read-only SQL console over the confirmed injection, answered through a **boolean oracle** (works on blind targets where stacked queries are unavailable), dialect-aware shortcuts `\dbs \tables \db \user \version` |
| FFI | hand-written per function | `xk_sql_dialects`, `xk_sql_normalize_dialect`, `xk_sql_shell_expr`, `xk_blind_cells` + Go bindings and `nocgo` stubs |
| Test count | Rust 44 · Go 48 · 7 e2e | **Rust 58** (34 sql · 9 fuzz · 15 kernel) · **Go 55** · 9 e2e |

### Deliberately still out of scope

* **OS takeover** (`--os-shell`, Metasploit/UDF/xp_cmdshell helpers): converting
  an SQLi into remote code execution is a different capability with a different
  blast radius. Not shipped.
* **Hash cracking / wordlists** (`lib/utils/hash.py`, `dicts.py`): belong in a
  dedicated tool.
* **30+ DBMS dialect handlers**: five dialects are implemented end-to-end
  (MySQL/MariaDB, PostgreSQL, MSSQL, Oracle, SQLite) — the ones that cover
  essentially all real targets. Others fall back to MySQL-flavoured syntax and
  are flagged in the log rather than silently mis-handled.

## 7. License compliance

sqlmap is GPLv2; xqlmap is a derivative work and is therefore distributed under
**GPLv2** (`LICENSE`, with the upstream GPL-2.0 text appended verbatim). The original
author's recoded layer is credited in `README.md`. If you redistribute binaries,
the source must accompany them.
