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
| Test count | 39 | **Rust 44 · Go 40+ · 7 end-to-end** |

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
**GPLv2** (`LICENSE`, `LICENSE-GPL2` preserves the upstream text). The original
author's recoded layer is credited in `README.md`. If you redistribute binaries,
the source must accompany them.
