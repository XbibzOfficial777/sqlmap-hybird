# Migration report: `sqlmap-xbibz` (Python) → `xqlmap` (Rust + Go)

Date: 2026-12-09 · Source: `github.com/XbibzOfficial777/sqlmap-xbibz` @ `47bfd0e`
(sqlmap 1.10.6.12 + "REVAMP v3.0" layer, 83 230 lines of Python, 491 modules)

---

## 1. Scope — what "migrate" means here

| | |
|---|---|
| **Done now** | The complete v3.0 feature layer, a working detection engine (4 techniques), enumeration for 5 DBMS families, CLI, HTTP layer, spider, WAF engine, installer, CI/CD, cross-compilation, tests, benchmarks |
| **Not done** | 1:1 port of all 83 k LOC — specifically sqlmap's SQL-parser (`lib/core/common.py`, 5 685 lines), the 30+ DBMS dialect handlers, OS takeover modules (Metasploit/UDF/xp_cmdshell), and the TUI |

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
| `lib/techniques/*` | ~2 000 | ✅ reimplemented | bisection moved into Rust; oracle via callback |
| `lib/request/connect.py` — HTTP | 1 670 | ✅ reimplemented | Go `net/http`, HTTP/2, pooled, retried |
| `lib/core/option.py` + `cmdline.py` — flags | 4 166 | 🟡 subset | ~45 flags ported (the ones the engine uses) |
| `tamper/*.py` | ~2 500 | ✅ dual path | 40 rules native **+** importer for your original `.py` files |
| `lib/core/common.py` — SQL parser | 5 685 | ❌ not ported | see "Next steps" |
| `lib/utils/hash.py`, `dicts.py` | ~1 400 | ❌ not ported | wordlists/hash cracking out of scope |
| `lib/takeover/*` — OS shell | ~1 500 | ❌ not ported | deliberate: high risk, low portability |
| `lib/utils/tui.py` — interactive shell | 768 | ❌ not ported | CLI + `--json` replace it |
| `sqlmapapi.py` — REST API | 919 | ❌ not ported | see "Next steps" |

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

## 6. Next steps (in priority order)

1. **SQL parser port** (`lib/core/common.py`) — enables `--os-shell`-adjacent
   features, robust `--tamper` rewriting, and dialect-aware payload generation
   instead of templates.
2. **Stacked-query & inline engines** — the payload sets are wired but not
   exercised by an engine yet.
3. **REST API** (`sqlmapapi.py` equivalent) — Go `net/http` server reusing
   `internal/scan`; the pipeline is already context-driven.
4. **Proxy auth + SOCKS5** — currently HTTP proxies only (`--proxy`), SOCKS5
   returns a clear error rather than silently failing.
5. **Golden-corpus regression suite** — replay recorded responses to catch
   detection regressions without network access.

---

## 7. License compliance

sqlmap is GPLv2; xqlmap is a derivative work and is therefore distributed under
**GPLv2** (`LICENSE`, `LICENSE-GPL2` preserves the upstream text). The original
author's recoded layer is credited in `README.md`. If you redistribute binaries,
the source must accompany them.
