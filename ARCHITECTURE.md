# xqlmap architecture

One process, two languages, no IPC: a Go orchestrator statically links the Rust
kernel through cgo. This document explains what lives where and why, so the next
change lands in the right layer.

```
┌──────────────────────────────────────────────────────────────────────┐
│  Go — orchestration, I/O, policy                                     │
│                                                                      │
│  cmd/xqlmap      flags → pipeline → report                           │
│  internal/cli    sqlmap-compatible parser (+ API/REST flags)         │
│  internal/httpx  HTTP/2 pool · pacing · retry · proxies (http/socks5)│
│  internal/target injection points (GET/POST/COOKIE substitution)     │
│  internal/detect B · E · U · S · T · Q engines                       │
│  internal/spider Wayback CDX + DOM/JS mining                         │
│  internal/enum   dialect-aware extraction                            │
│  internal/api    REST task lifecycle (sqlmapapi equivalent)          │
│  internal/scan   pipeline + artifacts                                │
├───────────── cgo boundary: JSON in / JSON out, xk_free ─────────────┤
│  Rust — computation                                                  │
│                                                                      │
│  kernel/src/sql/       lexer · parser · rewriter · payload grammar   │
│  kernel/src/tamper.rs  40 native rules + .py importer + escalation   │
│  kernel/src/waf.rs     29 signatures × 3 layers                      │
│  kernel/src/param.rs   ParamSpider-style ranking                     │
│  kernel/src/blind.rs   bisection + Welch t-test                      │
│  kernel/src/probe.rs   boundary matrix + verdicts + diffing          │
└──────────────────────────────────────────────────────────────────────┘
```

## Why the split falls where it does

| Concern | Layer | Reason |
|---|---|---|
| Sockets, TLS, HTTP/2, cookies, redirects | Go | `net/http` is hardened; reimplementing it in Rust buys nothing per request |
| Concurrency, cancellation, fan-out | Go | goroutines + `context`; the scan is I/O-bound |
| CLI, config validation, reporting | Go | fast iteration, low ceremony |
| Parsing, rewriting, matching, statistics | Rust | no GIL, tight loops, one pass instead of per-rule dispatch |
| Payload generation | Rust | must stay in lockstep with the parser that reasons about it |

The rule of thumb: **Go decides *whether* to do something, Rust decides *what*
the bytes are.**

## The SQL front end

`kernel/src/sql/` replaces the classic `payload.replace(a, b)` tamper model.

```
SQL text ──► lexer ──► tokens (Str / QuotedIdent / Comment / Keyword / …)
                       │
                       ├─► parser ──► Statement tree (Select: arity, tables,
                       │              columns, WHERE tree, UNION, LIMIT)
                       │
                       ├─► rewriter ──► structural edits (case, comment spacing,
                       │                 versioned comments, hex/split literals)
                       │
                       └─► payload grammar ──► per-DBMS payload sets by risk
```

Invariants that make it trustworthy — each one is a test:

1. **Literals are opaque.** `'a b c'` is never touched by a space rewrite.
   (`sql_test::rewriter_does_not_touch_literal_contents`)
2. **Comments are preserved unless explicitly stripped.** Chained strategies
   must compose: `struct:spaces` then `struct:case` keeps the first one's work.
   (`sql_test::rewriter_drops_existing_comments`)
3. **A dropped comment never merges tokens.** `SELECT/**/1` → `SELECT 1`.
4. **`/*!` is never emitted by accident.** In MySQL that prefix is *executable*
   and would change query semantics. (`sql_test::versioned_helper_is_token_safe`)
5. **Garbage never panics.** The parser returns `Err` and callers fall back to
   the token path. (`sql_test::parser_rejects_garbage_without_panicking`)
6. **No byte-slice may land mid-character.** All slicing goes through
   `str::get`, and non-ASCII advances by `len_utf8()`. A panic here is reachable
   from reflected target input, i.e. a remote DoS. (`fuzz::p1_no_panics_on_random_input`)
7. **Normalisation is idempotent.** `rewrite(rewrite(x)) == rewrite(x)`; this is
   what caught a separator being folded into a comment. (`fuzz::p3_normalisation_is_idempotent`)

### Dialects

`payloads::SUPPORTED_DIALECTS` is the single source of truth: 25 fully
implemented dialects plus `PARTIAL_DIALECTS = ["access"]`. Each entry must be
able to produce a `delay_expr`, an `error_expr` and the five metadata queries
(`version`, `user`, `current_db`, `databases`, `tables`, `columns`); the test
`sql_test::every_declared_dialect_has_delay_and_metadata` enforces it, and
`dialect_complete()` is what `--dbms` consults before promising full support.

## The interactive shell

`internal/shell` is an oracle-driven console: it does not need `--stacked` or a
DBMS that lets you run arbitrary statements.

```
user query ──► looksLikeSelect (allow-list, read-only)
           ──► template: <param>' AND ASCII(SUBSTRING((<query>),{i},1)) {op} {ch}
           ──► kernel xk_blind_cells (bisection, Rust)
                 └─ oracle callback ──► HTTP ──► compare content against
                                                  per-query sentinels
```

Two rules keep it honest:

* **Sentinel per query.** True/false references are re-derived from the template
  itself, so the oracle only ever compares responses produced by the same code
  path. Length is *never* the signal (identical lengths for both answers is
  common); exact content hash first, then a prefix/suffix/agreement score.
* **Read-only by construction.** Only `SELECT` / `WITH` / `SHOW` are accepted and
  a deny-list rejects `INTO OUTFILE`, `DROP`, `UPDATE`, `xp_cmdshell`, … The
  console cannot be used to write to a target.

## Detection pipeline

Per parameter (bounded by `--level` / `--risk`):

```
baseline (3 samples, jaccard stability)
   └─► B boolean: boundary matrix (7 shapes) → native verdict → re-confirm
   └─► E error:   10 DBMS signature families → fingerprint the back end
   └─► U union:   ORDER BY ladder → marker per column position → proof
   └─► S stacked: second statement must render a random marker (risk ≥ 2)
   └─► Q inline:  marker must appear *only* with the executable-comment form
   └─► T time:    dialect delay payload → 2-of-3 probes → Welch t-test
```

Every technique reports an `evidence` string, and the ones that can be fooled by
a static page (S, Q) require a positive marker rather than the absence of an
error. That rule exists because a "no error means injectable" check produced a
false positive on a page that simply ignored the query — caught by the clean-page
control in `internal/scan/integration_test.go`.

## FFI contract

```c
char* xk_<module>_<op>(const char* json);   /* returns heap JSON, UTF-8 */
void  xk_free(char*);                        /* Rust owns the buffer */
```

* Errors are `{"error": "..."}` — one code path, never an exception across the
  boundary (`panic = "abort"`, and entry points that touch user input are
  guarded).
* Oracle callbacks (blind inference, escalation) answer through the return code:
  `1 = true`, `0 = false`, else abort. The handler id lives in a **C-allocated**
  `uint64`, so no Go pointer ever crosses into Rust (`go vet` is clean).
* Overhead is ~11 µs per call, dominated by JSON; hot loops stay inside Rust.

## Testing strategy

| Layer | How |
|---|---|
| Kernel logic | 68 Rust tests (34 sql · 15 kernel · 10 os · 9 fuzz) — lexer edge cases, parser grammar, rewriter invariants, payload risk gating, fingerprinting, dialect completeness |
| Property / fuzz | `kernel/tests/fuzz.rs`: 9 deterministic tests (P1–P7) driving random SQL and payloads through lexer → rewriter → parser. Found the UTF-8 panic and the comment-separator bug; both now have regression cases |
| Go packages | 71 tests: unit per package; API lifecycle; SOCKS5 against an in-process RFC 1928 server; shell against a fake target whose true/false pages are the *same length* |
| Detection truth | `internal/golden` replays 6 recorded fixtures (positive + false-positive controls) with no network |
| End-to-end | `internal/testserver`, a deliberately vulnerable host, asserts all six techniques, the clean-page control, and both ends of `--escalate` |
| Concurrency | the whole suite runs under `go test -race`; the cgo boundary has its own stress test (16×40 concurrent calls) |
| Structural invariants | `go run ./scripts/gocheck`: dialect parity, API os-gate, undo pairing, credential logging, gitignore hygiene |
| Release | `scripts/verify-release.sh` compares `dist/` with what `install.sh` downloads |
| Performance | `bench/` (Go+FFI) and `kernel/tests/perf.rs` (native) |

## Command execution (`kernel/src/os.rs` + `internal/osx`)

The only subsystem that changes the tool's capability class, so its design is
mostly about refusal and reversal:

```
--os-cmd / --os-shell ──► acknowledgement gate (flag or typed "yes"; API: refused)
                              │
                              ▼
                   kernel: os::plan(dbms, authorized)
                     authorized=false ──► zero steps, reason returned
                              │
                              ▼
                   transport check ──► stacked (DDL ok) | blind (expressions only)
                              │              └─ plan narrowed, not half-applied
                              ▼
                   apply ──► command ──► cleanup (reverse order, always)
                                            └─ runs on failure and cancellation too
```

Two rules that the tests enforce rather than document:

* **No authorisation ⇒ no SQL.** `os_test::unauthorized_plan_contains_no_executable_sql`
  asserts an empty step list for every dialect, not just a warning flag.
* **No undo ⇒ no create.** `os_test::every_created_artefact_has_an_undo` scans the
  plan: anything that starts with `CREATE`, writes a file, or changes a config
  must carry an undo statement.

The proof that the primitive really executes comes from `scripts/os_harness.py`:
a local SQLite database with a `sys_eval()` that runs `/bin/sh`, driven by
`internal/osx/harness_test.go`, so "it can run commands" is a checked claim.

## Where to add things

| Goal | Touch |
|---|---|
| New WAF signature | `kernel/src/waf.rs` `SIGS` table |
| New tamper rule | `kernel/src/tamper.rs` `native_rules()` |
| New DBMS payload | `kernel/src/sql/payloads.rs` (`delay_expr`, `error_expr`, `metadata_query`) |
| New injection technique | `internal/detect` engine + a `Family` in the payload grammar |
| New API endpoint | `internal/api/server.go` (`handleTask` switch) |
| New transport feature | `internal/httpx` |
