# xqlmap

**SQL injection engine rewritten in Rust + Go.** Production-ready: exit codes
that mean something, signals that finish cleanup, a `-race`-clean test suite, and
a release pipeline that is verified against what the installer actually downloads.
See [`OPERATIONS.md`](OPERATIONS.md) for deployment, exit codes and the
destructive-capability checklist.

<img width="2560" height="2560" alt="1187676" src="https://github.com/user-attachments/assets/71efcb72-7f08-44b8-a832-f941314da939" />


A migration of
[`sqlmap-xbibz`](https://github.com/XbibzOfficial777/sqlmap-xbibz) (sqlmap 1.10.6.12 +
the "REVAMP v3.0" feature layer) into a native, single-binary tool.

```
Go orchestrator  ── CLI · HTTP/2 pool · spider · pipeline · reporting · sessions
Rust kernel      ── tamper · blind inference · WAF fingerprint · param ranking · verdicts
                   linked in-process through a staticlib + cgo (no subprocess, no IPC)
```

```
$ xqlmap -u "http://target/product.php?id=1" --batch

[WARNING] WAF detected: ModSecurity (Trustwave/OWASP CRS) confidence=100% layer=body
[INFO] suggested bypass chain: modsecurityversioned,modsecurityzeroversioned,commentbeforeparentheses
[INFO] testing target  (url=http://target/product.php?id=1 points=1 method=GET)
[FOUND] injectable parameter detected  (confidence=92 param=id technique=error-based)
       DBMS: MySQL
  requests=20 errors=0 elapsed=0.9s
```

---

## Why two languages

| Concern | Owner | Reason |
|---|---|---|
| HTTP, TLS, proxies, cookies, redirects, chunked | **Go** | `net/http` is battle-tested; HTTP/2 + connection pooling for free |
| Concurrency, spider fan-out, cancellation | **Go** | goroutines + `context` were built for exactly this |
| CLI, config, sessions, output | **Go** | fast compile, easy contributions |
| Payload transforms, regex-heavy matching | **Rust** | no GIL, zero-copy scans, one pass instead of per-rule dispatch |
| Bisection loops, statistics, ranking | **Rust** | tight numeric loops where Python was 10–100× off the metal |

The boundary is a **staticlib + cgo**, JSON in / JSON out, one allocation per call
(`xk_free` owns the return buffer). No sockets, no forks, no serialization of
the HTTP path — the kernel is a library, not a service.

---

## Install

### One line (Linux · macOS · Termux)

```bash
curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash
```

You get two commands: **`shy`** (short, opinionated) and **`xqlmap`** (the full
engine). They are the same binary tree — `shy` just adds presets and passes the
rest through.

```bash
shy "https://target/item.php?id=1"          # scan: WAF → detect → escalate
shy "https://target/item.php?id=1" --dbs    # enumeration preset
shy "https://target/item.php?id=1" --quick  # fastest triage (boolean only)
shy doctor | selftest | update | version
```

The installer:

1. detects OS/arch (and Termux, where it installs into the app prefix),
2. downloads a prebuilt static binary, or builds from source when unavailable,
3. installs Rust (`rustup`) and Go only if it actually needs to compile,
4. adds `~/.local/bin` to `.bashrc` / `.zshrc` / `config.fish` (idempotent),
5. runs `xqlmap --selftest` to prove the Rust kernel is linked.

```bash
./install.sh --from-source     # force a source build
./install.sh --prefix /opt     # custom prefix
./install.sh --uninstall       # clean removal
```

### From source

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird && cd sqlmap-hybird
make build                     # rust kernel -> go binary -> bin/xqlmap
make test                      # cargo test + go test
make integration               # end-to-end against a local vulnerable target
make lint                      # gofmt + rustfmt + structural invariants (light)
make lint-full                 # adds clippy (needs >2 GB RAM)
sudo make install              # or: ./install.sh
```

`xqlmap --version` reports the tag it was built from, because the version is
injected with `-ldflags` by the Makefile, GoReleaser and `install.sh` rather
than hard-coded in the source.

### What "production" means here

| Concern | How it is handled |
|---|---|
| **Exit codes** | `0` no findings, `1` confirmed injection, `2` bad usage, `3` runtime failure — safe to branch on in CI |
| **Signals** | first Ctrl-C cancels and runs cleanup (the os-engine undoes its changes); two more force-quit |
| **Concurrency** | whole test suite runs under `-race`; kernel context is per-call, not global |
| **Degraded build** | `CGO_ENABLED=0` compiles, reports `kernel unlinked`, and `--selftest` fails loudly instead of pretending |
| **Version drift** | version comes from the git tag at link time; releases are verified against the installer's expectations before upload |
| **Destructive actions** | never enabled by `--auto`, never reachable over the REST API, always require an explicit acknowledgement |
| **Reproducibility** | `-trimpath`, static binaries, `go.mod` has zero dependencies |

Requirements: **Go ≥ 1.24**, **Rust ≥ 1.85**, a C compiler (cgo), `make`.
Windows users: build inside WSL or use the release `.exe` (MSYS2 toolchain).

---

## Usage

sqlmap-compatible flags, plus the v3.0 layer:

```bash
xqlmap -u "http://target/page.php?id=1" --batch            # classic
xqlmap -u "http://target" --auto                           # WAF → spider → detect → tamper
xqlmap -u "http://target" --spider --dump-params           # discovery only
xqlmap -u "http://target/p?id=1" --tamper=space2comment,randomcase
xqlmap -u "http://target/p?id=1" --tamper-import ./tamper  # use original .py scripts
xqlmap -u "http://target/p?id=1" --technique=BEUST --escalate 4   # keep trying after a hit
xqlmap -u "http://target/p?id=1" --dbs --tables --db=shop  # enumeration
xqlmap -u "http://target/p?id=1" --shell               # interactive SQL console
xqlmap -u "http://target/p?id=1" --json --output-dir out/  # machine output
xqlmap --selftest ; xqlmap --doctor ; xqlmap --help
```

### SQL engine (structural, not string replace)

`--tamper` accepts both classic tamper scripts and **structural strategies**,
which rewrite the payload token by token and therefore never corrupt a string
literal or an executable comment:

```bash
xqlmap -u "http://t/p?id=1" --tamper=struct:spaces,struct:case     # /**/ + random case
xqlmap -u "http://t/p?id=1" --tamper=struct:versioned              # /*!50000SELECT*/
xqlmap -u "http://t/p?id=1" --tamper=struct:hex,struct:split       # literal obfuscation
xqlmap -u "http://t/p?id=1" --tamper=space2comment,struct:case     # mix both worlds
```

| Strategy | Effect | Safe on literals |
|---|---|---|
| `struct:spaces` | space → `/**/` (rotating forms) | ✅ |
| `struct:spaces-hash` / `-dash` | space → `#
` / `--
` | ✅ |
| `struct:case` / `:upper` / `:lower` | keyword re-casing | ✅ |
| `struct:versioned` | `/*!50000KEYWORD*/` | ✅ |
| `struct:hex` | `'AB'` → `0x4142` | ✅ (skips escapes) |
| `struct:split` | `'abcd'` → `CONCAT('ab','cd')` | ✅ |
| `struct:collapse` | normalise whitespace | ✅ |

### Interactive SQL console

`--shell` opens a read-only console on the confirmed injection. It answers
through a **boolean oracle**, so it also works on blind injections where stacked
queries are unavailable:

```
$ xqlmap -u "http://target/product?id=1" --batch --shell
xqlmap SQL shell — mysql · http://target/product?id=1 · param=id
sql> SELECT version()
8.0.36-xqlmap
[10ms]
sql> \dbs
shop
information_schema
```

Shortcuts: `\dbs`, `\tables`, `\db`, `\user`, `\version`, `\help`, `\q`.
Only `SELECT` / `WITH` / `SHOW` are accepted — the console cannot write to a
target.

### Command execution (`--os-cmd` / `--os-shell`)

This is the one mode that converts a database read into code execution on the
host. It is **opt-in, gated, and reversible**:

```bash
# preview the statements without sending anything (safe anywhere)
xqlmap -u "http://t/p?id=1" --os-cmd=id --dry-run-os

# run it, after acknowledging that you may
xqlmap -u "http://t/p?id=1" --technique=S --risk 3 \
       --os-cmd="uname -a" --i-am-authorized

xqlmap -u "http://t/p?id=1" --technique=S --risk 3 --os-shell --i-am-authorized
```

Three gates stand between you and a command:

1. `--os-cmd` / `--os-shell` must be given; nothing else in the pipeline can
   reach the module.
2. An acknowledgement is required: `--i-am-authorized`, or an interactive
   `Type 'yes'` prompt. Unattended sessions without the flag send **nothing**.
3. The REST API refuses the flags outright — an HTTP request is not a person.

Primitives per DBMS (documented ones only; anything else is reported as
unsupported rather than faked):

| DBMS | Primitive | Undo |
|---|---|---|
| MySQL / MariaDB | `sys_exec`/`sys_eval` UDF in `plugin_dir` | `DROP FUNCTION`, plugin unlink |
| PostgreSQL | `COPY … FROM PROGRAM` (superuser) | `DROP FUNCTION`, `DROP TABLE` |
| MSSQL | `xp_cmdshell` | `sp_configure 'xp_cmdshell', 0` + reconfigure |
| Oracle | `DBMS_SCHEDULER` executable job | `DROP_JOB` |
| SQLite / others | — | reported unsupported, `--os-channel=web` suggested |

Every artefact the engine creates carries an **undo statement**, and cleanup runs
in reverse order whether the run succeeded, failed, or was cancelled. A boolean
blind injection can execute (`SELECT sys_eval('id')` is an expression) but cannot
register a UDF; the engine says so instead of half-applying a plan.

### Supported DBMS

Fully implemented (**25**), each with its own delay/error/metadata/comment
grammar:

```
mysql  mariadb  postgresql  postgres  mssql  oracle  sqlite  db2  firebird
sybase  informix  h2  hsqldb  derby  cubrid  maxdb  teradata  snowflake
clickhouse  cockroachdb  redshift  presto  trino  vertica  monetdb
```

`access` is declared **partial** (flagged in the log: no boolean-blind delay
grammar). `--dbms` is normalised, so `--dbms=PostgreSQL` and `--dbms=postgres`
are the same dialect; an unknown name is reported instead of silently falling
back.

### REST API (sqlmapapi equivalent)

```bash
xqlmap --server 127.0.0.1:8775 --api-key secret --api-tasks 4
```

```bash
TID=$(curl -s -H "Authorization: Bearer secret" -X POST localhost:8775/task/new | jq -r .taskid)
curl -s -H "Authorization: Bearer secret" -X POST      -d '{"url":"http://target/p?id=1","level":3,"risk":3,"technique":"BEUSTQ"}'      localhost:8775/task/$TID/option
curl -s -H "Authorization: Bearer secret" -X POST localhost:8775/task/$TID/start
curl -s -H "Authorization: Bearer secret" localhost:8775/task/$TID/status   # running|terminated
curl -s -H "Authorization: Bearer secret" localhost:8775/task/$TID/data     # incremental
```

Endpoints: `/version` `/health` `POST /task/new` `/task/{id}/option`
`/task/{id}/start` `/task/{id}/stop` `/task/{id}/status` `/task/{id}/data`
`/task/{id}/log` `/task/{id}/report` `DELETE /task/{id}/delete`.

### Proxies

```bash
xqlmap -u "http://t/p?id=1" --proxy http://proxy:8080 --proxy-user user:pass
xqlmap -u "http://t/p?id=1" --proxy socks5://127.0.0.1:1080 --proxy-user user:pass
xqlmap -u "http://t/p?id=1" --proxy socks5h://127.0.0.1:1080   # remote DNS
```

SOCKS5 (RFC 1928) and user/pass auth (RFC 1929) are implemented in-tree, so every
byte leaving the process is auditable — no third-party proxy library.

### Techniques

| Flag | Technique | Notes |
|---|---|---|
| `B` | boolean-based blind | boundary matrix (7 shapes) scored natively, re-confirmed before reporting |
| `E` | error-based | 10 DBMS signature families, compiled once |
| `U` | UNION | `ORDER BY` column counting + marker reflection proof |
| `S` | stacked queries | second statement must render a marker (`--risk 2`) |
| `T` | time-based blind | 6 DBMS delay payloads + Welch t-test (needs ≥2 of 3 probes to fire) |
| `Q` | inline | marker must appear **only** via executable-comment syntax |

### v3.0 features, preserved

| Feature | Status | Where |
|---|---|---|
| `--auto` full automation | ✅ | `internal/scan` (pipeline + heuristics) |
| `--spider` ParamSpider-style discovery | ✅ | `internal/spider` + `kernel/src/param.rs` |
| Wayback CDX harvesting | ✅ | `internal/spider/wayback` |
| DalFox-style WAF engine | ✅ | `kernel/src/waf.rs` — **29 vendors**, passive header + body + active provocation |
| Progressive tamper escalation | ✅ | `kernel/src/tamper.rs` — 7-stage ladder |
| Smart retry / backoff | ✅ | `internal/httpx` (jittered backoff, `Retry-After`) |
| Priority sorting of discovered URLs | ✅ | `kernel/src/param.rs` (high/medium/low scoring) |
| Termux non-root support | ✅ | `install.sh` |
| One-line install + rc setup | ✅ | `install.sh` |

---

## Performance

Measured on this container (2 vCPU, Rust 1.85 / Go 1.24, `--release`).
Reproduce with `make bench`.

| Operation | Python (upstream) | xqlmap | Notes |
|---|---:|---:|---|
| Cold start (`--version`) | 453 ms | **3.8 ms** | 120× — no interpreter, no 100k-line import graph |
| Tamper chain, per transform | 3 879 ns | **2 476 ns** native · **3 255 ns** via FFI | 1.2–1.6× per op; the point is it runs alongside 3 others in one pass |
| WAF scan, per signature (4 KiB body) | 42 141 ns | **195 ns** | ~215× per signature, 29 signatures in 5.6 µs |
| `--selftest` (kernel compile-free check) | n/a | 6 ms | |
| FFI round-trip overhead | — | **~11 µs/op** | JSON marshal + C call + free |

**Honest caveat:** the biggest win is *startup and orchestration*, not raw regex
speed — Python's `re` is C. The tamper/param kernels are 1.2–1.6× per operation;
where the migration really pays is that 40 tamper rules, WAF scoring, parameter
ranking and payload mutation no longer contend for one GIL across threads, and a
scan with `--threads 32` scales linearly instead of stalling.

Reproduce:
```bash
python3 bench/bench.py --repo ../sqlmap-xbibz     # python baselines
go test -run XXX -bench . -benchmem ./bench/      # kernel through FFI
cd kernel && cargo test --release --test perf -- --nocapture   # native
```

---

## Architecture

```
cmd/xqlmap/            main: flags -> pipeline -> summary (Go)
internal/
  cli/                 sqlmap-compatible parser + validation
  httpx/               pooled client, pacing, retry, response hashing
  target/              injection points: GET / POST / COOKIE substitution
  detect/              boolean · error · union · time engines
  enum/                DBMS dialect-aware dump (MySQL/PostgreSQL/MSSQL/Oracle/SQLite)
  spider/              Wayback CDX + DOM/JS mining
  waf/                 fingerprint driver (feeds the Rust engine)
  scan/                the pipeline + report writer
  session/             resumable JSON session store
  kernel/              cgo binding + xk_* ABI + no-cgo stub
kernel/src/            Rust: sql (lexer/parser/rewriter/payloads) · ffi ·
                       tamper · blind · waf · param · probe
internal/obfuscate/    structural strategy chains (--tamper=struct:*)
internal/payload/      resolved payload sets per dialect/risk
internal/api/          REST task lifecycle
internal/golden/       recorded fixtures + regression harness
internal/shell/        interactive read-only SQL console (--shell)
internal/testserver/   deliberately vulnerable local target (tests only)
```

### The ABI

```c
char* xk_tamper_apply(const char* json);     // {"payload":..,"chain":[..]} -> {"payload":..}
char* xk_waf_fingerprint(const char* json);  // {"responses":[..]} -> {"detected":..,"waf":{..}}
char* xk_blind_extract(xk_ctx*, const char*);// oracle answers via callback return (1=true)
char* xk_blind_cells(xk_ctx*, const char*);  // multi-cell extraction, newline-joined
char* xk_sql_dialects(void);                 // supported dialects + partial flags
char* xk_sql_normalize_dialect(const char*); // "PostgreSQL" -> "postgresql"
char* xk_sql_shell_expr(const char*);        // wrap a query for the shell's oracle
void  xk_free(char*);                        // Rust-owned heap; never free() in Go
```

Every call returns valid UTF-8 JSON, and errors come back as `{"error":"..."}`
so there is exactly one code path. Panics cannot cross the boundary
(`panic = "abort"`).

---

## Detection quality

The integration suite (`make integration`) runs the engine against
`internal/testserver`, a local target that emulates four MySQL behaviours, and
asserts:

- ✅ boolean-based found on `/product?id=1`
- ✅ error-based found, DBMS identified as MySQL
- ✅ UNION found after `ORDER BY` column discovery
- ✅ time-based found (delay confirmed with 2-of-3 hits + t-test)
- ✅ stacked queries found (second statement rendered a marker)
- ✅ inline query found (marker appeared *only* with executable-comment syntax)
- ✅ **no findings on `/clean?id=1` at `--level 3 --risk 3`** (false-positive control)
- ✅ the interactive shell extracts `SELECT 'abc'` through the boolean oracle

Robustness is covered by a property/fuzz suite in `kernel/tests/fuzz.rs`
(no panics on random input, literals never corrupted, normalisation idempotent,
payloads re-lex cleanly, dialect normalisation total). It found three real bugs —
see `MIGRATION.md` §3.

---

## Legal

Only test systems you own or have written authorisation to test. Unauthorised
scanning is illegal in most jurisdictions.

Full architecture notes: [`ARCHITECTURE.md`](ARCHITECTURE.md) · migration report:
[`MIGRATION.md`](MIGRATION.md).

xqlmap is a derivative work of [sqlmap](https://sqlmap.org) (GPLv2) and is
therefore licensed **GPLv2** — see `LICENSE` and `LICENSE-GPL2`.
Recoded-feature origin: [XbibzOfficial777/sqlmap-xbibz](https://github.com/XbibzOfficial777/sqlmap-xbibz).
