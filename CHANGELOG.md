# Changelog

## 3.2.3 — the v3.2.2 audit, finding by finding

An independent audit of 3.2.2 shipped sixteen findings (F-01…F-16) with seven
reproducers. Every reproducer was run against the shipped binary and every one
was confirmed before anything here was written; the fixes below are the ones
that survived re-running those same reproducers, plus the regression tests now
in the tree.

The theme is one sentence: **a result the tool cannot justify is not a result.**
Reporting a clean scan from a target it could not judge, or a UNION injection
from a parameter that merely echoed a marker back, is worse than reporting
nothing.

### Detection stops trusting reflections (F-01, F-02, F-03)

| Repro | Before 3.2.3 | After |
|---|---|---|
| R1 `/reflect?RetURL=/` | `UNION query`, "14 columns, marker in column 1" | not reported — the ORDER BY ladder never stops because the page ignores the clause |
| R2 `/docs?q=1` (page quotes `ORA-00933`) | `error-based`, Oracle, confidence 92 | not reported — that signature was already in the baseline |

Marker-based techniques (UNION, stacked, inline) now go through one gate that
requires a **technique-specific negative control**: wrong arity for UNION, an
unexecutable first statement for stacked, a neutralised comment for inline. A
marker that survives its own negative control is a reflection. Error-based
detection records the signatures the untouched page already matches and requires
a probe to produce one the baseline did not have, corroborated by a second probe
or a reproduction.

Real targets are unaffected: the bundled `/product` fixture still confirms all
five techniques, and `/onlyE` still reports `error-based` at confidence 92.

### Resume state is scoped to the question it answered (F-04, F-05)

A target record now carries a fingerprint — method, POST body hash, level, risk,
technique set, tamper chain, dialect. A run with a different configuration
re-tests instead of trusting a "done" flag that answered a different question:

```
run 1  -u …/?id=1 -p id --technique=B   (clean)
run 2  -u …/?id=1 -p id --technique=E   [INFO] re-testing …: the recorded state was
                                        produced with a different method/body/level/risk/technique set
                                        [FOUND] error-based
```

And each target records only the findings **it** produced. Previously the
engine's cumulative list was written into every record, so a finding for
`/onlyE?id=1` was restored into `/safe?id=1` and re-confirmed there on the next
run. That is a fabricated finding, and it is gone.

### A target that cannot be judged is not called clean (F-06)

A target whose own unmodified request answers 5xx is marked `inconclusive`,
listed in the report, and exits **4** — a code that is neither "clean" (0) nor
"findings" (1), so a pipeline cannot read it as a pass:

```
$ xqlmap -u http://host/broken?id=1 --batch; echo $?
[WARNING] http://host/broken?id=1 answers HTTP 500 to its own unmodified request; not testing it (inconclusive)
[CRITICAL] 1 target(s) could not be judged (inconclusive), not reporting them as clean
4
```

### Flags that were parsed now do something (F-10, F-11)

| Flag | Before | After |
|---|---|---|
| `--delay=0.5` | `expected integer, got "0.5"` | half a second, as sqlmap's seconds unit implies |
| `--crawl-depth=99` | ignored, spider kept its default | usage error; a valid depth reaches the spider |
| `--crawl-exclude` | parsed, never read | patterns are excluded from the crawl queue and from discovered links |
| `--param-del=';'` | `?id=1;x=2` yielded **0** points and a "clean" scan | two points; a multi-character delimiter is a usage error |
| `--safe-post` | parsed, never read | the health probe is sent as POST |

### The installer keeps fewer secrets from itself (F-07, F-08, F-13, F-16)

* the rc block is written with real newlines (it used to append a literal `
`);
* `--uninstall` removes `bin/shy`, `~/.profile` and the fish config too;
* the archive is verified against the release's `SHA256SUMS`, which the release
  workflow now publishes;
* downloads live in a `mktemp -d`, not in `/tmp` for the rest of the session;
* `armv7l` is refused instead of silently installing an arm64 binary;
* a failed `--selftest` fails the install instead of printing a warning;
* CI treats shellcheck warnings as failures (`|| true` removed).

### Forms are tested, not described (F-09)

`--forms` used to print `pass --data="…" to test it` and move on — the form was
never tested. A POST form is now queued with its own method and body:

```
[INFO] form POST http://host/login (2 params) queued as a target (body="tfUName=user&tfUPass=pass")
[INFO] testing target  (url=http://host/login points=2 method=POST)
```

### The session file can be shared (F-14, F-15)

Statistics are filled on every exit path (`requests=<nil>` is gone from early
returns), and the store writes through a temp file plus an atomic rename under a
flock sidecar, merging target records written by another process. Three
concurrent runs against one `--session-file` now leave three records, where
before the last writer won.

### Not done, and said so

* F-13's remaining item — a signed release — needs a key we do not control; the
  checksum is the honest stopgap and `install.sh` says when it cannot verify.
* Findings are still keyed by URL, so two different hosts with identical URLs in
  one run are distinguished by the record's own URL, not by a host salt.

## 3.2.2 — the four remaining findings from the 3.2.0 report

Everything the 3.2.0 evaluation listed as still-open is now implemented and
measured, not asserted.

### Session resume actually resumes

The report's finding: the session file was written but never read, so a second
run re-sent all 22 requests. It now stores per-target state (findings plus the
extraction result, keyed by the confirmed payload) and reads it back:

```
run 1  -u …/?id=1 -T users --dump --session-file=s.json   requests=1337
run 2  -u …/?id=1 -T users --dump --session-file=s.json   requests=2
       [INFO] resumed …/?id=1: 2 finding(s) from the session store
       [INFO] resumed extraction for id from the session store (no requests spent)
```

The resumed run still writes the same CSV, and `--flush-session` wipes the store
and scans again. Only findings and extracted rows are persisted: payloads and
response bodies are not, because a stale fragment there would corrupt the next
run.

### Request statistics match the server

Measured against a target that answers 302 once per URL: xqlmap reported **23**
requests while the server logged **46**. Redirect hops were invisible to the
counters because Go follows them inside `Do()`. The client now counts them:

```
xqlmap: requests=46            server access log: 46
```

### WAF vendor naming, without guessing

* The kernel no longer names a vendor from a status code alone. A bare 403 used
  to score against 29 signature tables because "403" appears in most of them.
* `Server: Cloudflare` (capitalised) now matches: the header comparison was
  case-sensitive on the value.
* A `Server` header sent twice is joined instead of truncated — that is exactly
  what a CDN in front of an app server does, and the second value was the one
  that identified the edge.
* Vendor-named edge headers (`cf-ray`, `x-iinfo`, `x-akamai-transformed`,
  `x-sucuri-id`, `x-amzn-waf-action`, …) are recognised directly.
* The Cloudflare block page ("Attention Required! | Cloudflare") is in the
  catalogue even when no header identifies it.

Result on a Cloudflare-shaped fixture: `WAF detected: Cloudflare (Cloudflare,
Inc.) confidence=98%` with a suggested tamper chain. A generic 403 from nginx is
still reported as behaviour-detected protection at 40 %, unnamed — because
naming the wrong product is worse than naming none.

### `-z/--mnemonics` is implemented

23 mnemonics, each expanding to flags this binary really accepts:

```
$ xqlmap -z help
mnemonic        expands to                                    description
-z All          --technique=BEUSTQ --risk=2                   all techniques, both risk levels
-z Bypass       --tamper=space2comment,randomcase,charencode  the usual WAF chain
-z TablesDump   --dump                                        enumerate tables, then dump them
…
```

A misspelled mnemonic fails and lists what exists, instead of silently doing
nothing. `Dump` and `DumpAll` were deliberately not both created: one word that
silently dumps the whole database is exactly the kind of surprise this project
should not ship.

### Tests

`go test ./...` green; `go test -tags integration ./internal/scan/` green.
New: resume (2), redirect statistics (2), WAF naming (4), mnemonics (5).
Kernel Rust tests: 35 green. `PARITY.md` regenerated: 249 flags, 249 wired.

## 3.2.1 — extraction that tells the truth

The 3.2.0 evaluation report ("deteksi bagus, ekstraksi lemah") was right. Detection
was fine; extraction, enumeration and WAF awareness were not. This release fixes
each finding at its root rather than documenting it as a limitation.

### Empty or wrong dumps (the main complaint)

A `--dump` on a SQLite target wrote a zero-byte CSV while the tool reported success.
Four independent bugs stacked up; all four are fixed, each with a regression test:

| Bug in 3.2.0 | Fix |
| --- | --- |
| Extractor spoke MySQL to every back end | `internal/enum/dialect_expr.go`: substrings, concatenation, delay calls, window clauses and scope names are built per dialect (`unicode(substr(…))` on SQLite, `ASCII(SUBSTRING(…))` on MySQL, `SUBSTR` on Oracle, `OFFSET n ROWS FETCH NEXT 1 ROWS ONLY` on MSSQL) |
| Nothing fingerprinted a target without a banner, so the DBMS was a guess | `internal/detect/fingerprint.go`: five active probes (MySQL, PostgreSQL, MSSQL, Oracle, SQLite) run before any enumeration SQL is built; an unidentified back end is now an error (`enumeration needs a DBMS`), never a MySQL default |
| Extraction re-injected a quote the confirmed payload already had (`…-- -' AND …`), so every oracle answer was "false" | `internal/payload/boundary.go`: the boundary comes from the confirmed finding and is applied exactly once |
| Value width was capped at 64 bytes, silently truncating every md5/sha256 | width comes from `--max-len`, default 4096 |
| `--dump-all` was gated on a field the alias never sets, so it printed the table list and dumped nothing | `wantDumpAll` / `enum.Requests`: every compatibility spelling in `Raw` opens the stage |
| Columns query put the **table name into the schema slot**, so a dump read the shape of a different table | the query names both `table_name` and `table_schema`, and the kernel is called with a canonical dialect name (the display label `MySQL/MariaDB` was not one, so every lookup fell through) |
| `-T` with a table that does not exist dumped the first table it could read | an unknown `-T` and a table returning no columns are hard errors, not an empty CSV |
| Multi-column rows were joined with a bare `,0x7e,` — valid only in a `SELECT` list, a syntax error inside `SUBSTRING((…))` | `CONCAT(IFNULL(a,''),0x7e,IFNULL(b,''))` everywhere, including the Go fallback that still had the MySQL-era join |
| `--dump -T users` also ran dump-all: the table appeared twice in the CSV, with a trailing blank record | `--dump` alone means "whole database"; with `-T` it means one table. Sections are separated only *between* tables |

Verified against a real vulnerable SQLite target and a MySQL-emulating fixture:

```
$ xqlmap -u "http://127.0.0.1:8098/user?id=1" --batch -T users --dump
[INFO] tables in main: users, products
[INFO] columns in users: id, username, password, email
[INFO] row 0: 1~admin~5f4dcc3b5aa765d61d8327deb882cf99~admin@shop.local
[INFO] row 1: 2~alice~2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae~alice@shop.local
```

### sqlmap CLI compatibility

* `--timeout` is now in **seconds**, like sqlmap (`--timeout=3` is valid; `0.5` works).
  It used to be milliseconds with a minimum of 100, so a copied sqlmap command line
  was rejected as out of range.
* `-T`, `-D`, `-C`, `-U`, `-X`, `-d`, `-s`, `-t`, `-o`, `-A`, `-a`, `-b` now map to
  their upstream long options (`--tbl`, `--db`, `--col`, `--user`, `--exclude`,
  `--direct`, `--session-file`, `--traffic-file`, `--optimize`, `--agent`,
  `--get-all`, `--get-banner`). `PARITY.md` is regenerated from the same table.
* The parity test itself had been locking in the wrong map (`-T` as `--technique`,
  `-C` as `--cookie`, `-t` as `--tamper`). It now asserts the upstream spelling.

### WAF awareness

`internal/waf/waf.go` no longer answers "no WAF signature matched" when the target
plainly blocks the hostile probe. A 403/406/418/429/503, or a Cloudflare/Akamai/
Sucuri/Imperva edge header, is reported as behaviour-detected protection with a
suggested bypass chain — at 40 % confidence, below the vendor-signature threshold,
because the catalogue did not name it.

### Reporting honesty

* The enumeration records the dialect it actually used, even when detection's
  finding was technique-only.
* Statement-level actions no longer report "no statement-level action requested"
  for enumeration flags the enumerator had already served.
* Metadata queries the target refuses are reported as information about the
  dialect, not as a warning that reads like a crash.
* SQLite gained `--current-db` (`'main'`), previously "not available".

### Tests

New: `dialect_expr_test.go` (9), `metadata_query_test.go` (3),
`dump_integration_test.go` (6, `-tags integration`). The integration fixture
(`internal/testserver`) now answers metadata queries, honours `OFFSET`, renders a
real page for boolean questions, and returns a 96-character value so truncation is
impossible to miss. `go test ./...` and
`go test -tags integration ./internal/scan/` are green.

### Still open

* WAF signature coverage is still catalogue-based: behaviour is detected, the
  vendor is not always named.
* `-z/--mnemonics` is accepted and documented as accepted-only; there is no
  mnemonics table to print.
* Session resume is unchanged (a known gap from the same report, tracked
  separately).
