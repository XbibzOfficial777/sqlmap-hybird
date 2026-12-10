# Changelog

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
