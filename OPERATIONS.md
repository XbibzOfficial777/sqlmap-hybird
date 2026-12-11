# Running xqlmap in production

This document is about operating the tool, not using it: what it needs, what it
writes, what it can do by accident, and what to do when a run goes wrong.

---

## 0. Two commands

| Command | What it is |
|---|---|
| `xqlmap` | the engine: every flag, sqlmap-compatible |
| `shy` | a thin launcher with presets (`shy <url>`, `shy ... --dbs`, `--quick`, `doctor`, `selftest`, `update`). It forwards flags verbatim and never adds capability — in particular it never adds `--i-am-authorized` for you |

Exit codes are identical because `shy` exits with the engine's code.

## 1. What it needs

| | Requirement |
|---|---|
| Runtime | Linux (glibc ≥ 2.28), macOS 12+, Termux/Android aarch64 |
| Privileges | none; the installer never uses `sudo` unless you ask for a system prefix |
| Disk | ~20 MB binary, plus `--output-dir` artefacts and the session file |
| Network | outbound HTTP(S); a SOCKS5 proxy is supported (`--proxy socks5://…`) |
| Kernel | the Rust staticlib is linked in; `CGO_ENABLED=0` builds fall back to a degraded mode and say so |

Verify an install:

```bash
xqlmap --version      # xqlmap <tag> (kernel <tag>, linux/amd64, build <sha>)
xqlmap --doctor       # environment, kernel link, proxy, DNS
xqlmap --selftest     # exercises the kernel; exits non-zero if it is missing
```

---

## 2. Exit codes (stable contract)

| Code | Meaning | Use in CI |
|---|---|---|
| `0` | ran, nothing injectable | pass |
| `1` | ran, **injection confirmed** | fail the build |
| `2` | bad arguments | fix the invocation |
| `3` | runtime failure: unreachable target, cancelled, kernel missing | retry / alert |

A target that never answered is `3`, not `0`. An unreachable host must never look
like a clean scan — that is the difference between "we tested it" and "we did not".

`--no-fail-on-findings` restores `0` after a confirmed finding when you are
collecting data rather than gating a pipeline.

---

## 3. Files it writes

| Path | When | Contains |
|---|---|---|
| `~/.local/share/xqlmap/session.json` (or `--session-file`) | every run | resumable state: targets, findings, the last payload that worked |
| `<output-dir>/report-<ts>.json` | `--output-dir` | full structured report |
| `<output-dir>/findings-<ts>.jsonl` | `--output-dir` | one finding per line, for ingestion |

The session file can contain URLs with credentials if the target has them in the
query string. It is created `0600`. Use `--flush` to wipe it, and prefer
`--session-file /dev/null` in ephemeral CI.

---

## 4. Destructive capability: read this once

`--os-cmd` / `--os-shell` attempt **command execution on the target host**. They
are the only part of the tool that changes data rather than reading it.

Four independent things must all be true before a single byte of that payload is
sent:

1. `--os-cmd` or `--os-shell` is on the command line;
2. `--i-am-authorized` is present, or a human typed `yes` at the prompt;
3. the session is not `--auto` (a convenience mode never escalates on its own);
4. the request did not arrive over the REST API (it is refused with `403`).

Then, and only then, the engine registers a UDF/function/config change, runs the
command, and **undoes every artefact it created** — in reverse order — whether
the run succeeded, failed, or was interrupted.

Operational checklist before you run it:

- [ ] You own the system, or have written authorisation naming the host.
- [ ] You ran `--dry-run-os` first and read the statements it printed.
- [ ] You know what the DBMS service account can reach on that host.
- [ ] You can undo manually if the process is killed with `SIGKILL` (nothing can
      clean up after that: the UDF or web shell stays until you remove it).

If a cleanup step fails, the engine prints `cleanup step(s) failed` and names
each one. Treat that as an incident: the target still has state you created.

---

## 5. Concurrency and load

- `--threads` bounds concurrent HTTP workers; the kernel is called from each
  worker and keeps its context per call (covered by `-race` tests).
- `--delay` / `--random-agent` exist for targets that rate-limit.
- Retrofit the scan rate before pointing it at production: a boolean-blind run
  is thousands of requests, and time-based is worse.
- The REST API has `--api-tasks` slots; each task runs the full pipeline.

---

## 6. Proxy and egress

```bash
xqlmap -u ... --proxy socks5h://127.0.0.1:9050      # DNS through the proxy
xqlmap -u ... --proxy http://user:pass@host:8080
```

`--proxy-rotate` cycles the list. Credentials in `--proxy` are redacted in logs
and in the session file.

---

## 6b. Publishing (for maintainers)

```bash
make lint                        # incl. check-repo-hygiene.sh
git push origin main             # CI: lint · clippy · kernel · go · no-cgo · cross · smoke
git tag v3.1.1 && git push --tags   # release workflow builds + verifies + uploads
```

`scripts/check-repo-hygiene.sh` blocks the two mistakes that are expensive after
the fact: a build product committed (the 65 MB kernel archive reached history
once) and any blob over 20 MB. It runs in `make lint` and in CI.

Continuous usage notes:

* `gh` credentials live in `~/.gh-config` and a private copy in `.deploy/`
  (git-ignored). After a workspace reset run `./scripts/restore-gh-auth.sh`.
* Never commit `.deploy/` — the hygiene check fails if you do.

## 7. Upgrades and rollback

```bash
./install.sh --from-source        # rebuild from the current checkout
./install.sh --prefix /opt/xq     # side-by-side install for A/B
./install.sh --uninstall          # remove binary, share dir and the rc block
```

Releases are validated before upload (`scripts/verify-release.sh`): the archives
must match what `install.sh` downloads and contain a runnable binary of plausible
size. A release that fails that check never reaches users.

---

## 8. Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `kernel unlinked` in `--version` | built with `CGO_ENABLED=0` | install the full build, or `install.sh --from-source` |
| `--selftest` exits non-zero | kernel missing or ABI mismatch | rebuild: `make kernel && make build` |
| `every target was unreachable` (exit 3) | DNS, proxy, or firewall | `xqlmap --doctor`, then `curl -v` the same URL |
| `could not be judged (inconclusive)` (exit 4) | the target's own baseline answers 5xx, so nothing measured against it means anything | fix the endpoint, or check it with `curl -i` before scanning |
| `no injectable parameters` on a known-vulnerable page | WAF, or the payloads are filtered | `--tamper=struct:spaces,struct:case`, raise `--level/--risk` |
| `cleanup step(s) failed` | DDL blocked, or permission removed mid-run | inspect on the host; remove the named UDF/function/plugin manually |
| Interrupted but a UDF remains | `SIGKILL`, power loss | drop it by hand: `DROP FUNCTION sys_eval` / `sys_exec` |

The first `Ctrl-C` is safe: it cancels the context and lets cleanup run. Two more
force-quit, and the third does not wait for anything.
