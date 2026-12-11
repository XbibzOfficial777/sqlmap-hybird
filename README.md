# xqlmap · `shy`

<p align="center">
  <b>A SQL injection engine rewritten in Rust + Go</b><br>
  <sub>sqlmap's detection depth · a native binary · no interpreter in the loop</sub>
</p>

<p align="center">
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/actions/workflows/ci.yml"><img alt="CI" src="https://img.shields.io/github/actions/workflow/status/XbibzOfficial777/sqlmap-hybird/ci.yml?branch=main&label=CI&logo=github&style=flat-square"></a>
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/actions/workflows/release.yml"><img alt="Release" src="https://img.shields.io/github/actions/workflow/status/XbibzOfficial777/sqlmap-hybird/release.yml?label=release&logo=github&style=flat-square"></a>
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/releases/latest"><img alt="Latest release" src="https://img.shields.io/github/v/release/XbibzOfficial777/sqlmap-hybird?style=flat-square&logo=git&color=blue"></a>
  <a href="LICENSE"><img alt="License" src="https://img.shields.io/badge/license-GPL--2.0-important?style=flat-square"></a>
  <img alt="Go" src="https://img.shields.io/badge/Go-1.24+-00ADD8?style=flat-square&logo=go&logoColor=white">
  <img alt="Rust" src="https://img.shields.io/badge/Rust-1.85+-dea584?style=flat-square&logo=rust&logoColor=white">
  <img alt="Platforms" src="https://img.shields.io/badge/platforms-linux%20%7C%20macOS%20%7C%20termux%20%7C%20windows-6e6e6e?style=flat-square">
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/stargazers"><img alt="Stars" src="https://img.shields.io/github/stars/XbibzOfficial777/sqlmap-hybird?style=flat-square&color=yellow"></a>
</p>

<p align="center">
  <a href="#english">English</a> ·
  <a href="#indonesia">Bahasa Indonesia</a> ·
  <a href="#中文">中文</a> ·
  <a href="OPERATIONS.md">Operations</a> ·
  <a href="ARCHITECTURE.md">Architecture</a> ·
  <a href="MIGRATION.md">Migration report</a> ·
  <a href="CONTRIBUTING.md">Contributing</a> ·
  <a href="SUPPORT.md">Support</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="LAUNCH.md">Launch plan</a>
</p>

<p align="center">
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=bug_report.yml&labels=bug"><img alt="Report a bug" src="https://img.shields.io/badge/report-a%20bug-d73a4a?style=flat-square"></a>
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=feature_request.yml&labels=enhancement"><img alt="Request a feature" src="https://img.shields.io/badge/request-a%20feature-a2eeef?style=flat-square"></a>
  <a href="https://github.com/XbibzOfficial777/sqlmap-hybird/discussions"><img alt="Discussions" src="https://img.shields.io/badge/ask-a%20question-6e6e6e?style=flat-square"></a>
  <br>
  <sub>Issues, PRs and discussions are answered in <b>English</b>, <b>Bahasa Indonesia</b> and <b>中文</b> — write in whichever you prefer.</sub>
</p>

<p align="center">
  <img width="512" alt="xqlmap" src="https://github.com/user-attachments/assets/71efcb72-7f08-44b8-a832-f941314da939">
</p>

```
Go orchestrator  ── CLI · HTTP pool · spider · pipeline · reporting · sessions
Rust kernel      ── tamper · blind inference · WAF fingerprint · param ranking · verdicts
                    linked in-process through a staticlib + cgo (no subprocess, no IPC)
```

> **Authorised testing only.** Every example below assumes a system you own or
> have written permission to test. See [Legal](#legal).

---

## Feedback · Masukan · 反馈

<table>
<tr><th>English</th><th>Bahasa Indonesia</th><th>中文</th></tr>
<tr valign="top"><td>

Something broken → **[Bug report](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=bug_report.yml)**
Missing capability → **[Feature request](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=feature_request.yml)**
A question → **[Discussions](https://github.com/XbibzOfficial777/sqlmap-hybird/discussions)**
A vulnerability in xqlmap itself → **[private advisory](https://github.com/XbibzOfficial777/sqlmap-hybird/security/advisories/new)**
How to build and send a PR → **[CONTRIBUTING.md](CONTRIBUTING.md)**

Every issue form has a language selector: pick English, Bahasa Indonesia or 中文
and answer in that language. You get a reply in the same one.

</td><td>

Ada yang rusak → **[Laporan bug](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=bug_report.yml)**
Fitur belum ada → **[Permintaan fitur](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=feature_request.yml)**
Mau bertanya → **[Diskusi](https://github.com/XbibzOfficial777/sqlmap-hybird/discussions)**
Kerentanan di xqlmap sendiri → **[advisory privat](https://github.com/XbibzOfficial777/sqlmap-hybird/security/advisories/new)**
Cara build dan kirim PR → **[CONTRIBUTING.md](CONTRIBUTING.md)**

Setiap formulir issue punya pilihan bahasa: pilih Inggris, Indonesia, atau 中文
lalu jawab dengan bahasa itu. Balasannya akan memakai bahasa yang sama.

</td><td>

发现故障 → **[缺陷报告](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=bug_report.yml)**
缺少功能 → **[功能请求](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=feature_request.yml)**
想问问题 → **[讨论区](https://github.com/XbibzOfficial777/sqlmap-hybird/discussions)**
xqlmap 自身的漏洞 → **[私密 advisory](https://github.com/XbibzOfficial777/sqlmap-hybird/security/advisories/new)**
如何构建与提交 PR → **[CONTRIBUTING.md](CONTRIBUTING.md)**

每个 issue 表单都有语言选项：选 English、Bahasa Indonesia 或中文，用该语言填写，
回复也会使用同一种语言。

</td></tr>
</table>

---

## English

<details open>
<summary><b>Show English documentation</b></summary>

### What it is

`xqlmap` is a from-scratch migration of [sqlmap](https://sqlmap.org) 1.10.6.12
(plus the "REVAMP v3.0" feature layer of
[`sqlmap-xbibz`](https://github.com/XbibzOfficial777/sqlmap-xbibz)) into a
single native binary: a Go orchestrator that owns everything I/O-bound, and a
Rust kernel that owns everything CPU-bound, linked in the same process.

Two commands come out of one install:

| Command | For |
|---|---|
| **`shy`** | short, opinionated presets: `shy <url>` scans, `shy <url> --dbs` enumerates, `shy --quick` triages |
| **`xqlmap`** | the full engine: every sqlmap-compatible flag, REST API, shell, OS engine |

### Install

```bash
curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash
```

The installer detects OS/arch (including Termux), prefers a prebuilt static
binary, falls back to a source build, adds `~/.local/bin` to your shell rc
idempotently, and runs `xqlmap --selftest` to prove the Rust kernel is linked.

```bash
./install.sh --from-source      # force a compile
./install.sh --prefix /opt      # custom prefix
./install.sh --uninstall        # clean removal
```

From source:

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird && cd sqlmap-hybird
make build          # rust kernel -> go binary -> bin/xqlmap, bin/shy
make test           # cargo test + go test
make integration    # end-to-end against a local vulnerable target
make lint           # gofmt + rustfmt + structural checks + repository hygiene
make lint-full      # adds clippy (needs >2 GB RAM)
```

Requirements: **Go ≥ 1.24**, **Rust ≥ 1.85**, a C compiler (cgo), `make`.

**Prebuilt archives:** Linux ships the full build (Rust kernel linked) *and* a
portable one; macOS and Windows ship the portable build, because a stock Linux
runner cannot link the kernel for those targets (osxcross / mingw futex
symbols). `install.sh` picks the right archive automatically, and the portable
build still detects injections through every non-kernel technique. Build from
source on the target machine if you want the kernel there.

### Quick start

```bash
shy "https://target/item.php?id=1"            # WAF -> detect -> escalate
shy "https://target/item.php?id=1" --dbs      # enumeration preset
shy "https://target/item.php?id=1" --quick    # fastest triage
shy doctor | selftest | version | update

xqlmap -u "https://target/item.php?id=1" --batch              # classic
xqlmap -u "https://target" --auto                             # full automation
xqlmap -u "https://target/p?id=1" --technique=BEUST --escalate 4
xqlmap -u "https://target/p?id=1" --tamper=space2comment,randomcase
xqlmap -u "https://target/p?id=1" --dbs --tables --db=shop    # enumeration
xqlmap -u "https://target/p?id=1" --shell                     # read-only SQL console
xqlmap -u "https://target/p?id=1" --json --output-dir out/    # machine output
xqlmap --selftest ; xqlmap --doctor ; xqlmap --help
```

Exit codes are a contract, not a suggestion:

| Code | Meaning |
|---:|---|
| `0` | ran fine, nothing injectable |
| `1` | ran fine, at least one injection confirmed |
| `2` | bad usage (argument parsing) |
| `3` | runtime failure (unreachable target, kernel missing, cancelled) |

### Techniques

| Flag | Technique | How it is proven |
|---|---|---|
| `B` | boolean-based blind | 7-shape boundary matrix, scored natively, re-confirmed before reporting |
| `E` | error-based | 10 DBMS signature families, compiled once |
| `U` | UNION | `ORDER BY` column counting + marker reflection proof |
| `S` | stacked queries | second statement must render a marker (`--risk 2`) |
| `T` | time-based blind | 6 DBMS delay payloads + Welch t-test (2 of 3 probes must fire) |
| `Q` | inline | marker may appear **only** through executable-comment syntax |

Supported DBMS (25 fully implemented, each with its own delay/error/metadata
grammar): `mysql` `mariadb` `postgresql` `mssql` `oracle` `sqlite` `db2`
`firebird` `sybase` `informix` `h2` `hsqldb` `derby` `cubrid` `maxdb`
`teradata` `snowflake` `clickhouse` `cockroachdb` `redshift` `presto` `trino`
`vertica` `monetdb`. `access` is declared **partial** instead of faked.

### Structural tamper (not string replace)

`--tamper` accepts the classic scripts *and* structural strategies that rewrite
the payload token by token, so a string literal or an executable comment is
never corrupted:

```bash
xqlmap -u "http://t/p?id=1" --tamper=struct:spaces,struct:case   # /**/ + random case
xqlmap -u "http://t/p?id=1" --tamper=struct:versioned            # /*!50000SELECT*/
xqlmap -u "http://t/p?id=1" --tamper=struct:hex,struct:split     # literal obfuscation
```

| Strategy | Effect | Literal-safe |
|---|---|---|
| `struct:spaces` | space → `/**/` (rotating forms) | ✅ |
| `struct:spaces-hash` / `-dash` | space → `#⏎` / `--⏎` | ✅ |
| `struct:case` / `:upper` / `:lower` | keyword re-casing | ✅ |
| `struct:versioned` | `/*!50000KEYWORD*/` | ✅ |
| `struct:hex` | `'AB'` → `0x4142` | ✅ |
| `struct:split` | `'abcd'` → `CONCAT('ab','cd')` | ✅ |
| `struct:collapse` | normalise whitespace | ✅ |

### Command execution — gated by design

```bash
xqlmap -u "http://t/p?id=1" --os-cmd=id --dry-run-os                  # preview only
xqlmap -u "http://t/p?id=1" --technique=S --risk 3 \
       --os-cmd="uname -a" --i-am-authorized                          # run it
```

Three gates: the flag must be explicit, an acknowledgement
(`--i-am-authorized` or an interactive `yes`) is required, and the REST API
refuses it outright — an HTTP request is not a person. Every artefact carries an
undo statement and cleanup runs in reverse order whether the run succeeded,
failed or was cancelled.

| DBMS | Primitive | Undo |
|---|---|---|
| MySQL / MariaDB | `sys_exec` / `sys_eval` UDF in `plugin_dir` | `DROP FUNCTION` |
| PostgreSQL | `COPY … FROM PROGRAM` (superuser) | `DROP FUNCTION`, `DROP TABLE` |
| MSSQL | `xp_cmdshell` | `sp_configure` back to `0` |
| Oracle | `DBMS_SCHEDULER` job | `DROP_JOB` |
| SQLite / others | — | reported unsupported |

### REST API (sqlmapapi equivalent)

```bash
xqlmap --server 127.0.0.1:8775 --api-key secret --api-tasks 4
curl -s -H "Authorization: Bearer secret" -X POST localhost:8775/task/new | jq -r .taskid
```

Endpoints: `/version` `/health` `POST /task/new` `/task/{id}/option`
`/task/{id}/start` `/task/{id}/stop` `/task/{id}/status` `/task/{id}/data`
`/task/{id}/log` `/task/{id}/report` `DELETE /task/{id}/delete`.

### Performance

Measured on a 2 vCPU container (Rust 1.85, Go 1.24, `--release`). Reproduce
with `make bench`.

| Operation | Python (upstream) | xqlmap | Notes |
|---|---:|---:|---|
| Cold start (`--version`) | 453 ms | **3.8 ms** | no interpreter, no import graph |
| Tamper chain, per transform | 3 879 ns | **2 476 ns** native · **3 255 ns** FFI | runs beside 3 others in one pass |
| WAF scan, per signature (4 KiB body) | 42 141 ns | **195 ns** | 29 signatures in 5.6 µs |
| FFI round-trip | — | **~11 µs/op** | JSON + C call + free |

Honest caveat: the largest win is startup and orchestration, not raw regex
speed — Python's `re` is C. The kernels are 1.2–1.6× per operation; the real
gain is that 40 tamper rules, WAF scoring, parameter ranking and payload
mutation no longer contend for one GIL, so `--threads 32` scales.

### What "production" means here

| Concern | Handling |
|---|---|
| Exit codes | `0/1/2/3`, safe to branch on in CI |
| Signals | first Ctrl-C cancels and runs cleanup; two more force-quit |
| Concurrency | suite runs under `-race`; kernel context is per-call |
| Degraded build | `CGO_ENABLED=0` compiles, reports `kernel unlinked`, and a scan that could not run the kernel exits `3` instead of claiming "clean" |
| Inconclusive target | a target that answers 5xx to its own unmodified request exits `4`, not `0`: an unjudgeable target is never reported as clean |
| Version drift | version is injected at link time from the git tag |
| Repository hygiene | CI fails on a tracked build product, a blob >20 MB, or a tracked credential |

### Repository layout

```
cmd/xqlmap/          main: flags -> pipeline -> summary (Go)
cmd/shy/             short interface: presets -> engine
internal/
  cli/ httpx/ target/ detect/ enum/ spider/ waf/ scan/ session/
  shell/ api/ payload/ obfuscate/ golden/ kernel/ testserver/
kernel/src/          Rust: sql (lexer/parser/rewriter/payloads) · ffi ·
                     tamper · blind · waf · param · probe
scripts/             build, verify-release, gocheck, check-repo-hygiene
```

</details>

---

## Indonesia

<details>
<summary><b>Tampilkan dokumentasi Bahasa Indonesia</b></summary>

### Ini apa

`xqlmap` adalah migrasi ulang [sqlmap](https://sqlmap.org) 1.10.6.12 (plus
lapisan fitur "REVAMP v3.0" dari
[`sqlmap-xbibz`](https://github.com/XbibzOfficial777/sqlmap-xbibz)) menjadi satu
biner native: orkestrator **Go** untuk semua yang berurusan dengan I/O, dan
kernel **Rust** untuk semua yang berat di CPU, di-link dalam satu proses.

Satu instalasi menghasilkan dua perintah:

| Perintah | Untuk |
|---|---|
| **`shy`** | preset singkat: `shy <url>` langsung scan, `shy <url> --dbs` enumerasi, `shy --quick` triage cepat |
| **`xqlmap`** | mesin penuh: semua flag kompatibel sqlmap, REST API, shell, os-engine |

### Instalasi

```bash
curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash
```

Installer mendeteksi OS/arsitektur (termasuk Termux), memakai biner statis
bila tersedia, jatuh ke build dari source bila perlu, menambahkan
`~/.local/bin` ke rc shell secara idempoten, lalu menjalankan
`xqlmap --selftest` untuk membuktikan kernel Rust benar-benar ter-link.

```bash
./install.sh --from-source     # paksa kompilasi
./install.sh --prefix /opt     # prefix custom
./install.sh --uninstall       # hapus bersih
```

Dari source:

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird && cd sqlmap-hybird
make build        # kernel rust -> biner go -> bin/xqlmap, bin/shy
make test         # cargo test + go test
make integration  # uji end-to-end ke target lokal yang sengaja rentan
make lint         # gofmt + rustfmt + cek struktur + higiene repo
```

Kebutuhan: **Go ≥ 1.24**, **Rust ≥ 1.85**, kompiler C (cgo), `make`.

**Arsip siap pakai:** Linux menyediakan build penuh (kernel Rust ter-link)
*dan* build portable; macOS dan Windows memakai build portable karena runner
Linux biasa tidak bisa me-link kernel untuk target tersebut. `install.sh`
memilih arsip yang tepat secara otomatis, dan build portable tetap mendeteksi
injeksi lewat semua teknik yang tidak butuh kernel. Build dari source di mesin
target bila ingin kernel di sana.

### Mulai cepat

```bash
shy "https://target/item.php?id=1"            # WAF -> deteksi -> eskalasi
shy "https://target/item.php?id=1" --dbs      # preset enumerasi
shy "https://target/item.php?id=1" --quick    # triage tercepat
shy doctor | selftest | version | update

xqlmap -u "https://target/item.php?id=1" --batch
xqlmap -u "https://target" --auto
xqlmap -u "https://target/p?id=1" --technique=BEUST --escalate 4
xqlmap -u "https://target/p?id=1" --tamper=space2comment,randomcase
xqlmap -u "https://target/p?id=1" --dbs --tables --db=shop
xqlmap -u "https://target/p?id=1" --shell
xqlmap -u "https://target/p?id=1" --json --output-dir out/
```

Kode keluar adalah kontrak:

| Kode | Arti |
|---:|---|
| `0` | selesai, tidak ada injeksi |
| `1` | selesai, minimal satu injeksi terkonfirmasi |
| `2` | pemakaian salah (argumen) |
| `3` | gagal runtime (target tidak terjangkau, kernel hilang, dibatalkan) |

### Teknik

| Flag | Teknik | Cara dibuktikan |
|---|---|---|
| `B` | boolean-based blind | matriks 7 bentuk boundary, dinilai di kernel, dikonfirmasi ulang |
| `E` | error-based | 10 keluarga signature DBMS |
| `U` | UNION | hitung kolom `ORDER BY` + bukti marker terpantul |
| `S` | stacked queries | statement kedua harus menampilkan marker (`--risk 2`) |
| `T` | time-based blind | 6 payload delay per DBMS + uji Welch (2 dari 3 probe harus melambat) |
| `Q` | inline | marker hanya boleh muncul lewat komentar eksekusi |

DBMS yang didukung penuh (**25**): `mysql` `mariadb` `postgresql` `mssql`
`oracle` `sqlite` `db2` `firebird` `sybase` `informix` `h2` `hsqldb` `derby`
`cubrid` `maxdb` `teradata` `snowflake` `clickhouse` `cockroachdb` `redshift`
`presto` `trino` `vertica` `monetdb`. `access` dinyatakan **parsial**, bukan
dipalsukan.

### Tamper struktural (bukan replace string)

```bash
xqlmap -u "http://t/p?id=1" --tamper=struct:spaces,struct:case   # /**/ + huruf acak
xqlmap -u "http://t/p?id=1" --tamper=struct:versioned            # /*!50000SELECT*/
xqlmap -u "http://t/p?id=1" --tamper=struct:hex,struct:split     # obfuskasi literal
```

Payload diubah per token, sehingga string literal dan komentar eksekusi tidak
pernah rusak. Strategi: `struct:spaces`, `struct:spaces-hash`, `struct:spaces-dash`,
`struct:case`, `struct:upper`, `struct:lower`, `struct:versioned`, `struct:hex`,
`struct:split`, `struct:collapse`.

### Eksekusi perintah — bergerbang

```bash
xqlmap -u "http://t/p?id=1" --os-cmd=id --dry-run-os               # pratinjau saja
xqlmap -u "http://t/p?id=1" --technique=S --risk 3 \
       --os-cmd="uname -a" --i-am-authorized                       # jalankan
```

Tiga gerbang: flag harus eksplisit, wajib ada pernyataan izin
(`--i-am-authorized` atau menjawab `yes`), dan REST API menolaknya sepenuhnya.
Setiap artefak punya statement *undo*, dan pembersihan berjalan terbalik baik
run sukses, gagal, maupun dibatalkan.

### REST API (setara sqlmapapi)

```bash
xqlmap --server 127.0.0.1:8775 --api-key secret --api-tasks 4
```

Endpoint: `/version` `/health` `POST /task/new` `/task/{id}/option`
`/task/{id}/start` `/task/{id}/stop` `/task/{id}/status` `/task/{id}/data`
`/task/{id}/log` `/task/{id}/report` `DELETE /task/{id}/delete`.

### Performa

| Operasi | Python (upstream) | xqlmap | Catatan |
|---|---:|---:|---|
| Cold start (`--version`) | 453 ms | **3,8 ms** | tanpa interpreter |
| Tamper per transformasi | 3 879 ns | **2 476 ns** native · **3 255 ns** FFI | |
| WAF per signature (body 4 KiB) | 42 141 ns | **195 ns** | 29 signature dalam 5,6 µs |
| Round-trip FFI | — | **~11 µs/op** | |

Jujur: keuntungan terbesar ada di startup dan orkestrasi, bukan kecepatan regex
mentah — `re` di Python ditulis dalam C. Kernel 1,2–1,6× lebih cepat per
operasi; yang benar-benar berubah adalah 40 aturan tamper, skoring WAF,
ranking parameter dan mutasi payload tidak lagi berebut satu GIL, sehingga
`--threads 32` benar-benar berskala.

### Yang dimaksud "production"

| Aspek | Penanganan |
|---|---|
| Kode keluar | `0/1/2/3`, aman dipakai di CI |
| Sinyal | Ctrl-C pertama membatalkan dan menjalankan pembersihan |
| Konkurensi | seluruh test suite dijalankan dengan `-race` |
| Build degradasi | `CGO_ENABLED=0` tetap compile, menandai `kernel unlinked`, dan scan yang tidak bisa memakai kernel keluar dengan kode `3` (bukan mengaku "bersih") |
| Versi | di-inject saat link dari tag git |
| Higiene repo | CI gagal bila ada artefak build ter-track, blob >20 MB, atau file kredensial |

</details>

---

## 中文

<details>
<summary><b>显示中文文档</b></summary>

### 这是什么

`xqlmap` 是把 [sqlmap](https://sqlmap.org) 1.10.6.12(含
[`sqlmap-xbibz`](https://github.com/XbibzOfficial777/sqlmap-xbibz) 的
"REVAMP v3.0" 功能层)重写为单一原生程序的迁移项目:由 **Go** 编排器负责所有
I/O 相关工作,**Rust** 内核负责所有 CPU 密集工作,二者在同一进程内链接。

一次安装得到两个命令:

| 命令 | 用途 |
|---|---|
| **`shy`** | 简洁预设:`shy <url>` 直接扫描,`shy <url> --dbs` 枚举,`shy --quick` 快速排查 |
| **`xqlmap`** | 完整引擎:全部 sqlmap 兼容参数、REST API、交互 shell、命令执行 |

### 安装

```bash
curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | bash
```

安装脚本会识别系统与架构(含 Termux),优先使用预编译静态二进制,否则从源码
编译,幂等地把 `~/.local/bin` 写入 shell 配置,最后运行 `xqlmap --selftest`
确认 Rust 内核已链接。

```bash
./install.sh --from-source     # 强制源码编译
./install.sh --prefix /opt     # 自定义前缀
./install.sh --uninstall       # 干净卸载
```

源码构建:

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird && cd sqlmap-hybird
make build        # Rust 内核 -> Go 二进制 -> bin/xqlmap, bin/shy
make test         # cargo test + go test
make integration  # 针对本地故意存在漏洞的目标做端到端测试
make lint         # gofmt + rustfmt + 结构检查 + 仓库卫生
```

依赖:**Go ≥ 1.24**、**Rust ≥ 1.85**、C 编译器(cgo)、`make`。

**预编译包:** Linux 同时提供完整版本(Rust 内核已链接)与便携版本;macOS 和
Windows 只提供便携版本,因为普通 Linux 构建机无法为这些目标链接内核。
`install.sh` 会自动选择正确的包,便携版本仍可通过不依赖内核的检测技术发现
注入。若需要这些平台上的内核,请在目标机器上源码编译。

### 快速开始

```bash
shy "https://target/item.php?id=1"            # WAF -> 检测 -> 升级
shy "https://target/item.php?id=1" --dbs      # 枚举预设
shy "https://target/item.php?id=1" --quick    # 最快排查
shy doctor | selftest | version | update

xqlmap -u "https://target/item.php?id=1" --batch
xqlmap -u "https://target" --auto
xqlmap -u "https://target/p?id=1" --technique=BEUST --escalate 4
xqlmap -u "https://target/p?id=1" --tamper=space2comment,randomcase
xqlmap -u "https://target/p?id=1" --dbs --tables --db=shop
xqlmap -u "https://target/p?id=1" --shell
xqlmap -u "https://target/p?id=1" --json --output-dir out/
```

退出码是明确的约定:

| 退出码 | 含义 |
|---:|---|
| `0` | 正常结束,未发现注入 |
| `1` | 正常结束,至少确认一处注入 |
| `2` | 用法错误(参数解析失败) |
| `3` | 运行时失败(目标不可达、内核缺失、被取消) |

### 注入技术

| 参数 | 技术 | 判定依据 |
|---|---|---|
| `B` | 布尔盲注 | 7 种边界形态矩阵,内核打分并二次确认 |
| `E` | 报错注入 | 10 类 DBMS 报错特征 |
| `U` | UNION 注入 | `ORDER BY` 列数探测 + 标记回显证明 |
| `S` | 堆叠查询 | 第二条语句必须渲染标记(`--risk 2`) |
| `T` | 时间盲注 | 6 类 DBMS 延时载荷 + Welch 检验(3 次中至少 2 次变慢) |
| `Q` | 内联注入 | 标记只能通过可执行注释语法出现 |

完整支持 **25** 种数据库:`mysql` `mariadb` `postgresql` `mssql` `oracle`
`sqlite` `db2` `firebird` `sybase` `informix` `h2` `hsqldb` `derby` `cubrid`
`maxdb` `teradata` `snowflake` `clickhouse` `cockroachdb` `redshift` `presto`
`trino` `vertica` `monetdb`。`access` 声明为**部分支持**,而不是假装支持。

### 结构化 tamper(不是字符串替换)

```bash
xqlmap -u "http://t/p?id=1" --tamper=struct:spaces,struct:case   # /**/ + 随机大小写
xqlmap -u "http://t/p?id=1" --tamper=struct:versioned            # /*!50000SELECT*/
xqlmap -u "http://t/p?id=1" --tamper=struct:hex,struct:split     # 字面量混淆
```

载荷按 token 重写,因此字符串字面量和可执行注释不会被破坏。

### 命令执行 —— 多重闸门

```bash
xqlmap -u "http://t/p?id=1" --os-cmd=id --dry-run-os               # 仅预览
xqlmap -u "http://t/p?id=1" --technique=S --risk 3 \
       --os-cmd="uname -a" --i-am-authorized                       # 实际执行
```

三重闸门:必须显式给出参数、必须确认授权(`--i-am-authorized` 或交互输入
`yes`)、REST API 直接拒绝。每个产物都带撤销语句,无论成功、失败还是被取消,
清理都会逆序执行。

### REST API(等价于 sqlmapapi)

```bash
xqlmap --server 127.0.0.1:8775 --api-key secret --api-tasks 4
```

端点:`/version` `/health` `POST /task/new` `/task/{id}/option`
`/task/{id}/start` `/task/{id}/stop` `/task/{id}/status` `/task/{id}/data`
`/task/{id}/log` `/task/{id}/report` `DELETE /task/{id}/delete`。

### 性能

| 操作 | Python(上游) | xqlmap | 说明 |
|---|---:|---:|---|
| 冷启动(`--version`) | 453 ms | **3.8 ms** | 无解释器 |
| 单次 tamper 变换 | 3 879 ns | **2 476 ns** 原生 · **3 255 ns** FFI | |
| 单个 WAF 特征(4 KiB body) | 42 141 ns | **195 ns** | 29 个特征共 5.6 µs |
| FFI 往返 | — | **~11 µs/op** | |

诚实说明:最大的收益来自启动与编排,而不是正则速度本身 —— Python 的 `re`
由 C 实现。内核单次操作快 1.2–1.6 倍;真正的变化是 40 条 tamper 规则、WAF
打分、参数排序与载荷变异不再争抢同一把 GIL,所以 `--threads 32` 能线性扩展。

### 这里的"生产可用"指什么

| 关注点 | 处理方式 |
|---|---|
| 退出码 | `0/1/2/3`,可直接在 CI 中分支判断 |
| 信号 | 第一次 Ctrl-C 取消并执行清理,再两次强制退出 |
| 并发 | 全部测试在 `-race` 下运行 |
| 降级构建 | `CGO_ENABLED=0` 仍可编译,标记 `kernel unlinked`;内核不可用导致无法检测时以 `3` 退出,而不是谎称"干净" |
| 版本 | 链接期从 git tag 注入 |
| 仓库卫生 | 出现被追踪的构建产物、>20 MB 的 blob 或凭据文件时 CI 失败 |

</details>

---

<img width="1080" height="2400" alt="1194835" src="https://github.com/user-attachments/assets/d160a150-f2ed-4098-b487-6b88b4384925" />


## Legal

Only test systems you own or have written authorisation to test. Unauthorised
scanning is illegal in most jurisdictions.

Full architecture notes: [`ARCHITECTURE.md`](ARCHITECTURE.md) · migration
report: [`MIGRATION.md`](MIGRATION.md) · operations runbook:
[`OPERATIONS.md`](OPERATIONS.md).

`xqlmap` is a derivative work of [sqlmap](https://sqlmap.org) (GPLv2) and is
therefore licensed **GPLv2** — see [`LICENSE`](LICENSE) and
[`LICENSE`](LICENSE). Recoded-feature origin:
[XbibzOfficial777/sqlmap-xbibz](https://github.com/XbibzOfficial777/sqlmap-xbibz).
