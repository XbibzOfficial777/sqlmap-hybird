# v3.2.2 audit → v3.2.3 status

Ringkasan satu halaman dari tanggapan atas paket audit `xqlmap-audit-v3.2.2`.
Setiap baris diverifikasi dengan menjalankan repro aslinya pada biner **rilis**
v3.2.3 (`build 7e57ee7`), bukan pada build lokal.

## P1 — integritas hasil

| # | Sebelum (3.2.2) | Sesudah (3.2.3) | Bukti |
|---|---|---|---|
| F-01 | `/reflect?RetURL=/` → `UNION query`, "14 columns, marker in column 1" | tidak dilaporkan: tangga ORDER BY tak pernah berhenti | repro R1 → 0 temuan |
| F-02 | `/docs?q=1` (halaman memuat teks `ORA-00933`) → `error-based`, Oracle, conf 92 | tidak dilaporkan: signature sudah ada di baseline | repro R2 → 0 temuan |
| F-03 | stacked/inline memeriksa token mentah | gerbang + kontrol negatif per teknik | tes integrasi hijau |
| F-04 | kunci resume = URL mentah; fingerprint tanpa method/body/level/risk/teknik | fingerprint lengkap; konfigurasi berbeda → uji ulang | R4: B lalu E → `[FOUND]` |
| F-05 | finding kumulatif ditulis ke tiap record → bocor antar-target | tiap target mencatat temuannya sendiri | R5: `/safe` exit 0 |
| F-06 | baseline 5xx → "bersih", exit 0 | `inconclusive`, exit 4 | R3 → exit 4 |

Kontrol deteksi asli tidak dilemahkan: `/product` tetap menemukan kelima teknik dan
`/onlyE` tetap `error-based` conf 92, `exit 1`.

## P2 — pemasangan & antarmuka

| # | Status | Catatan |
|---|---|---|
| F-07 | selesai | blok rc memakai baris baru asli |
| F-08 | selesai | uninstall menghapus `bin/shy`, `.profile`, fish; selftest gagal = exit ≠ 0 |
| F-09 | selesai | form POST diuji (`points=2 method=POST`), bukan disuruh `--data=` |
| F-10 | selesai | `--delay` detik, pecahan diterima |
| F-11 | selesai | `--crawl-depth`, `--crawl-exclude`, `--param-del`, `--cookie-del`, `--safe-post` |
| F-12 | selesai | `shy update` mempertahankan `--prefix`; flag eksplisit menang atas preset |

## P3 — kebersihan

| # | Status | Catatan |
|---|---|---|
| F-13 | **sebagian** | `SHA256SUMS` dipublikasikan + diverifikasi installer, `mktemp -d`, `armv7l` ditolak, `sudo` opsional. **Belum:** rilis bertanda tangan (butuh kunci) |
| F-14 | selesai | statistik terisi di semua jalur keluar (`requests=<nil>` hilang) |
| F-15 | selesai | tulis atomik + flock; 3 run bersamaan → 3 record |
| F-16 | selesai | CI merah saat shellcheck menemukan masalah (dan memang menemukan dua) |

## Tes regresi

`internal/scan/regression_audit_test.go` mengunci R1, R3, R4, R5;
`internal/target/delims_test.go` mengunci F-11; `internal/session/session_test.go`
mengunci F-15; `cmd/shy/main_test.go` mengunci F-12.
