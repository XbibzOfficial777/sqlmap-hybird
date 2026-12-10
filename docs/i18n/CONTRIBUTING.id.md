# Berkontribusi ke xqlmap

<p align="center">
  <a href="../../CONTRIBUTING.md">English</a> ·
  <a href="CONTRIBUTING.id.md">Bahasa Indonesia</a> ·
  <a href="CONTRIBUTING.zh.md">中文</a>
</p>

Terima kasih sudah mampir. Dokumen ini ditulis supaya kontributor pertama bisa
mengirim perubahan tanpa harus bertanya dulu. Kalau ada bagian yang membingungkan,
itu bug di dokumennya — silakan buka issue dengan label `documentation`.

> **Pengingat lingkup.** xqlmap adalah alat uji ofensif. Setiap kontribusi harus
> mengasumsikan alat ini dipakai pada sistem milik sendiri atau sistem yang sudah
> ada izin tertulis untuk diuji. Perubahan yang memudahkan orang menyerang host
> milik orang lain akan ditolak.

---

## 1. Lima cara berkontribusi (pilih yang paling mudah)

| Kalau kamu ingin… | Lakukan ini |
| --- | --- |
| Melaporkan sesuatu yang rusak | Buka issue **Bug report** (tersedia 3 bahasa) |
| Meminta fitur | Buka issue **Feature request** |
| Bertanya "bagaimana caranya…" | Buka **Discussion** (Q&A), bukan issue |
| Membagikan konfigurasi yang berhasil | Tambahkan ke `docs/` lalu kirim PR |
| Memperbaiki sesuatu | Cari label `good first issue` / `help wanted` |

Kamu tidak harus ahli Go atau Rust. Dokumentasi, terjemahan, aplikasi target
rentan untuk pengujian (`internal/testserver/`), dan triase issue semuanya
kontribusi yang nyata.

---

## 2. Setup sekitar lima menit

Butuh: **Go 1.24+**, **Rust 1.85+** (stable), toolchain C, dan `make`.

```bash
git clone https://github.com/XbibzOfficial777/sqlmap-hybird.git
cd sqlmap-hybird

make kernel        # build staticlib kernel Rust (cgo menautkannya)
make build         # hasil: ./bin/xqlmap
make test          # go test ./... dan cargo test
./bin/xqlmap --version
./bin/xqlmap --selftest
```

Kalau platform-mu tidak bisa membangun kernel Rust, mesin masih bisa dikompilasi
dengan `-tags nocgo`, tapi deteksi jadi terbatas. CI menguji kedua jalur; PR-mu
tidak boleh merusak salah satunya.

### Perintah sehari-hari

```bash
go test ./...                                   # unit test
go test -tags integration ./internal/scan/      # pipeline penuh ke test server lokal
cargo test --manifest-path kernel/Cargo.toml    # test kernel
cargo fmt --manifest-path kernel/Cargo.toml     # format Rust
go run ./scripts/gocheck                        # pemeriksaan struktur yang dijalankan CI
python3 scripts/gen-parity-doc.py --check       # PARITY.md harus cocok dengan tabel flag
```

Jalankan pemeriksaan yang sama dengan CI, berurutan, sebelum push:

```bash
gofmt -l . | tee /dev/stderr | wc -l          # harus mencetak 0
go vet ./... && go run ./scripts/gocheck
go test ./...
go test -tags integration ./internal/scan/ -timeout 10m
./scripts/check-repo-hygiene.sh
```

---

## 3. Letak kode

```
cmd/xqlmap/          entry point, kode keluar, penanganan sinyal
internal/cli/        tabel flag (flags_gen.go), Options, policy, validasi
internal/detect/     mesin teknik: boolean, error, union, stacked, time, inline
internal/enum/       enumerasi dan heuristik dump
internal/payload/    penyusunan payload, encoding, wrapper tamper
internal/httpx/      klien HTTP, proxy, cookie, hook
internal/osx/        eksekusi perintah (dikendalikan ketat, selalu dibersihkan)
internal/sqlo/       aksi tingkat statement (--sql-query, metadata, dump)
internal/shell/      kanal statement yang dipakai semua modul di atas
internal/scan/       pipeline yang menyambungkan semuanya
internal/testserver/ aplikasi rentan untuk integration test
kernel/              Rust: tamper, blind inference, fingerprint WAF, front-end SQL
scripts/             generator dan pemeriksaan CI
```

Baca `ARCHITECTURE.md` sebelum menyentuh `detect`/`shell`; lapisan-lapisannya
disengaja dan test-nya mengasumsikan hal itu.

---

## 4. Menambah flag (janji paritas)

`PARITY.md` mengklaim setiap parameter sqlmap diterima **dan tersambung**. Klaim
itu hanya berarti kalau dihasilkan secara mekanis, jadi tabelnya digenerate,
bukan ditulis tangan.

1. Regenerate tabel dari upstream:
   ```bash
   python3 scripts/gen-flags.py /path/to/sqlmap-xbibz
   ```
2. Beri perilaku nyata. Menambah entri di `flags_gen.go` lalu menandainya `done`
   tanpa jalur kode yang mengeksekusinya tidak akan diterima — ini satu aturan
   yang kami tegakkan ketat, karena aturan inilah yang menjaga klaim tetap jujur.
3. Sambungkan (biasanya `internal/cli/options.go` plus paket pemilik perilakunya),
   dan panggil dari `internal/scan/runner.go` atau `cmd/xqlmap/main.go` kalau itu
   aksi tingkat atas.
4. Tambahkan test yang gagal kalau perilakunya hilang.
5. `python3 scripts/gen-parity-doc.py` — status tidak boleh mundur.

Ejaan itu penting: `--gpage`, `--har`, `--hex`, `--force-ssl` adalah ejaan
upstream dan harus diterima persis seperti didokumentasikan. Alias ada di
`internal/cli/options.go`.

---

## 5. Standar kode

- **Komentar menjelaskan "kenapa", bukan "apa".** Komentar yang mengulang kode
  hanya menambah derau; komentar yang mencatat trade-off atau alasan sebuah guard
  itulah yang dicari.
- **Gagal dengan suara keras.** Flag yang diterima lalu diabaikan diam-diam lebih
  buruk daripada flag yang error. Kembalikan error yang menyebut nama flag-nya.
- **Tidak ada dependensi baru tanpa alasan di deskripsi PR.** Kami mengirim satu
  binary statis dan rantai pasok kecil, itu keputusan sadar.
- **Test bagian dari perubahan.** Perilaku tanpa test adalah perilaku yang akan
  rusak lagi.
- **String error** huruf kecil, tanpa titik di akhir, diawali nama flag atau paket
  (`"--tmp-dir: ..."`).
- **Kode keluar itu API.** `0` bersih, `1` ada temuan, `2` salah pakai, `3` gagal
  runtime. Jangan pernah dialihfungsikan.

### Pesan commit

Imperatif, berlingkup:

```
detect: lewati probe UNION kalau mesin error sudah mengonfirmasi
cli: terima ejaan --gpage yang didokumentasikan
kernel: batasi sleep ekstraktor blind sesuai sisa waktu
```

Satu perubahan logis per commit. Kalau PR-mu mengubah perilaku, tulis di deskripsi
apa yang akan dilihat pengguna.

---

## 6. Pull request

Sebelum membuka PR:

- [ ] `gofmt`, `go vet`, `gocheck`, `cargo fmt`, `cargo clippy -D warnings` bersih
- [ ] `go test ./...` dan `go test -tags integration ./internal/scan/` lolos
- [ ] perilaku baru punya test yang akan gagal tanpa perubahan itu
- [ ] kalau menyentuh flag: `PARITY.md` sudah digenerate dan tidak ada status turun
- [ ] judul PR menyebut apa yang berubah; deskripsi menyebut alasannya

Template PR meminta daftar yang sama dalam tiga bahasa — isi dengan bahasa yang
kamu nyaman. Review tersedia dalam bahasa Inggris, Indonesia, dan Mandarin.

**Janji review.** Ini proyek kecil. Perkirakan respons manusia pertama dalam
sekitar 72 jam. Kalau PR-mu diam lebih dari seminggu padahal CI hijau dan belum
ada review, komentari `@XbibzOfficial777` — itu menyapa, bukan tidak sopan.

### Yang membuat PR mudah di-merge

- Kecil dan fokus.
- Langkah reproduksi untuk bug, atau test yang gagal di dalam diff.
- Tanpa perubahan format yang tidak berhubungan di file yang tidak perlu disentuh.
- CI hijau sebelum meminta review.

---

## 7. Bug yang termasuk kerentanan keamanan

Jangan buka issue publik untuk hal ini. Ikuti `SECURITY.md` dan lapor secara
privat. Termasuk: cara membuat alat mengirim trafik ke host yang bukan tujuannya,
injeksi request lewat nilai flag, dan apa pun yang bisa membocorkan data sesi satu
pengguna ke proses lain.

Bug biasa — crash, hasil salah, flag tidak bekerja — tempatnya di pelacak publik.

---

## 8. Kebijakan terjemahan

README, CONTRIBUTING, CODE_OF_CONDUCT, formulir issue, dan template PR tersedia
dalam **Inggris (kanonik), Bahasa Indonesia, dan 中文**. Kalau berbeda, versi
Inggris yang benar; perbaiki terjemahannya, kecuali justru versi Inggris yang
salah. Terjemahan mesin boleh dipakai sebagai titik awal, tapi dokumen terjemahan
punya standar sama dengan kode: kalau salah, itu bug.

---

## 9. Apresiasi

Setiap orang yang PR-nya di-merge akan dikreditkan di catatan rilis versi itu.
Tidak ada CLA. Dengan berkontribusi kamu setuju karyamu berlisensi GPL-2.0, sama
dengan lisensi proyek ini.

Terima kasih — sungguh. Setiap test, setiap terjemahan, dan setiap laporan bug
yang bisa direproduksi membuat alat ini layak dipakai.
