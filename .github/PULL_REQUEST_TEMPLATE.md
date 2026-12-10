<!--
  Thanks for the PR. Fill in whichever language you are comfortable with —
  English, Bahasa Indonesia or 中文. You do not need to fill all three.
  Terima kasih. Isi dengan bahasa yang paling nyaman — Inggris, Indonesia atau
  中文. Tidak perlu mengisi ketiganya.
  感谢提交 PR。用你最顺手的语言填写即可 —— English、Bahasa Indonesia 或 中文，不必都填。
-->

## What this changes · Apa yang berubah · 这个 PR 改了什么

<!-- One or two sentences. A user should be able to tell what is different. -->
<!-- Satu dua kalimat. Pengguna harus bisa tahu apa yang berbeda. -->
<!-- 一两句话，让用户能看出有什么不同。 -->

## Why · Kenapa · 为什么

<!-- The bug, the gap, or the parity entry this closes. Link the issue. -->
<!-- Bug, celah, atau entri paritas yang ditutup. Tautkan issue-nya. -->
<!-- 对应的问题、缺口或对等性条目，请附上 issue 链接。 -->

Fixes #

## Type of change · Jenis perubahan · 改动类型

- [ ] Bug fix · Perbaikan bug · 修复缺陷
- [ ] New feature · Fitur baru · 新功能
- [ ] Flag wired for parity · Flag disambungkan untuk paritas · 为对等性接通旗标
- [ ] Performance · Performa · 性能
- [ ] Documentation / translation · Dokumentasi / terjemahan · 文档 / 翻译
- [ ] Refactor (no behaviour change) · Refactor (tanpa ubah perilaku) · 重构（无行为变化）

## How it was tested · Cara diuji · 测试方式

<!-- Commands you ran and what they printed. A failing test in the diff beats prose. -->
<!-- Perintah yang dijalankan dan keluarannya. Test yang gagal di diff lebih baik daripada prosa. -->
<!-- 跑过的命令与输出。diff 里有一个会失败的测试，比文字描述更有说服力。 -->

```console
$ go test ./...
$ go test -tags integration ./internal/scan/ -timeout 10m
```

## Checklist · Daftar periksa · 检查清单

- [ ] `gofmt`, `go vet`, `go run ./scripts/gocheck` clean · bersih · 干净
- [ ] `cargo fmt --check`, `cargo clippy -- -D warnings` clean · bersih · 干净
- [ ] `go test ./...` passes · lolos · 通过
- [ ] New behaviour has a test that would fail without this change · Perilaku baru punya test yang akan gagal tanpanya · 新行为有测试，去掉改动即失败
- [ ] If a flag changed: `python3 scripts/gen-parity-doc.py` run, no state downgraded · Kalau flag berubah: generator dijalankan, status tidak mundur · 若改动旗标：已重新生成，状态未倒退
- [ ] No new dependency, or the reason is stated above · Tidak ada dependensi baru, atau alasannya ditulis di atas · 无新依赖，或已说明理由
- [ ] Scope honoured: this only helps test systems the operator owns or is authorised to test · Lingkup dipatuhi: hanya membantu menguji sistem yang sah · 范围合规：仅用于合法授权测试

## Breaking change? · Perubahan yang memutus kompatibilitas? · 是否有破坏性改动？

<!-- Does an existing command line, exit code, output format or config change behaviour? -->
<!-- Apakah baris perintah, kode keluar, format keluaran, atau config yang sudah ada berubah perilaku? -->
<!-- 现有命令行、退出码、输出格式或配置的行为会变吗？ -->

- [ ] No · Tidak · 否
- [ ] Yes — described below · Ya — dijelaskan di bawah · 是 —— 见下方说明
