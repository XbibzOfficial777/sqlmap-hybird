# Kebijakan keamanan

<p align="center">
  <a href="../../SECURITY.md">English</a> ·
  <a href="SECURITY.id.md">Bahasa Indonesia</a> ·
  <a href="SECURITY.zh.md">中文</a>
</p>

## Apa yang termasuk di sini

xqlmap adalah alat keamanan, jadi "kerentanan di xqlmap" punya dua arti dan
penanganannya berbeda.

**Laporkan secara privat jika** masalahnya ada di proyek *ini*:

- alat mengirim trafik ke host yang bukan tujuannya (SSRF lewat flag, penanganan
  redirect, bypass proxy yang seharusnya tidak terjadi);
- nilai flag atau respons target bisa menyuntikkan header request atau perintah
  shell ke proses lokal;
- data sesi satu proses bocor ke proses lain, atau berkas sesi ditulis dengan izin
  yang membuatnya terbaca semua orang padahal berisi kredensial;
- jalur eksekusi perintah meninggalkan UDF, web shell, atau perubahan konfigurasi
  setelah proses diinterupsi;
- dependensi atau artefak rilis bisa dimanipulasi.

**Laporkan secara publik (issue biasa) jika** alat gagal mendeteksi injeksi yang
ditemukan sqlmap, menghasilkan dump yang salah, crash, atau sebuah flag tidak
bekerja. Itu bug, dan pelaporan publik membuatnya bisa diperbaiki lebih banyak orang.

**Jangan laporkan sama sekali jika** yang kamu temukan adalah kerentanan di situs
*pihak ketiga*. Itu bukan bug kami dan kami tidak bisa bertindak — lihat aturan
lingkup di `CODE_OF_CONDUCT.md`.

## Cara melapor

Gunakan pelaporan kerentanan privat GitHub:
**Security → Advisories → Report a vulnerability** pada
`XbibzOfficial777/sqlmap-hybird`. Kalau tidak tersedia, email alamat pada profil
GitHub [@XbibzOfficial777](https://github.com/XbibzOfficial777) dengan subjek
`SECURITY`.

Sertakan:

- versi (`xqlmap --version`) dan platform;
- baris perintah persis, dengan rahasia disunting;
- apa yang kamu harapkan dan apa yang terjadi;
- reproducer minimal kalau ada (test server di `internal/testserver/` tempat yang
  bagus untuk membuatnya).

**Jangan** membuka issue publik, PR publik yang mendemonstrasikan bug, atau thread
diskusi berisi langkah reproduksi sebelum advisory terbit.

## Yang bisa kamu harapkan

| Tahap | Target |
| --- | --- |
| Konfirmasi diterima | dalam 72 jam |
| Penilaian awal (ini bug kita atau bukan, seberapa parah) | dalam 7 hari |
| Rencana perbaikan atau mitigasi | dalam 30 hari untuk tingkat berat |
| Kredit di advisory | atas permintaan, dengan nama pilihanmu |

Ini proyek kecil dengan satu pengelola. Target di atas adalah komitmen, bukan
perkiraan; kalau akan terlewat, kamu diberi tahu sebelum waktunya lewat.

Beri waktu yang wajar sebelum pengungkapan publik — default 90 hari, lebih singkat
kalau perbaikan terbit lebih cepat. Kalau isu ini sedang dieksploitasi aktif,
katakan, dan tenggatnya dimajukan.

## Versi yang didukung

Rilis terbaru dan branch `main` menerima perbaikan keamanan. Rilis lama hanya
mendapat catatan di advisory untuk melakukan upgrade; tidak ada backport.

## Safe harbour

Menguji *xqlmap itu sendiri* pada instalasimu, atau pada test server bawaan, adalah
hal yang wajar dan tidak akan pernah dianggap serangan. Laporkan dan kamu akan
diberi terima kasih. Riset niat baik pada repositori ini — bahkan yang menemukan
hal memalukan — tidak akan berujung pada tindakan hukum dari proyek ini.
