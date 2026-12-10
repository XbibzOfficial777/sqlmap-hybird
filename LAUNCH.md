# Launch playbook · Rencana peluncuran · 发布计划

<p align="center">
  <a href="LAUNCH.md">English</a> ·
  <a href="#bahasa-indonesia">Bahasa Indonesia</a> ·
  <a href="#中文">中文</a>
</p>

## English

### What this file is, and what it is not

This is the operating plan for getting xqlmap in front of the people who would
actually use it, in the 72 hours after a release. It contains ready-to-paste text,
a checklist, and the assets to prepare.

It is **not** a promise that the repository will be "popular". Nobody can promise
that, and the things that fake it — purchased stars, bot upvotes, vote-swapping
rings — get repos flagged, hidden from search, or banned. They also destroy the
one asset that makes a security tool trustworthy: that its numbers mean something.

What *is* in our control: the repository is easy to evaluate in 60 seconds, the
first thing a visitor sees is honest and specific, and the launch reaches the
places where people are actually looking for this.

### The 60-second test

A visitor decides in a minute. They should be able to answer all four without
scrolling twice:

1. **What is it?** "A SQL injection engine in Rust + Go, sqlmap-compatible." (README line 3.)
2. **Is it real?** CI badge green, a release that downloads, `PARITY.md` with a
   generated table, `ARCHITECTURE.md`. (All present.)
3. **Can I try it in one command?** `curl -fsSL .../install.sh | sh` and a quick start
   with a local test server. (Present.)
4. **Can I talk to someone?** Issues in three languages, Discussions on, a security
   policy, a named maintainer. (Present.)

If any of those four is missing, fix that before spending a minute on promotion.

### The 72-hour plan

**T−24h — prepare (do not announce yet)**

- [x] Cut a release. A repo with no release reads as "unfinished".
      **Done: v3.2.0** — 7 assets, kernel-linked for Linux (amd64/arm64) and
      portable for macOS/Windows. Verified with `curl … | bash` on a clean `HOME`.
- [ ] Run `./scripts/local-demo.sh` (or the quick start against `internal/testserver`)
      and record a 20–40 second terminal GIF: `--dbs` → `--dump`. Humans watch
      motion, not paragraphs.
- [ ] Upload the social preview image (`assets/social-preview.png`, 1280×640) in
      **Settings → General → Social preview**. There is no GitHub API for this, so
      it is a manual step. Without it, every share of the link shows the upstream
      sqlmap logo, which is someone else's brand on your release.
- [ ] Confirm the four quick-start commands actually work on a clean machine
      (Linux and macOS). A launch that dies on a broken install line is worse than
      no launch.
- [ ] Pin one issue: "Good first issues" with 3–5 small, real tasks
      (`good first issue` + `help wanted` labels already exist).

**Day 1 — the technical audience**

- [ ] **Show HN** post (draft below), 08:00–10:00 UTC on a weekday. Be in the
      thread for the first four hours: answer every technical question with detail,
      concede the weak points immediately. HN punishes defensiveness, not honesty.
- [ ] **r/netsec** — read their rules first, they are strict; a tool post must be
      framed as a release, not a tutorial.
- [ ] **r/HowToHack / r/websecurity** — the same text, different framing.
- [ ] Post the demo GIF with a link in the thread, not as a bare link.

**Day 2 — the practitioners**

- [ ] dev.to / Hashnode write-up: *"What it takes to reach sqlmap parity in
      Rust + Go"* — the `PARITY.md` table is the hook. This is the post that gets
      linked by other people later.
- [ ] Indonesian communities (see the ID section) and Chinese communities (see the
      zh section). Native-language posts, not translated marketing.
- [ ] Reply to every issue opened in the first 48 hours within hours, not days.

**Day 3 — the long tail**

- [ ] Cross-post the write-up to Lobsters (if invited), r/rust, r/golang —
      framed as "what 10k lines of Rust kernel + Go orchestrator looks like",
      because those audiences care about the engineering, not the injection.
- [ ] Add the release to relevant awesome-lists via PR (never spam a list, one
      good fit each).
- [ ] Thank everyone who filed anything, by name, in the release notes.

### Draft: Show HN

```
Show HN: xqlmap – sqlmap rewritten as a Rust kernel + Go orchestrator

I use sqlmap a lot and got tired of the interpreter in the loop, so I rebuilt it:
Go for the CLI, HTTP pool, spider and reporting, and a Rust staticlib linked
through cgo for the hot paths (tamper, blind inference, WAF fingerprinting, the
SQL front-end). One static binary, no subprocess, no IPC.

The part I actually care about is PARITY.md: it lists every sqlmap parameter with
its state, and it is generated from the flag table by scripts/gen-parity-doc.py,
so it cannot quietly drift from the code. "Wired" means there is a code path that
executes it and a test that fails if the behaviour disappears. 248 of 248 are
wired today; if you find one that is accepted and does nothing, that is a bug and
I want the issue.

Try it in one command against the bundled vulnerable server:

    curl -fsSL https://raw.githubusercontent.com/XbibzOfficial777/sqlmap-hybird/main/install.sh | sh
    xqlmap --version && xqlmap --selftest

Repo: https://github.com/XbibzOfficial777/sqlmap-hybird

Honest limits: the kernel needs a C toolchain for cgo (there is a `-tags nocgo`
build, detection is weaker there); the Windows cgo build is not in this release;
tamper scripts are imported from sqlmap's Python AST-lite, not run as Python.

Authorised testing only — every example in the README targets a local test server.
```

### Draft: dev.to / blog title options

- *Reaching sqlmap parity with a Rust + Go rewrite — and making the claim auditable*
- *Why I generate my own parity documentation instead of writing it*
- *A kernel with no IPC: linking Rust into Go with cgo on a static binary*

### Draft: X / Twitter thread opener

```
sqlmap, rebuilt: Go orchestrator + Rust kernel linked as a staticlib, no
subprocess. One binary.

The interesting part isn't the port. It's PARITY.md: every sqlmap flag, its state,
generated from the flag table so the docs can't lie. 248/248 wired.

https://github.com/XbibzOfficial777/sqlmap-hybird
```

### What not to do

- Do not buy or trade stars. It is detectable, it is against GitHub's terms, and
  it poisons the only metric people trust.
- Do not post the same text to six subreddits in ten minutes. Read each community's
  rules; some ban tool promotion outright.
- Do not claim capabilities you have not run. One overclaim in a launch thread
  costs more credibility than ten accurate limitations.
- Do not ask for stars. Ask for a reproduction, a bug report, or a review — that is
  what turns a visitor into a contributor.

### Honest expectations

A well-prepared launch of a narrow, technical tool realistically produces: a few
hundred to a few thousand views, tens of stars, and — if the parity table lands
with the right audience — a handful of genuinely useful issues. That is success.
Viral growth for a tool in this category is rare and usually not what you want:
it brings attention from people who will never run the binary.

The durable growth path for a tool like this is the one nobody posts about:
keep CI green, answer issues fast, keep `PARITY.md` honest, and let every release
be a slightly better reason to star.

---

## Bahasa Indonesia

### Apa isi berkas ini, dan apa yang bukan

Ini rencana operasional untuk menempatkan xqlmap di depan orang yang benar-benar
akan memakainya, dalam 72 jam setelah rilis. Isinya teks siap tempel, daftar
periksa, dan aset yang perlu disiapkan.

Ini **bukan** janji bahwa repositori akan "populer". Tidak ada yang bisa menjanjikan
itu, dan cara-cara yang memalsukannya — bintang berbayar, upvote bot, lingkar tukar
vote — membuat repo ditandai, disembunyikan dari pencarian, atau diblokir. Semua itu
juga menghancurkan satu aset yang membuat alat keamanan layak dipercaya: angkanya
punya arti.

Yang **bisa** dikendalikan: repo mudah dinilai dalam 60 detik, hal pertama yang
dilihat pengunjung jujur dan spesifik, dan peluncuran menyentuh tempat orang memang
mencari alat seperti ini.

### Uji 60 detik

Pengunjung memutuskan dalam satu menit. Mereka harus bisa menjawab empat hal ini
tanpa menggulir dua kali:

1. **Ini apa?** "Mesin SQL injection dengan Rust + Go, kompatibel sqlmap."
2. **Ini nyata?** Badge CI hijau, ada rilis yang bisa diunduh, `PARITY.md` yang
   digenerate, dan `ARCHITECTURE.md`.
3. **Bisa dicoba dengan satu perintah?** `install.sh` plus quick start ke test server
   lokal.
4. **Bisa bicara dengan manusia?** Issue tiga bahasa, Discussions aktif, security
   policy, dan nama pengelola yang jelas.

Kalau salah satu belum ada, perbaiki itu dulu sebelum menghabiskan satu menit untuk
promosi.

### Rencana 72 jam

**T−24 jam — persiapan (belum diumumkan)**

- [ ] Terbitkan rilis. Repo tanpa rilis terbaca sebagai "belum selesai".
- [ ] Rekam GIF terminal 20–40 detik: `--dbs` → `--dump` ke test server bawaan.
- [ ] Unggah gambar pratinjau sosial (`assets/social-preview.png`, 1280×640) di
      **Settings → General → Social preview**.
- [ ] Pastikan perintah quick start benar-benar jalan di mesin bersih (Linux + macOS).
- [ ] Pin satu issue "Good first issues" berisi 3–5 tugas kecil yang nyata.

**Hari 1 — audiens teknis**

- [ ] **Show HN** (draf di atas), pukul 08.00–10.00 UTC hari kerja. Hadir di thread
      empat jam pertama: jawab detail, akui kelemahan tanpa membela diri.
- [ ] **r/netsec** — baca aturannya dulu, ketat; bingkai sebagai rilis, bukan tutorial.
- [ ] **r/HowToHack / r/websecurity** — teks sama, penekanan berbeda.
- [ ] Sertakan GIF demo di dalam thread, jangan hanya tautan telanjang.

**Hari 2 — praktisi**

- [ ] Tulisan dev.to / Hashnode: *"Apa yang dibutuhkan untuk mencapai paritas sqlmap
      dengan Rust + Go"* — tabel `PARITY.md` adalah pancingannya.
- [ ] Komunitas Indonesia: posting berbahasa Indonesia di grup/forum keamanan yang
      relevan (Telegram/Discord komunitas pentest ID, forum diskusi lokal). Bahasa
      Indonesia, bukan terjemahan kaku.
- [ ] Balas setiap issue dalam hitungan jam, bukan hari.

**Hari 3 — ekor panjang**

- [ ] Cross-post ke r/rust dan r/golang dengan sudut "begini bentuk kernel Rust +
      orkestrator Go", karena audiensnya peduli rekayasa, bukan injeksi.
- [ ] Ajukan ke awesome-list yang relevan lewat PR (satu yang pas, jangan spam).
- [ ] Sebut nama setiap orang yang melapor di catatan rilis.

### Yang jangan dilakukan

- Jangan beli atau tukar bintang. Itu melanggar ketentuan GitHub dan merusak satu-
  satunya metrik yang dipercaya orang.
- Jangan tempel teks sama ke enam subreddit dalam sepuluh menit.
- Jangan klaim kemampuan yang belum dijalankan.
- Jangan minta bintang. Minta reproduksi bug, laporan, atau review — itu yang
  mengubah pengunjung menjadi kontributor.

### Ekspektasi jujur

Peluncuran yang rapi untuk alat teknis yang sempit realistis menghasilkan: beberapa
ratus sampai beberapa ribu tayangan, puluhan bintang, dan — kalau tabel paritas
sampai ke audiens yang tepat — beberapa issue yang benar-benar berguna. Itu sudah
sukses. Pertumbuhan viral di kategori ini jarang terjadi dan biasanya bukan yang
diinginkan.

Jalur pertumbuhan yang bertahan adalah yang tidak pernah ditulis orang: CI tetap
hijau, issue dijawab cepat, `PARITY.md` tetap jujur, dan setiap rilis menjadi alasan
yang sedikit lebih baik untuk memberi bintang.

---

## 中文

### 这份文件是什么，不是什么

这是在发布后 72 小时内，把 xqlmap 送到真正会用的人面前的行动方案。包含可直接粘贴
的文案、检查清单和需要准备的素材。

它**不是**「仓库一定会火」的承诺。没有人能承诺这件事，而伪造它的手段 —— 购买星标、
机器人点赞、互投群 —— 会让仓库被标记、从搜索中隐藏甚至封禁，也会摧毁安全工具唯一
可信的资产：数字有意义。

我们能控制的是：仓库能在 60 秒内被评估清楚，访客第一眼看到的内容诚实且具体，发布
触达了真正在找这类工具的地方。

### 60 秒测试

访客一分钟内就会决定。不用滚动两屏就该能回答四件事：

1. **这是什么？**「Rust + Go 写的 SQL 注入引擎，兼容 sqlmap。」
2. **是真的吗？** CI 徽章绿色、能下载的 release、生成的 `PARITY.md`、`ARCHITECTURE.md`。
3. **一条命令能试吗？** `install.sh` 加上对本地测试服务器的快速开始。
4. **能找到人说话吗？** 三语 issue、Discussions、安全政策、明确的维护者。

四项缺一，先补齐再花一分钟做推广。

### 72 小时计划

**T−24 小时 —— 准备（先不要公布）**

- [ ] 打一个 release。没有 release 的仓库看起来像「没做完」。
- [ ] 录一段 20–40 秒的终端 GIF：对内置测试服务器跑 `--dbs` → `--dump`。
- [ ] 在 **Settings → General → Social preview** 上传社交预览图
      （`assets/social-preview.png`，1280×640）。不传的话，每次分享都是灰框。
- [ ] 在干净的机器上验证快速开始命令（Linux 与 macOS）。
- [ ] 置顶一个「Good first issues」，放 3–5 个真实的小任务。

**第 1 天 —— 技术受众**

- [ ] **Show HN**（草稿见英文部分），工作日 08:00–10:00 UTC。前四小时守在帖子里：
      细节回答，弱点直接承认。HN 惩罚的是辩解，不是诚实。
- [ ] **r/netsec** —— 先读版规（很严），以「发布」而非「教程」的口吻。
- [ ] **r/HowToHack / r/websecurity** —— 同样内容，不同侧重。
- [ ] GIF 放进帖子里，不要只丢链接。

**第 2 天 —— 实践者**

- [ ] dev.to / Hashnode 长文：《用 Rust + Go 达到 sqlmap 对等性需要做什么》，
      钩子是 `PARITY.md` 表格。这是以后会被别人引用的那篇。
- [ ] 中文社区：在相关安全/开发社区用中文发布，不要用机器翻译的营销腔。
- [ ] 每个 issue 都按小时回，不是按天回。

**第 3 天 —— 长尾**

- [ ] 以「Rust 内核 + Go 编排层长什么样」的角度转到 r/rust、r/golang。
- [ ] 通过 PR 提交到合适的 awesome-list（只挑契合的，不要刷）。
- [ ] 在发布说明里点名感谢每一位反馈者。

### 不要做的事

- 不要买或换星标。违反 GitHub 条款，也会污染唯一被信任的指标。
- 不要在十分钟内把同样文字发到六个 subreddit。
- 不要宣称没实际跑过的能力。发布帖里一次夸大，代价比十次诚实说明局限更大。
- 不要「求星」。要一个复现、一个 bug 报告、一次 review —— 那才是把访客变成贡献者
  的东西。

### 诚实的预期

一个准备充分、面向窄众技术工具的发布，现实的结果是：几百到几千次浏览、几十个星标，
如果对等性表格打动了正确的受众，还会得到几个真正有用的 issue。这就是成功。这个品类
出现病毒式增长很罕见，而且通常也不是你想要的。

长期的增长路径是没人发帖宣传的那条：CI 一直绿、issue 回得快、`PARITY.md` 保持诚实，
让每一次发布都成为「值得给星」的更好的理由。
