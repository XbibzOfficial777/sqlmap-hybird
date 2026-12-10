# Getting help · Bantuan · 获取帮助

| I need… · Saya butuh… · 我需要… | Go here · Ke sini · 去这里 |
| --- | --- |
| To report a bug · Melaporkan bug · 报告缺陷 | [Bug report](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=bug_report.yml) |
| A feature · Fitur baru · 新功能 | [Feature request](https://github.com/XbibzOfficial777/sqlmap-hybird/issues/new?template=feature_request.yml) |
| To ask how something works · Tanya cara kerja · 询问怎么用 | [Discussions → Q&A](https://github.com/XbibzOfficial777/sqlmap-hybird/discussions) |
| To report a vulnerability in this tool · Lapor kerentanan alat ini · 报告本工具漏洞 | [Private advisory](https://github.com/XbibzOfficial777/sqlmap-hybird/security/advisories/new) |
| To contribute · Ikut berkontribusi · 想贡献代码 | [CONTRIBUTING.md](CONTRIBUTING.md) |

**Answer in English, Bahasa Indonesia or 中文.** All three are read; reply in the
same language you asked in. / **Jawaban tersedia dalam tiga bahasa.** Balasan
mengikuti bahasa pertanyaanmu. / **三种语言都可以。** 会用你提问的语言回复。

## Before asking

```bash
xqlmap --version
xqlmap --selftest        # is the kernel linked and working?
xqlmap --doctor          # environment, permissions, network
xqlmap --list-flags | head -40
```

Most "it does not detect my target" reports are one of: the parameter is not in
the tested set (raise `--level`/`--risk`), the target needs a cookie or header the
run did not send, or the run is on `-tags nocgo` without the kernel.

## Response expectation

This is a small project: expect a first human reply within about 72 hours. A
reproducible report with a command line and a version string is answered fastest.
