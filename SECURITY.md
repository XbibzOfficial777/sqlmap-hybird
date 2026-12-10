# Security policy

<p align="center">
  <a href="SECURITY.md">English</a> ·
  <a href="docs/i18n/SECURITY.id.md">Bahasa Indonesia</a> ·
  <a href="docs/i18n/SECURITY.zh.md">中文</a>
</p>

## What belongs here

xqlmap is a security tool, so "a vulnerability in xqlmap" has two meanings and they
are handled differently.

**Report privately if** the problem is in *this* project:

- the tool sends traffic to a host it was not pointed at (SSRF through a flag,
  redirect handling, a proxy bypass that should not happen);
- a flag value or a target response can inject a request header or a shell command
  into the local process;
- session data from one run leaks into another, or a session file is written world
  readable when it contains credentials;
- the command-execution path leaves a UDF, a web shell or a config change behind
  after an interrupt;
- a dependency or a release artifact can be tampered with.

**Report publicly (normal issue) if** the tool fails to detect an injection that
sqlmap finds, produces a wrong dump, crashes, or a flag does not work. Those are
bugs, and public reporting makes them fixable by more people.

**Do not report at all** if what you found is a vulnerability in a *third-party*
site. That is not our bug and we cannot act on it — see the scope rules in
`CODE_OF_CONDUCT.md`.

## How to report

Use GitHub's private vulnerability reporting:
**Security → Advisories → Report a vulnerability** on
`XbibzOfficial777/sqlmap-hybird`. If that is unavailable, email the address on the
GitHub profile of [@XbibzOfficial777](https://github.com/XbibzOfficial777) with
`SECURITY` in the subject.

Please include:

- version (`xqlmap --version`) and platform;
- the exact command line, with any secret redacted;
- what you expected and what happened;
- a minimal reproducer if you have one (the test server in `internal/testserver/`
  is a good place to build one).

**Do not** open a public issue, a public PR that demonstrates the bug, or a
discussion thread with reproduction steps before an advisory exists.

## What to expect

| Stage | Target |
| --- | --- |
| Acknowledgement | within 72 hours |
| First assessment (is it ours, how bad) | within 7 days |
| Fix or mitigation plan | within 30 days for high severity |
| Credit in the advisory | on request, with the name you choose |

This is a small project with one maintainer. The targets above are commitments, not
guesses; if a target will be missed you will be told before it passes.

Please give a reasonable window before public disclosure — 90 days is the default,
shorter if a fix ships sooner. If the issue is being actively exploited, say so and
the timeline moves up.

## Supported versions

The latest release and the `main` branch receive security fixes. Older releases get
a note in the advisory telling you to upgrade; they do not get backports.

## Safe harbour

Testing *xqlmap itself* against your own installation, or against the bundled test
server, is expected and will never be treated as an attack. Report it and you will
be thanked. Good-faith research on this repository — even if it finds something
embarrassing — will not lead to legal action from this project.
