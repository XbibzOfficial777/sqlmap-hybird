# Code of Conduct

<p align="center">
  <a href="CODE_OF_CONDUCT.md">English</a> ·
  <a href="docs/i18n/CODE_OF_CONDUCT.id.md">Bahasa Indonesia</a> ·
  <a href="docs/i18n/CODE_OF_CONDUCT.zh.md">中文</a>
</p>

## Our commitment

This project is a place to do careful security engineering in public. Everyone is
welcome to participate regardless of experience level, language, nationality,
gender identity, disability, appearance, or religion. I want the bar for joining
to be "you are curious about how SQL injection actually works", nothing else.

The project ships an offensive tool, so the culture has to be the opposite of
edgy: precise about scope, honest about limits, and generous with people who are
still learning.

## Expected behaviour

- **Argue about the code, never the person.** "This breaks bounded extraction
  because the timeout is not propagated" is a review. "You clearly have no idea
  what you are doing" is not.
- **Assume good faith until there is evidence otherwise.** A wrong PR is a
  contribution of effort, not an attack.
- **Be explicit about scope and ethics.** Remind people that a test target must be
  something they own or are authorised to test. Do not sneer at people who ask
  this question — it is the right question.
- **Say when you do not know.** "I have not tested this on MSSQL" is more useful
  than a confident guess.
- **Fail respectfully in review.** Reviewers explain the why; authors do not take
  a "request changes" personally.
- **Report real vulnerabilities privately**, per `SECURITY.md`, and never post a
  live injection point belonging to someone else — including proof-of-concept
  output against a third-party host.

## Unacceptable behaviour

- Harassment, insults, sexualised language or advances, and personal or political
  attacks.
- Discriminating on any protected characteristic.
- Posting someone's private information without permission.
- **Encouraging or facilitating attacks on systems the operator does not own or
  have written authorisation to test.** Requests for "how do I hit this random
  site" will be closed and, if repeated, blocked.
- Dismissing a report because the reporter's English, Indonesian or Chinese is
  not fluent.
- Sustained disruption: reopening settled decisions, derailing threads, or
  repeatedly ignoring the template.

## Scope

This applies in the repository — issues, pull requests, discussions, commit
messages, code comments — and anywhere someone is representing the project in
public.

## How to report a problem

Email the maintainer at the address on the GitHub profile of
[@XbibzOfficial777](https://github.com/XbibzOfficial777), or use GitHub's
**Report content** action on the offending comment. Private reports are read within
about 72 hours.

Include what happened, where, and (if you are willing) how you would like it
handled. You do not have to include your identity, and you will not be asked to
justify being uncomfortable.

## What happens next

1. The report is read and acknowledged.
2. The maintainer decides whether a warning, comment removal, temporary block or
   permanent ban is proportionate. Repeated or severe cases skip straight to a ban.
3. The reporter is told the outcome. The person reported is told what behaviour was
   a problem and why, unless doing so would expose the reporter.
4. Decisions are recorded in the moderation log kept in the private maintainer
   notes, so future moderators are not starting from zero.

There is no appeals committee — this is a small project — but a request to
reconsider, made once and calmly, will be read by the same maintainer.

## Attribution

This Code of Conduct is adapted from the spirit of the
[Contributor Covenant](https://www.contributor-covenant.org), rewritten to fit a
security tooling project where scope and authorisation are part of the culture
rather than a footnote.
