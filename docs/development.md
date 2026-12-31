# How IT-Kajigger is developed

AI writes most of the code in this project, and one maintainer directs it. This page says what checks that code, what a
person decides, and what is still missing.

## What checks every change

Before a change becomes a pull request, AI reviews it again for mistakes and security problems. GitHub then refuses
the change to `main` until the first four checks below have passed on it. That holds for everyone, the maintainer
included, so changes go through pull requests.

| Check | When | What |
|---|---|---|
| Server tests | Every change | Every Go test, against a real PostgreSQL database |
| Web tests | Every change | Types, tests, and a production build |
| Agent tests | Every change | Every Rust test that needs no lab, on Windows |
| Dependency scan | Every change, and weekly | Known vulnerabilities in the Go, npm, and Rust libraries |
| Code scanning | Every change, and weekly | CodeQL. Its alerts do not block a merge |
| Fuzzing | Every night | Malformed input for the server's parsers |
| OpenSSF Scorecard | Weekly | How the repository itself is protected |

The results are public, on the repository's Actions page. Commits have been signed since December 18, 2026.

New features and changed behavior come with tests in the same pull request, and a bug fix comes with a test that fails
without it. [CONTRIBUTING.md](../CONTRIBUTING.md) lists everything a change needs.

## What a person decides

- What gets built, and how. Larger features start as a written plan, and the maintainer approves it before the code
  is written. Several of these plans are in [docs/plans](plans).
- Every merge into `main`.
- Every release. GitHub builds it, and the maintainer signs it on their own computer with a key GitHub never holds.
  Servers install nothing without that signature ([self-update.md](self-update.md)).

## What this does not cover yet

- **No second person reviews the code.** Two reviews of the whole code, on December 18 and 22, 2026, were done by AI.
- **No independent security assessment** has been done.
- **Some features are released before they have run on a real Windows device.** The release notes say which.

[threat-model.md](threat-model.md) says what an attacker could do, and [verify-a-release.md](verify-a-release.md) how
to check that a release was built from this source.
