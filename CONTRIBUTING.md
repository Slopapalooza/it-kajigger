# Contributing to IT-Kajigger

Bug reports, ideas, and pull requests are welcome, in English, on GitHub.

**Found a security problem?** Don't open an issue. [SECURITY.md](SECURITY.md) says how to report it privately.

## Report a bug

1. Check that it still happens in the [latest release](https://github.com/Slopapalooza/it-kajigger/releases/latest).
   Only that one gets fixes.
2. Search the [issues](https://github.com/Slopapalooza/it-kajigger/issues?q=is%3Aissue), closed ones included. If
   yours is there, add what you know to it.
3. Otherwise [open an issue](https://github.com/Slopapalooza/it-kajigger/issues/new) with:
   - what you did, what you expected, and what happened instead;
   - the server's version (**Administration > Server updates**), and for a problem on a device, its agent version and
     its version of Windows;
   - the exact error message, and the server's log from that moment (`docker compose logs kajigger` in the deployment
     folder).

**Issues are public.** Remove client names, device names, addresses, passwords, and keys from logs and screenshots
first.

We aim to answer within a week. The answer says whether we can reproduce the problem and what happens next. The issue
stays open until a release has the fix, or until we have said why there won't be one.

## Suggest a change

Open an issue that says what you are trying to get done and what gets in the way. For anything bigger than a small
fix, do this before you write code, so we can agree on the approach first.

## Send a pull request

1. Fork the repository and make a branch from `main`.
2. Make the change, with tests (below). Keep one pull request to one subject.
3. Run the checks for the parts you touched.
4. Open a pull request against `main` that says what changes for the people who use it, and why. Link the issue if
   there is one.
5. GitHub runs the tests on it. For someone outside the project, a maintainer starts that run by hand.
6. A maintainer reviews it, asks for changes if needed, and merges it. It ships with the next release.

**Send only what you may give away.** Under [GitHub's terms](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service#6-contributions-under-repository-license),
every commit you add to this repository is licensed under the AGPL-3.0, like the rest of it, and you confirm that you
have the right to do that. If your employer owns what you write, ask them first. Name the source and license of
anything you did not write yourself.

### What a change needs

- **Tests.** New features and changed behavior come with automated tests in the same pull request, and a bug fix comes
  with a test that fails without it. If something can't be tested automatically, say so in the pull request, and say
  how you checked it.
- **All four required checks pass:** Server tests, Web tests, Agent tests, and Dependency scan.
- **Both sides of the contract.** A change to what the agent and the server say to each other updates both, and
  [docs/agent-protocol.md](docs/agent-protocol.md).
- **Documentation** that still matches what the program does.
- **Database changes** as new migration files in `server/internal/db/migrations`.
- **A reason for each new library.** [docs/building.md](docs/building.md#how-they-are-chosen) says what one has
  to meet.
- **American English** in code, comments, interface text, and documentation.
- **No secrets**, and no real client data, in code, tests, or screenshots.

[CLAUDE.md](CLAUDE.md) holds the conventions for packages, request handlers, the API, and stored secrets.

### Run the checks

[docs/building.md](docs/building.md) lists the tools you need and how to build each part, and
[README.md](README.md#develop) says how to run them for development.

| Part | Folder | Commands |
|---|---|---|
| Server | `server/` | `go vet ./... && go build ./... && go test ./...` |
| Web interface | `web/` | `npm ci`, then `npm run typecheck`, `node --test "src/**/*.test.mjs"`, and `npm run build` |
| Agent (on Windows) | `agent/` | `cargo test --workspace` and `cargo clippy --all-targets` |

`go test ./...` leaves out the tests that need a database. Those need an empty PostgreSQL database whose name starts
with `kajigger_cr_`. Set `KAJIGGER_DATABASE_URL` to its address and `KAJIGGER_MASTER_KEY` to the output of `openssl
rand -hex 32`, then run this from `server/`:

```sh
go run ./cmd/testdb
go test -p 1 -tags integration ./...
```

Use a new database for each run. [.github/workflows/test.yml](.github/workflows/test.yml) is the exact setup GitHub
uses.

## Where the code is

Everything a release ships is built from this repository. ITKJ Remote is RustDesk and RustDesk Server at fixed
upstream versions, plus the patches in [remote/client/patches](remote/client/patches) and
[remote/server/patches](remote/server/patches). Two private repositories, `itkj-remote` and `itkj-remote-server`, hold
working copies of the patched code. No release is built from them.

[docs/architecture.md](docs/architecture.md) shows how the parts fit together.
[docs/development.md](docs/development.md) says how the project is developed: what AI writes, what a person decides,
and what checks both. [GOVERNANCE.md](GOVERNANCE.md) says who runs it.
