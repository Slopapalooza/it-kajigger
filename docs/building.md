# Building IT-Kajigger, and what it is built from

You need this page to change the code, to run a build of your own, or to judge what the program depends on. To run a
server, use a release instead ([README.md](../README.md#install)).

## What you need

| To build | Tools | Works on |
|---|---|---|
| The server | Go 1.26.1 or later | Linux, Windows, macOS |
| The web interface | Node.js 24, which includes npm | Linux, Windows, macOS |
| The server image, with both inside | Docker with the Buildx and Compose plugins | Linux |
| The agent, the tray, and the admin access module | Stable Rust for `x86_64-pc-windows-msvc`, and Visual Studio Build Tools with the C++ workload, which includes the Windows SDK | Windows, 64-bit |
| ITKJ Remote's Windows programs | A build machine of their own. One script installs every tool ([remote/build/README.md](../remote/build/README.md)) | Windows 11, 64-bit |
| ITKJ Remote's rendezvous and relay servers | Docker | Linux |

Running the server also takes PostgreSQL 17. Nothing else has to be installed by hand: Go, npm, and Cargo fetch the
libraries.

## Build it

The web interface goes into the server program, so build it first:

```sh
cd web && npm ci && npm run build            # writes server/web/dist
cd ../server && go build ./cmd/kajigger      # the server, with the interface inside
```

The server image, the way a release builds it, from the top folder of the repository:

```sh
docker build -f deploy/Dockerfile -t it-kajigger .
docker build -f deploy/Dockerfile --target updater -t it-kajigger-updater .
```

The Windows programs, on Windows:

```sh
cd agent && cargo build --release --locked   # target\release
```

ITKJ Remote's servers, from `remote/server`:

```sh
docker build -t itkj-remote-server:local .
```

A build of your own is version `dev`. It never offers or installs updates, and it carries no Windows builds. Set
`KAJIGGER_ALLOW_BUILD_UPLOADS=1` on a test server to upload yours. [README.md](../README.md#develop) says how to run
everything for development, and [CONTRIBUTING.md](../CONTRIBUTING.md#run-the-checks) how to run the tests.

## Dependencies

### How they are chosen

A new library has to earn its place, because its code then runs with the rights of the program that uses it: on the
server, in a technician's browser, or as SYSTEM on every managed device. The pull request that adds one says what it
is for and why the language's own library, or one we already use, won't do. It also has to:

- have a license that fits AGPL-3.0;
- be maintained, with a release or a fix in the last year, or be small enough to take over;
- have no known vulnerability that affects us;
- come from its ecosystem's public registry, not from a copy or a link.

### How they are fetched

Libraries, base images, and actions are pinned to one exact version and checked against a hash in this repository:

| What | Listed in | Fetched from | Checked by |
|---|---|---|---|
| Go modules (server) | `server/go.mod`, `server/go.sum` | The Go module proxy | The hashes in `go.sum` |
| npm packages (web interface) | `web/package.json`, `web/package-lock.json` | The npm registry, with `npm ci` | The hashes in the lock file |
| Rust crates (Windows programs) | `agent/Cargo.toml`, `agent/Cargo.lock` | crates.io, with `--locked` | The hashes in the lock file |
| Base images and PostgreSQL | `deploy/Dockerfile`, `deploy/docker-compose.yml`, `remote/server/Dockerfile` | Docker Hub and Google's registry | Digests in those files |
| GitHub Actions | `.github/workflows` | GitHub | Commit hashes. GitHub refuses an action that is not pinned to one, or that is not on the repository's short list |
| RustDesk and RustDesk Server (ITKJ Remote) | `remote/build/build.ps1`, `remote/server/Dockerfile` | Their GitHub repositories | Commit hashes. Our changes are the patches in `remote/` |
| Tools for ITKJ Remote | `remote/build` | Their publishers | Hashes in the build scripts. [remote/build/README.md](../remote/build/README.md) names the few without one |

Three things are not pinned: the Rust compiler for the agent (the stable one on GitHub's Windows runner), the Alpine
packages that build ITKJ Remote's servers, and a few of the tools for ITKJ Remote.

GitHub builds every release from these files, with nothing left over from an earlier build.

### How they are tracked

- **New versions:** Dependabot looks every week and opens a pull request, a week after a version came out at the
  earliest, so a bad release has time to be withdrawn. It opens one for a security fix right away.
- **Known vulnerabilities:** the "Dependency scan" check runs `govulncheck`, `npm audit`, and `cargo audit` on every
  change and every week. A pull request cannot be merged while it fails.
- **What a release contains:** each one lists its libraries in three files
  ([verify-a-release.md](verify-a-release.md#3-what-it-is-made-of)).

**ITKJ Remote is the exception.** Neither Dependabot nor the scan covers RustDesk's own libraries, and releases don't
list them. Moving to a newer RustDesk is manual work: someone has to notice the fix and carry our patches over.
