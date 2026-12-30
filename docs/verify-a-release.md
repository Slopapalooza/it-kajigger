# Verify a release

A release makes three claims, and each can be checked without trusting this project's word:

| Claim | Evidence | Who made it |
|---|---|---|
| The project released exactly these images | `release.json.sig`, a signature over `release.json` | The maintainer, offline, with a key GitHub never holds |
| GitHub built them from this tag | Attestations for both images and every Windows build, and from 0.1.28 on also for `install.sh` and the bills of materials | GitHub, signed through the public Sigstore instance and written to its public log |
| They are made of these parts | Bills of materials: `sbom-*.cdx.json`, and a contents list stored with each image | The release workflow, covered by the attestations |

The signature is the one a server relies on: it installs nothing without it (`docs/self-update.md`, section 3). The
other two answer questions the signature cannot: whether the published files really come from the public source,
and what is inside them.

Releases from 0.1.27 on carry all three. Earlier releases carry the signature only.

The examples use version 0.1.27. Run them in an empty folder.

## 1. The signature

Needs `curl` and OpenSSL 3.

```sh
v=0.1.27
base=https://github.com/Slopapalooza/it-kajigger
curl -fsSLO "$base/releases/download/v$v/release.json"
curl -fsSLO "$base/releases/download/v$v/release.json.sig"

# The public key, from the repository at that tag. It is 32 bytes, base64.
key=$(curl -fsSL "https://raw.githubusercontent.com/Slopapalooza/it-kajigger/v$v/deploy/release-public-key.txt" | tr -d '[:space:]')
printf -- '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEA%s\n-----END PUBLIC KEY-----\n' "$key" > release-key.pem

tr -d ' \r\n' < release.json.sig | openssl base64 -d -A -out release.sig
openssl pkeyutl -verify -pubin -inkey release-key.pem -rawin -in release.json -sigfile release.sig
```

`Signature Verified Successfully` means `release.json` is what the maintainer signed. It names both images by
digest, so the signature covers everything inside them, the Windows builds included:

```sh
cat release.json
```

The key should be the same in every release. Compare it with the copy you got at another time or another way, for
example the `RELEASE_KEY=` line of an `install.sh` you downloaded earlier. A server compares it for you: it carries
the key it was built with and refuses a release signed with any other.

To run exactly what was signed, name the image by the digest in `release.json`, as `install.sh` and the updater do:

```
KAJIGGER_IMAGE=ghcr.io/slopapalooza/it-kajigger:0.1.27@sha256:…
```

## 2. Where it was built

Needs the [GitHub CLI](https://cli.github.com), signed in to any GitHub account (`gh auth login`).

An image, by the digest from `release.json`:

```sh
digest=$(sed -n 's/.*"digest": *"\(sha256:[0-9a-f]*\)".*/\1/p' release.json)
gh attestation verify "oci://ghcr.io/slopapalooza/it-kajigger@$digest" \
  --repo Slopapalooza/it-kajigger \
  --signer-workflow Slopapalooza/it-kajigger/.github/workflows/release.yml \
  --source-ref "refs/tags/v$v"
```

A Windows build, downloaded from the release page (the agent has its own version number):

```sh
gh attestation verify itkj-agent-0.1.51-windows-x86_64.exe \
  --repo Slopapalooza/it-kajigger \
  --signer-workflow Slopapalooza/it-kajigger/.github/workflows/release.yml \
  --source-ref "refs/tags/v$v"
```

A pass means a run of `release.yml` in this repository, started by that tag, produced a file with this exact
checksum. Add `--format json` to read the commit and the run.

The updater image is `ghcr.io/slopapalooza/it-kajigger-updater`, with `updater_digest` from `release.json`.

From 0.1.28 on, the same command checks `install.sh`, which runs as root, and the `sbom-*.cdx.json` files. In 0.1.27
and earlier, compare `install.sh` with the copy in the repository at the release's tag.

### SLSA Build Level 2

[SLSA](https://slsa.dev) grades how well a build can be traced to its source. From 0.1.27 on, both images and every
Windows build meet **Build Level 2** of SLSA 1.0:

| Level 2 asks for | Here |
|---|---|
| A build on a hosted platform, not on someone's computer | GitHub Actions, on machines GitHub provides for one job |
| A statement of how each file was built | The attestation names the workflow, the tag, the commit, and the file's checksum |
| That statement signed by the platform | GitHub signs it. The project holds no key for it |
| A way for users to check it | The commands above |

This is our own assessment, and nobody has audited it. It rests on GitHub's statement that its attestations
[provide Level 2](https://docs.github.com/en/actions/concepts/security/artifact-attestations). We don't claim Level 3,
which also asks for builds that nothing else in the workflow can influence. Releases before 0.1.27 have no level.

## 3. What it is made of

Three files on the release page, in CycloneDX JSON:

| File | Lists |
|---|---|
| `sbom-server.cdx.json` | The Go modules compiled into the server program, and Go's own library with its version |
| `sbom-web.cdx.json` | The npm packages the UI ships (build tools are left out) |
| `sbom-agent.cdx.json` | The Rust crates of the agent workspace: the agent, the tray, and the admin access module |

Each is attested against what it describes, so you can confirm a list belongs to the image or file you have:

```sh
gh attestation verify "oci://ghcr.io/slopapalooza/it-kajigger@$digest" \
  --repo Slopapalooza/it-kajigger \
  --predicate-type https://cyclonedx.org/bom
```

Each image also carries a list of its own contents, written by the image build and stored in the registry beside
it. It covers the base image's files too:

```sh
docker buildx imagetools inspect "ghcr.io/slopapalooza/it-kajigger@$digest" --format '{{ json .SBOM }}'
docker buildx imagetools inspect "ghcr.io/slopapalooza/it-kajigger@$digest" --format '{{ json .Provenance }}'
```

Not covered yet: ITKJ Remote's three builds have no bill of materials. They are built from a pinned commit of
their upstream plus the patches in `remote/`, and their attestations say where they were built.

## 4. What these checks do not tell you

- That the code is free of flaws. They tie the published files to the public source; reading the source is a
  separate job, and `SECURITY.md` says how to report what you find.
- That a build can be repeated bit for bit. Two builds of the same tag do not yet produce identical files.
- That the files on a managed device match the release page. Every server signs the Windows builds with its own
  code-signing certificate before devices download them (`docs/self-update.md`, section 8), which changes their
  checksums. To check a device's file, check its signature against your server's certificate.
- Anything about a server you do not run yourself. These checks cover what the project published, and the
  operator of a server decides what it runs.
