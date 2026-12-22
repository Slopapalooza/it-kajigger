# Install script: one command for a new Linux host

Date: 2026-12-18. Status: **built and tested on branch `claude/install-script`, in containers and on a Rocky Linux VM
with SELinux and firewalld (section 9). The maintainer answered the plan's questions on 2026-12-18 with the
recommendations (section 10) and merges it to `main` shortly before a release. Round 2 (optional steps: the first
administrator, Let's Encrypt, ITKJ Remote, NetBox) is in section 11: the maintainer chose its recommendations, and it
is built and tested in containers and on a lab VM (11.8).** Written against `main` at 09ca6a1f
(server 0.1.21); the tests installed 0.1.21 and 0.1.22.

## 1. What it does

`deploy/install.sh`, run as root on a new Linux host, does every step of the README's manual install:

1. Checks the host: root, x86-64 (the release images are built for x86-64 only), a supported distribution, systemd,
   memory, and free space. Asks its questions, checks the host name in DNS, and asks to go ahead.
2. Installs curl, OpenSSL, CA certificates, and GnuPG (to check Docker's signing key) when they are missing.
3. Finds the release (the latest, or `--version`), downloads its `release.json` and `release.json.sig`, and checks
   the signature with OpenSSL (section 4). The two image lines come from the verified manifest. This comes before
   Docker, so a release that fails its check stops the script before it installs anything big.
4. Installs Docker Engine and the Compose plugin from Docker's own repository, unless a working Docker with Compose v2
   is already there. Then starts Docker and enables it at boot.
5. Creates the deployment folder (`/opt/itkj` unless `--dir` says otherwise) with the release's `docker-compose.yml`
   and a `.env` made from its `.env.example`: both image lines, a new `POSTGRES_PASSWORD` and `KAJIGGER_MASTER_KEY`,
   the public URL, and the ports for the HTTPS choice (section 6).
6. Offers to open the server's ports in ufw or firewalld, and handles SELinux (section 7).
7. Pulls the images, starts the stack, and waits until the server answers `/healthz`.
8. Shows the URL to open and the setup code its first-run page asks for (docs/self-update.md, section 11), shows the
   master key once with a plain warning, and says where `.env` is and how updates work.

It asks for what it cannot guess: the host name or URL, and how HTTPS is handled. Everything has a flag, so
`--yes` with `--host` installs without a question.

## 2. Distributions

| Family | Versions | Docker from |
|---|---|---|
| Ubuntu LTS | 22.04, 24.04, 26.04 | Docker's apt repository |
| Debian | 12, 13 | Docker's apt repository |
| RHEL | 9, 10 | Docker's `rhel` dnf repository |
| Rocky Linux, AlmaLinux (and CentOS Stream) | 9, 10 | Docker's `centos` dnf repository |
| Fedora | the releases Docker publishes packages for (43 to 45 today) | Docker's `fedora` dnf repository |

Why these: Ubuntu LTS and Debian are what most self-hosters and hosting providers run; RHEL and its rebuilds are what
on-premises Linux shops standardize on. All of them have long support, and Docker publishes and supports packages for
every version above (checked on Docker's install pages and in its repository folders on 2026-12-17; Ubuntu 26.04 and
Debian 13 are there). Fedora costs almost nothing on top: it is the RHEL code path with another repository folder.

Amazon Linux 2023 is left out: Docker has no repository for it, so Docker would come from the distribution and Compose
from a binary download, a third install path to maintain and check, while the same cloud offers Ubuntu, Debian, and the
RHEL rebuilds. It still works when Docker and Compose v2 are already installed: on any distribution the script does
not know, it skips step 3 when Docker is there and says the distribution is untested, and otherwise stops with what
to install by hand.

Docker's packages rather than the distribution's: the distributions ship Docker without the Compose v2 plugin
(Debian 12, RHEL), with an older Compose (Ubuntu 22.04's universe), or not at all (RHEL, which ships Podman). Docker's
repository gives the same current Engine and Compose on every family, which is what the updater is tested against.
The script adds the repository with Docker's signing key and checks the key's fingerprint before trusting it
(`9DC8 5822 9FC7 DD38 854A E2D8 8D81 803C 0EBF CD88` for apt, `060A 61C5 1B55 8A7F 742B 77AA C52F EB6B 621E 9F35`
for dnf; Docker's RPM install pages print the second; both were read from the keys Docker serves on 2026-12-17). It writes the dnf `.repo` file itself, with the major version in the
path, instead of using `dnf config-manager`, whose syntax differs between dnf 4 and 5.

A host that already runs a distribution Docker package (`docker.io`, `moby-engine`) keeps it when it works and has
Compose v2; the script never removes packages. `podman-docker` (a `docker` command that is Podman) stops the script:
the updater needs the Docker socket.

## 3. Where the script comes from

From the next release on, the release workflow's `draft` job attaches `install.sh` to each draft release and adds a
short "Install on a new Linux host" section with its SHA-256 to the notes; the maintainer signs `release.json` and
publishes the draft as before (`deploy/sign-release.sh`). The `images` job stops the release before anything is
pushed when the script's `RELEASE_KEY` differs from `deploy/release-public-key.txt`, so a key change cannot leave
the script checking against the old key. The README says:

```sh
curl -fsSLO https://github.com/Slopapalooza/it-kajigger/releases/latest/download/install.sh
less install.sh                 # it runs as root: read it first
sudo bash install.sh
```

For a pinned version, take `releases/download/v<version>/install.sh` and compare its checksum with the release notes
(`sha256sum install.sh`). The checksum guards against a damaged download; it comes from the same place as the script,
so it is no protection against a compromised release, and the docs say so. Piping `curl` into `sudo bash` works (the
script reads its questions from the terminal and does nothing until it has been read completely), but it runs a script
nobody read: the docs show it as the shortcut it is, after the download-and-read version.

The script itself defaults to the latest release, whichever release it came from; `--version` pins one.

The README's link works from the first release that attaches the script. Until then it finds nothing, so this branch
should be merged shortly before a release is tagged. In the meantime the script can be fetched from the repository:
`https://raw.githubusercontent.com/Slopapalooza/it-kajigger/main/deploy/install.sh`.

## 4. The release and its signature

The release key is Ed25519; `release.json.sig` is the base64 signature of `release.json` exactly as downloaded. OpenSSL
3 (on every distribution above) checks it from a shell: the script turns the base64 public key into a PEM key by
putting the fixed 12-byte Ed25519 prefix in front of it, decodes the signature, and runs
`openssl pkeyutl -verify -pubin -inkey key.pem -rawin -in release.json -sigfile sig.bin`. This was checked against
v0.1.21 on 2026-12-17. The public key is in the script (it is public: release builds carry it); `--release-key` and
`--repo` change both for forks and tests.

Then: the manifest's `version` must equal the version asked for (so an old signed manifest cannot be served under a
new tag), the digests must be `sha256:` and 64 hex digits, and the images must be the expected names. The image lines
written to `.env` are `<image>:<version>@<digest>`, the same lines the release notes print; Docker refuses an image
that does not match its digest. Any failure stops the script before anything is written.

`docker-compose.yml` and `.env.example` come from the release's tag over HTTPS (`raw.githubusercontent.com`). The
signature does not cover them: they are as trustworthy as the script itself, which comes from the same place.

## 5. Secrets, `.env`, and running it again

- `POSTGRES_PASSWORD` is `openssl rand -hex 24` and `KAJIGGER_MASTER_KEY` is `openssl rand -hex 32`, as `.env.example`
  says. They go straight into `.env`, written to a temporary file with `umask 077` and renamed, owned by root, mode
  0600. Neither is ever on a command line, in the log, or printed, except the master key once at the end.
- `--master-key-file` takes an existing master key instead (the 64 hex digits, or the whole `.env` line): the way to
  set up a new server for a backup of a lost one, so that its first-run page restores the backup without asking for
  the key (docs/self-update.md, "A new server from a backup"). That key is not shown at the end.
- The master key at the end: shown once, between two lines, with "No backup can be read without it. Store it now
  somewhere other than this server (a password manager). It is the KAJIGGER_MASTER_KEY line in /opt/itkj/.env." In an
  interactive run it then waits for Enter. When the output is not a terminal (a log, cloud-init), it prints the
  command that shows the key instead of the key, so the key does not end up in a log file.
- **A second run** reads the existing `.env` and keeps every value in it: secrets, URL, ports, and the image lines
  (the updater owns those). It only adds settings that are missing, and only ones that cannot break the database:
  a missing `POSTGRES_PASSWORD` or `KAJIGGER_MASTER_KEY` with an existing database stops the script, because a new one
  would lock the server out of its own data. A flag that disagrees with `.env` is reported with how to change it by
  hand, and ignored. `--version` on an installed server is refused: updates go through Administration > Server
  updates, which backs up first. `docker-compose.yml` is never replaced. The script never runs `down`, never removes a
  volume, and `docker compose up -d` leaves running containers alone when nothing changed.
- **Another install in the way:** the Compose project name is fixed (`it-kajigger`), so a second folder on the same
  host would share the first one's volumes. If the project already runs from another folder, or its volumes exist
  while the chosen folder has no `.env`, the script stops and explains.

## 6. HTTPS, the host name, and the checks

`--https` (asked when not given):

| Choice | Use it when | `.env` | Ports |
|---|---|---|---|
| `builtin` (default for a DNS name) | IT-Kajigger gets its own Let's Encrypt certificate (docs/https.md) | `KAJIGGER_PUBLIC_URL=http://<host>`, `KAJIGGER_PORT=80`, HTTPS on 443, `KAJIGGER_TRUSTED_PROXIES=none` | 80, 443 |
| `proxy` | a reverse proxy in front terminates TLS | `KAJIGGER_PUBLIC_URL=https://<host>`, `KAJIGGER_PORT=8080`, `KAJIGGER_HTTPS_PORT=127.0.0.1:8443` | 8080 (from the proxy) |
| `http` (default for an IP address) | a test or lab server, or no name yet | `KAJIGGER_PUBLIC_URL=http://<host>:8080`, compose defaults, `KAJIGGER_TRUSTED_PROXIES=none` | 8080, 443 |

With `proxy`, `--proxy-address` (asked when not given) says where the proxy runs (added 2026-12-18, code review D4-06):
`local` (the default) makes `KAJIGGER_PORT=127.0.0.1:8080`, so plain http is not reachable around the proxy (Docker
publishes past ufw and firewalld), except when ITKJ Remote's servers are set up too, since they reach the server
through the host's bridge address; an address makes `KAJIGGER_TRUSTED_PROXIES=<address>`. Without a proxy nothing is
trusted, so a client Docker hands over from its bridge gateway (IPv6) cannot choose its address or claim https.

The script does not ask for a Let's Encrypt email: the server registers with the CA only when an administrator orders
the certificate in Administration > HTTPS, where the email is entered, and nothing outside the database can set it.
The closing message lists those steps (Check setup, Test run, Get certificate, switch to https).

Cheap checks, each with what to fix:

- The name: `getent` must resolve it. When it resolves to an address that is not on this host, the script says that
  this is fine behind NAT or a load balancer that forwards the ports, and names the ports. A single-label name or an
  IP address with `builtin` is refused (CAs do not issue certificates for them), with `http` offered instead.
- The ports: before the first start, `ss` must show the host ports free; a port another program holds stops the
  script with that program's name. (A web server already on 80 or 443 means `proxy` is probably the right choice.)
- After the start: `/healthz` on 127.0.0.1, then the public URL from this host. A failure there is a warning: hosts
  behind NAT often cannot reach their own public address. Whether the internet reaches the server is what **Check
  setup** in Administration > HTTPS tests from the outside, and the closing message points there.

## 7. Firewall and SELinux

The ports come from `deploy/docker-compose.yml` and the docs: the server's HTTP and HTTPS host ports for the HTTPS
choice above, and, when the ITKJ Remote servers run on this host too (section 11.3), 21115-21117/tcp and 21116/udp
(`remote/server/README.md`, "Ports"). SNMP traps (162/udp) stay off, as in the Compose file.

- When ufw is active, or firewalld is running, the script offers to allow those ports (`ufw allow`, or
  `firewall-cmd --permanent --add-port` and `--reload`). It never turns a firewall on.
- Docker publishes container ports past ufw, and puts its own bridges in a firewalld zone that accepts forwarded
  traffic (Docker's "Packet filtering and firewalls" page). So these rules record the intent rather than open
  anything, and the closing message says so: the firewall that decides is often a cloud provider's or a router's,
  and the message lists the ports to open there.
- SELinux (RHEL family, Fedora): the script reports the mode and never changes it. Docker's packages depend on
  `container-selinux`. Docker from Docker's repository runs with SELinux labels off by default, which the stack
  needs: the updater uses the Docker socket and the deployment folder. If labels are on (`selinux` in
  `docker info`), the script writes `docker-compose.override.yml` with `security_opt: [label=disable]` for the
  updater, the one container that needs host files, which the updater then keeps using (it runs Compose with the
  files the project was started with). The same file carries what the optional steps add (section 11); the script
  writes it again on each run from what it finds, and leaves alone an override it did not write.

## 8. Flags

`--host NAME|URL`, `--https builtin|proxy|http`, `--dir DIR`, `--version X.Y.Z`, `--firewall yes|no`,
`--master-key-file FILE`, `--yes` (no questions; fails when `--host` is missing), `--repo OWNER/NAME` and
`--release-key BASE64` (forks and tests), `--help`, and the optional steps' flags (section 11.7). Without a terminal (`/dev/tty`), the script behaves
as with `--yes`. Its own output, and that of the package managers and Docker, goes to `/var/log/itkj-install.log`
(mode 0600); a failing step prints the last lines of it.

## 9. Tests

Run on 2026-12-17 and 18 against the real releases 0.1.21 and 0.1.22, on a throwaway Docker host (a WSL2 instance
with systemd on the workstation, Ubuntu 24.04, removed afterward).

- `shellcheck` 0.12.0 on the script: no findings with the default checks.
- **The test host itself**, as a VM stand-in: an unattended install (`--https http`) took 56 seconds from a host
  without Docker. `.env` mode 600 with a 64-digit master key and a 48-digit password, neither in the log; the
  first-run page answered in a browser. A second run changed nothing (same `.env` and Compose file bytes, same
  container IDs). The host restarted while idle and the stack came back by itself. Refused, with nothing changed:
  `--version 0.1.20` on the installed server, a second folder while the first runs, a database volume without a
  `.env`, and a `.env` whose password was removed while the database exists. Refused as non-root, for unknown
  options, and for `--https builtin` on an IP address.
- **Each distribution** booted with systemd in a privileged container, the script installing Docker inside it, then
  the full install, then a second run that must change nothing:

| Host | HTTPS choice | Result |
|---|---|---|
| Ubuntu 22.04, curl and OpenSSL not installed | http | installed them; pass |
| Ubuntu 24.04 with ufw active | builtin | allowed 80 and 443 once, "already allows" the second time; pass |
| Ubuntu 26.04 | proxy | `KAJIGGER_HTTPS_PORT=127.0.0.1:8443`; pass |
| Debian 12, 13 | builtin, http | pass |
| Rocky Linux 9.9, 10.3 | builtin, proxy | pass |
| AlmaLinux 9.9, 10.3 | http, builtin | pass |
| RHEL 9.9 (the UBI image, Docker's `rhel` repository) | http | pass |
| CentOS Stream 9 | proxy | pass |
| Fedora 43, 45 | builtin, http | pass |

- **Fresh-host refusals** (Debian 12): a release checked against another key, and a release that does not exist,
  stop with a clear message and write nothing; `--master-key-file` with a whole `.env` line puts exactly that key in
  `.env` and does not print it.
- **Interactive** (Ubuntu 24.04, through a pseudo-terminal): folder, host name, HTTPS choice, the ITKJ Remote ports,
  and the confirmation; the master key shown once and the script waited for Enter.

Containers cannot show SELinux (the test kernel has none), firewalld (it does not start in a nested container), or a
host firewall between the server and another machine. A real VM covered those on 2026-12-18 (the maintainer approved
one Rocky Linux VM): a fresh Rocky Linux 9.9 VM on the lab Proxmox from Rocky's cloud image (its SHA-256 checked),
SELinux enforcing, firewalld installed and running with its stock public zone, 2 cores, 4 GiB, 20 GB. It was deleted
afterward with its disk and the image.

- `--yes --https builtin --firewall no`: installed 0.1.22 in 56 seconds, Docker from the `centos` repository, no
  SELinux denials. Docker's default runs the containers unlabeled (`spc_t`); the updater found its project and wrote
  to `/opt/itkj`. From another machine on the network, with no firewalld rule for them, ports 80 and 443 answered:
  Docker does publish past firewalld, as section 7 says.
- A second run with `--firewall yes` added 80/tcp and 443/tcp to firewalld and reloaded it. The ports kept answering
  from the other machine, and a third run said firewalld "already allows" them and changed nothing.
- A reboot: the server answered again about 25 seconds after the reboot command, with SELinux enforcing, the
  firewalld rules kept, and no denials. Its first-run page opened in a browser on another machine.
- SELinux labels on in Docker (`"selinux-enabled": true` in `daemon.json`), containers recreated without the
  override: the server and Postgres ran under `container_t`, but the updater was refused the Docker socket and could
  not write `/opt/itkj` ("updates cannot run"). The script then wrote `docker-compose.override.yml`, recreated only
  the updater with `label=disable`, and the updater was ready again with no denials, listed the override among its
  Compose files, and wrote its file in `/opt/itkj`. The next run changed nothing.

Not covered: ufw on a real host (only in a container, where the rule handling worked), and a real Let's Encrypt
certificate (it needs a public DNS name; the server's own Administration > HTTPS does that part).

## 10. Decisions

The maintainer answered all three questions on 2026-12-18 with the recommended choices.

1. **ITKJ Remote servers: not in this round** (replaced the same day by section 11.3). The script does not build or start the rendezvous and relay servers
   (`remote/server`, a 12-minute build from source with settings of its own, often on another host). It opens their
   ports when asked (`--remote-ports`, or the question) and the README points to `remote/server/README.md`. An opt-in
   `--remote` that builds them, starts them, and mounts their key into the server (`KAJIGGER_REMOTE_KEY_FILE`) stays
   possible later.
2. **A lab VM for what containers cannot show: one Rocky Linux VM**, with SELinux enforcing and firewalld on, deleted
   afterward. Run the same day on a new VM ID (170), touching no other VM, and deleted with its disk and the image
   (section 9).
3. **Releases attach the script.** The `release.yml` change stays on this branch and merges together with the script
   (section 3), shortly before a release, so the README's link works from that release on.

## 11. Round 2: optional setup steps (decided 2026-12-18)

The maintainer asked for the script to offer the ITKJ Remote servers, NetBox, and a Let's Encrypt certificate during
setup, and asked what else it should offer. This replaces decision 1 of section 10.

### 11.1 How the script configures the server

NetBox, remote access, and HTTPS are settings in the server's database that only a signed-in administrator can
change. So the script first offers to **create the first administrator**. It asks for the fields the first-run page
asks for (name, email, password typed twice without echo, company name, one organization or an MSP) and sends them to
the server's own first-run API on `127.0.0.1`. It uses that session for the steps below, through the API the
Administration pages use, so the server's own checks apply, and signs out at the end.

This also closes the first-run page at once. Until someone creates the administrator, that page asks for the server's
setup code (docs/self-update.md, section 11): the script reads it with `kajigger setup-code`, sends it along, and shows
it in the summary when no administrator was created.

- The password, the setup code, and the session cookie go to `curl` through files in the script's private temporary
  folder, never on a command line or in the log. Only the setup code is ever shown, in the summary on a terminal.
- Not offered with `--master-key-file` (a restore): an administrator closes the first-run page's "Restore a backup".
- Unattended: `--admin-name`, `--admin-email`, `--admin-password-file`, `--company`, `--mode single|msp`.
- Declined: the script still does the host parts (containers, firewall) and the summary lists what to enter in
  Administration.

### 11.2 Let's Encrypt: now or later

Asked only with `--https builtin` (behind a reverse proxy, the proxy holds the certificate). The default is "now"
unless the DNS check (section 6) found that the name does not resolve.

"Now" shows the link to Let's Encrypt's terms and asks the person to agree, asks for an optional contact email, saves
the HTTPS settings, runs the server's setup check (ports 80 and 443 from outside; a failed probe is a warning, as in
Administration), does a test run against Let's Encrypt's staging service, gets the real certificate, and switches the
server address to https. The switch request goes to `https://<name>` pinned to `127.0.0.1`, so it proves the server
answers that name with the new certificate, which the server requires before it switches. If a step fails, the server
stays on http, the summary says where it stopped, and Administration > HTTPS takes over from there. The summary also
prints the undo (`docker compose exec kajigger /app/kajigger https off`).

Unattended: `--letsencrypt now|later`, `--letsencrypt-email`, `--agree-letsencrypt-terms`.

### 11.3 ITKJ Remote servers on this host

The question defaults to yes. `--yes` alone does not build them (the build takes about 12 minutes); unattended
installs pass `--remote yes`.

- The script downloads the release tag's `remote/server` folder from GitHub (the way it already gets
  `docker-compose.yml`) into `/opt/itkj/remote`, writes its `.env` (`ITKJ_PUBLIC_HOST` = the host name,
  `ITKJ_SERVER_URL` = the server on this host), builds the image there, and starts hbbs and hbbr. The image is never
  pushed anywhere, as `remote/server/README.md` requires.
- It mounts `data/id_ed25519.pub` into the server (`KAJIGGER_REMOTE_KEY_FILE`, in `docker-compose.override.yml`),
  opens 21115-21117/tcp and 21116/udp when the firewall answer is yes, and, with the administrator session, turns
  remote access on with the rendezvous and relay addresses.
- Updates: the server's one-click updates do not rebuild these. Running the script again rebuilds them when the
  installed release's `remote/server` differs from the one built (the script keeps a checksum of what it built).
- These files come from the tag over HTTPS like `docker-compose.yml`; they are not in the signed `release.json`.
- The build needs memory: see 11.5 for the swap file.

### 11.4 NetBox

Three answers: connect an existing NetBox, install one on this host, or not now.

- **Existing:** the script asks for its URL and an API token (hidden), tests them with the server's own connection
  test, and saves them. The server seals the token like any stored secret.
- **On this host:** the NetBox Docker project at a pinned release (5.1.2, NetBox 4.7) in `/opt/itkj/netbox`, Compose
  project `itkj-netbox`. The script generates NetBox's secrets (secret key, token pepper, database and two Redis
  passwords) into its env files (mode 600). It creates a NetBox superuser `admin` with a generated password, which it
  shows once with the master key, and an API token that goes straight to IT-Kajigger and is removed from the env files
  after the first start. IT-Kajigger reaches NetBox over a private Docker network (`http://netbox:8080`). NetBox's own
  web page listens on `127.0.0.1:8000` only, reached through an SSH tunnel or put behind a reverse proxy, never
  published over plain http.
- What it costs: about 1.5 GB more memory (the tests will measure it). IT-Kajigger's backups and one-click updates do
  not cover NetBox, so the script adds a nightly dump of NetBox's database into `/opt/itkj/netbox/backups` (14 kept),
  and the summary gives NetBox's update steps.

### 11.5 Other optional steps

Asked:

- **The first administrator** (11.1): needed for the rest, and it closes the first-run page.
- **Automatic security updates for the host:** `unattended-upgrades` on Debian and Ubuntu, `dnf-automatic` with
  security updates only on the RHEL family. Default yes. Docker's repositories publish no security advisories, so
  Docker is not upgraded behind the server's back.
- **A 2 GiB swap file**, asked only when memory is under 4 GiB and the host has no swap: the Remote build and NetBox
  can run out of memory without it.

Checked, not asked: the clock is synchronized (two-factor codes and certificates depend on it); a warning if not.

Left to Administration, with a line in the summary: off-host backup copies (Administration > Server backups:
S3-compatible storage or SFTP), outgoing email, and agent deployment. Off-host backups matter most after the master
key, but their credentials and test belong on that page.

### 11.6 Decisions

The maintainer answered on 2026-12-18 with the recommended choice (a) for each question below.

1. **The first administrator in the script.** (a) Offer it, default yes (recommended); (b) leave it to the first-run
   page, and the script does only the host parts.
2. **Let's Encrypt "now".** (a) Get the certificate and switch to https (recommended: nobody uses the server yet and no
   agent is enrolled, and the switch request proves the name serves the certificate); (b) get the certificate and leave
   the switch to Administration > HTTPS.
3. **NetBox on this host.** (a) Offer it as in 11.4 (recommended); (b) only connect an existing NetBox this round.
4. **Off-host backups in the script.** (a) Not this round; the summary points to Administration > Server backups
   (recommended); (b) ask for S3 or SFTP details and test them.
5. **Host security updates and the swap file.** (a) Offer both (recommended); (b) neither.
6. **Tests.** Containers cover the questions and the files. The Remote build, NetBox, and the administrator API need a
   real host: (a) one fresh Ubuntu 24.04 lab VM, 4 cores, 8 GiB, about two hours, deleted afterward (recommended);
   (b) no VM. A real Let's Encrypt certificate needs a public name with ports 80 and 443 reaching the host, which the
   lab does not have: the VM run tests the path up to the certificate request and the fallback when it fails.

### 11.7 How it is built

- **Order.** The questions come after the host name and the HTTPS choice and before the summary to confirm, so a run
  asks everything first and then works unattended. The optional steps run after the server answers: the
  administrator first, then ITKJ Remote, NetBox, and Let's Encrypt last (switching to https ends the script's
  session). Each one warns and lets the script go on when it fails; the summary lists what is left.
- **The API.** The script talks to the server on `127.0.0.1` with the same requests the web pages send (the
  `X-Requested-With: kajigger` header, the session cookie of the administrator it created). `jq` builds the request
  bodies and reads the answers; the script installs it when it creates the administrator. Passwords and tokens reach
  `jq` through its environment and `curl` through files in the script's private temporary folder, never through
  arguments, which other users of the host can read in the process list.
- **`docker-compose.override.yml`** carries what this host adds: `label=disable` for the updater with SELinux labels
  on, the ITKJ Remote public key mounted into the server, and the network `itkj-netbox`. The script writes it from
  what it finds on every run, removes it when nothing needs it, and leaves alone one that it did not write (it then
  prints the lines the host needs).
- **ITKJ Remote** lives in `$DIR/remote`: the release tag's `remote/server` folder, a `.env` with
  `ITKJ_PUBLIC_HOST` and `ITKJ_SERVER_URL=http://host.docker.internal:<KAJIGGER_PORT>` (hbbs moves to https by itself
  once the server switches, patch 0028), `data/` owned by 1000:1000, and `.itkj-built` with the release and a
  checksum of the source it built. With remote access turned on and its addresses left empty, the server hands out
  its own host name for both servers.
- **NetBox** lives in `$DIR/netbox`: the NetBox Docker project at release 5.1.2 (its source archive checked against
  a SHA-256 in the script), Compose project `itkj-netbox`, the image pinned by digest in its `.env`, and the secrets
  in `itkj/` (mode 0700, files 0600). The override there adds those files after the project's own env files,
  publishes the web page on `127.0.0.1:8000`, joins `itkj-netbox`, and gives the first start 20 minutes before its
  health check counts (the database migrations take several). The superuser's API token is made at the first start,
  checked, handed to IT-Kajigger, and removed from the env files; NetBox keeps only its hash. The superuser's
  password stays in `itkj/admin-password`. `itkj-netbox-backup.timer` dumps the database every night at about 03:15
  into `$DIR/netbox/backups` and keeps 14.
- **Let's Encrypt** uses HTTP-01 on port 80 with the server's defaults, after the setup check (a "fail" stops it, a
  warning does not) and a staging test run, so a mistake does not count against the real service's rate limits.
- **Host updates**: `unattended-upgrades` with a file of the script's own in `/etc/apt/apt.conf.d` that turns the daily
  run on, or `dnf-automatic` (`dnf5-plugin-automatic` with DNF 5) with `upgrade_type = security` and
  `apply_updates = yes`. Neither restarts the host.
- **Swap**: a 2 GiB `/swapfile` in `/etc/fstab`, not on Btrfs (which needs its own steps), and never over an existing
  `/swapfile`.

Flags: `--admin yes|no`, `--admin-name`, `--admin-email`, `--admin-password-file FILE` (the first line),
`--company`, `--mode msp|single`, `--letsencrypt now|later`, `--agree-letsencrypt-terms`, `--letsencrypt-email`,
`--remote yes|no`, `--netbox existing|install|no`, `--netbox-url`, `--netbox-token-file FILE`,
`--host-updates yes|no`, `--swap yes|no`. Without questions, a step runs only when its flags say so (host updates
and, on a host with under 4 GiB and no swap, the swap file default to yes), and a step whose flags are incomplete
stops the script before it changes anything. `--admin yes` and `--master-key-file` exclude each other. On an
installed server, `--remote yes` sets up the Remote servers next to it; the other steps are for a new install.

### 11.8 Tests (2026-12-18)

Containers on a throwaway WSL host, as in section 9, with release 0.1.22:

| Host | Run | Result |
|---|---|---|
| Ubuntu 24.04 | without questions: `--https http`, the administrator, `--netbox install`, host updates | Administrator signs in, first-run page closed; NetBox 4.7.7 healthy, connected, IT-Kajigger's own connection test passes; first-start secrets gone from the env files; nightly dump made and timer on; web page on 127.0.0.1 only; unattended-upgrades on; no secret of 12 in the log; second run changed nothing |
| Rocky Linux 9 | `--https builtin`, the administrator, `--letsencrypt now` with a name that does not resolve, host updates | Setup check reports the name as a "fail", no certificate is requested, the HTTPS settings stay saved, the summary says where to go on; dnf-automatic on with security updates; second run changed nothing |
| Debian 12 | interactive, through a terminal | Every question in order; a short password and a mismatch are asked again; nothing of the password in the log; the administrator signs in |
| Fedora 43 | eight incomplete or conflicting option sets, then an existing NetBox that does not answer | Each refused before anything was written; the install with the dead NetBox finished, said "connect it in Administration > NetBox", and kept the token out of the logs; DNF 5's automatic updates on |

Found and fixed: NetBox's first start runs its migrations for longer than its health check allows (8 minutes in the
nested container), so Compose gave up on the worker; the override now gives it 20 minutes. The summary listed the
HTTPS step twice when Let's Encrypt stopped early.

A fresh Ubuntu 24.04 VM on the lab Proxmox (VM 171, 4 cores, 8 GiB, 40 GB, ufw on with only SSH allowed; approved by
the maintainer, deleted afterward with its disk and the image): `--https builtin`, the administrator, `--remote
yes`, `--netbox install`, `--letsencrypt now --agree-letsencrypt-terms`, `--host-updates yes`, `--swap yes`.

- The whole run took about 20 minutes: the ITKJ Remote build 6 minutes, NetBox's first start about 5.
- ITKJ Remote: hbbs and hbbr healthy, hbbs loaded the server's token key, the server reads the key from the mounted
  file, and remote access reports ready with `itkj-u24.example.com:21116` and `:21117`. Ports 21115-21117 answered
  from another machine; ufw got 80, 443, 21115:21117/tcp, and 21116/udp.
- NetBox 4.7.7 connected (the server's own test passes), its web page closed to other machines, about 1.4 GB of
  memory for its five containers.
- Let's Encrypt: the staging test run refused the name ("forbidden by policy": example.com), the server stayed on
  http, and the summary sent the person to Administration > HTTPS with the settings already saved.
- The swap file and its `/etc/fstab` line were added; the cloud image already installed security updates by itself,
  so the script left that alone. No secret of 12 in either log.

Found and fixed on the VM:

- NetBox's own Compose file sets no restart policy, so NetBox stayed down after a reboot. The override sets
  `restart: unless-stopped`, and running the script again rewrites that override and starts NetBox and the Remote
  servers if they are stopped. After the fix, a reboot brought all three stacks back by themselves.
- The updater runs Compose with the files its own container was started with, and it had been started before the
  override existed: the first one-click update would have recreated the server without ITKJ Remote's key and NetBox's
  network. The script now recreates the updater whenever its Compose files differ from the ones in the folder (also
  for an override an administrator adds later). Its log then listed both files.

The VM was then rebuilt from the same image for one more fresh install with the final script: `--https proxy`, the
administrator, `--remote yes`, `--netbox install`. The Remote servers reached the server on port 8080
(`host.docker.internal`), the updater's Compose files included the override from the start, a second run changed
nothing, and after a reboot all three stacks came back with NetBox connected and remote access ready. The VM, its
disk, and the image were deleted; the lab's other VMs were not touched.

Not covered: a real Let's Encrypt certificate and the switch to https (they need a public name with ports 80 and 443
reaching the host, which the lab does not have; the script sends the same requests as Administration > HTTPS), and
the Remote rebuild after an update that changes `remote/server` (no such release exists yet; the comparison was
checked with the same release).
