# IT-Kajigger

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/19083/badge)](https://www.bestpractices.dev/projects/19083)
[![OpenSSF Baseline](https://www.bestpractices.dev/projects/19083/baseline)](https://www.bestpractices.dev/projects/19083/baseline-1)

<img src="docs/images/hattie-whatchacallit.webp" width="468" alt="Hattie McDoogal asks: What does this whatchacallit do?">

**Open-source RMM and PSA for managed service providers and internal IT teams.** Monitor and patch Windows endpoints,
give users administrator rights one approved task at a time, run the service desk, bill for the work, and keep the
network documented in NetBox, all in one self-hosted application.

IT-Kajigger is for MSPs and internal IT teams who want one tool for the endpoint, the ticket, and the invoice,
without per-device licensing or a vendor cloud in the middle. The interface puts health first, keeps clicks few, and
puts the fix next to the problem. The PSA data model is adapted from [ITFlow](https://github.com/itflow-org/itflow), and
infrastructure lives in a standard, unmodified [NetBox](https://github.com/netbox-community/netbox).

**[Try the demo](https://itkajigger.com/)**: the web interface with a fictional MSP and its clients, running
entirely in your browser. Nothing you change is saved, and features that need a real device, such as remote control, are
switched off.

![Dashboard: device health, open alerts, threats, pending patches, and tickets across all clients](docs/images/dashboard.webp)

**Running IT for one organization?** Single company mode drops clients, billing, and accounting and keeps the rest:
tickets, time, projects, purchasing, the RMM, NetBox, and a self-service portal for employees. Switching to MSP mode
later is one setting and changes no data ([docs/single-company-mode.md](docs/single-company-mode.md)).

> **Status:** early. Everything below is built and runs daily on a test fleet, and things still change between
> releases. Endpoints are Windows only for now.

## Our security commitment

IT-Kajigger's agent runs as SYSTEM on every computer you manage, and its server stores your clients' passwords. That
is a lot of trust to ask for, so we work to earn it at every step, from the first design decision to the update that
reaches your server.

We design for the day something goes wrong. The agent makes one outbound connection to your server, so you never open
a port on a client's network. The server encrypts stored passwords and tokens with a master key that you hold. Our
[threat model](docs/threat-model.md) goes through what each kind of attacker could do, from a stolen technician
account to a compromised server, and says plainly where nothing stops them.

No change reaches `main` on a single check. We write the code with Claude, then have Claude review every change again
before it becomes a pull request. GitHub refuses to merge that pull request, even from the maintainer, until the
server, web, and agent tests pass, along with a scan for known vulnerabilities in the libraries we use. The maintainer
decides what gets built and what gets merged.

We also go looking for trouble. CodeQL checks every change for security mistakes, and every night we throw broken
input at the server's parsers to see if they crash. Every bug fix comes with a test that fails without it, and a test
fails if a change adds a way to edit data without saying who may use it. Twice so far, Claude has reviewed the whole
codebase end to end, and we shipped the fixes. [docs/development.md](docs/development.md) lists every check.

A person signs every release. GitHub builds it from the public source and signs a statement that says so, then the
maintainer signs it offline with a key GitHub never holds. Each release comes with a software bill of materials (SBOM)
in CycloneDX format for the server, the web interface, and the agent, so you can see exactly which libraries are
inside. You can [check all of it yourself](docs/verify-a-release.md).

Updates get the same care. Your server refuses an update without the maintainer's signature, backs up its database
before installing one, and rolls back on its own if the new version fails its health check. Agents install only builds
that your own server signed. A new agent build goes to a pilot group first, and the rollout stops itself if updated
devices don't come back.

We measure ourselves against the Open Source Security Foundation's standards, in public. IT-Kajigger has earned the
[OpenSSF Best Practices](https://www.bestpractices.dev/projects/19083) badge and
[OpenSSF Baseline](https://www.bestpractices.dev/projects/19083/baseline-1) Level 1, and we are working toward Level 2.
Every week, [OpenSSF Scorecard](https://scorecard.dev/viewer/?uri=github.com/Slopapalooza/it-kajigger) grades how well
the repository is protected, and anyone can read the score. Our release builds meet SLSA Build Level 2, by our own
assessment.

If you find a security problem, [report it privately](SECURITY.md). We answer within a week. Once we confirm it, we
aim to release a fix within 7 days if it is critical and 30 days if it is high severity. Then we publish an advisory
that says what was wrong and credits you, unless you'd rather not be named.

IT-Kajigger is a very young project. Its first public release was in December 2026, and a reputation for trust takes
years to earn. Most of that work is still ahead of us, and we plan to do it in the open. One maintainer runs the
project today ([GOVERNANCE.md](GOVERNANCE.md)). We still need a second person reviewing the code and an independent
security assessment, and we want both. Until then, everything above is public, so you can check our work instead of
taking our word for it.

## Contents

- [RMM](#rmm)
- [Remote access (ITKJ Remote)](#remote-access-itkj-remote)
- [Admin access (just-in-time)](#admin-access-just-in-time)
- [PSA](#psa)
- [NetBox integration](#netbox-integration)
- [Administration and security](#administration-and-security)
- [Architecture](#architecture)
- [Install](#install)
- [Develop](#develop)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [License and attribution](#license-and-attribution)

## RMM

![Device list with health, utilization, pending patches, and threats](docs/images/devices.webp)

**A small Rust agent.** The ITKJ Endpoint Agent runs as a Windows service and makes a single outbound WebSocket
connection to the server; the server never connects to endpoints, so nothing has to be opened on client networks. It
reports hardware, software, patches, Defender, BitLocker, and live performance, and its tray icon lets users ask for
help with a screenshot that lands straight in a ticket.

**Self-updating, signed by you.** Agent builds roll out to a pilot group first, stop by themselves when updated
devices fail to come back, and roll back on the device if a new build does not stay up. Each server signs what it
distributes with its own code-signing certificate, and agents only accept builds from the publishers their server
named in a signed, pinned list.

**Monitoring and alerts.** Policy conditions watch CPU, memory, disk, Defender health, pending restarts, failed
patches, services, processes, event logs, and script results. Alerts can open tickets and notify by email, Microsoft
Teams, Slack, or webhook.

![Device overview with health issues, 24-hour performance, and device details](docs/images/device-overview.webp)

**Patching with approval rules.** Windows updates (through the Windows Update Agent) and third-party applications
(through Chocolatey) are scanned and installed on each policy's schedule and maintenance window. Auto-approve rules
by severity (after a deferral period), by KB, by update, or by package, and Blocked rules that stop an update
everywhere, can be global or limited to chosen policies; anything left over waits for a technician.

![Patching: Windows updates with severity, device counts, and status](docs/images/patching.webp)

**Device folders and layered policies.** Policies hold conditions, scheduled scripts, software deployment, patching,
antivirus, lockdown, remote access, Ghost Shell, desktop previews, and agent settings. Assign them globally, to a
client, or to any folder in a client's device tree; each device gets every policy above it merged setting by setting,
and its Settings tab shows which policy supplied each one. New clients start from a folder template, and new devices
land in the right folder for their type.

![Policy editor showing the conditions section](docs/images/policy-editor.webp)

**Configurations.** Bundle Windows settings under one name, like a Group Policy Object, and add the bundle to a policy
or to a single device: Wi-Fi (including enterprise networks), VPN, firewall rules, browsers (Chrome, Edge, Brave, and
Firefox), OneDrive and Office, the taskbar and File Explorer, drives and printers, domain join and naming, a rotating
local admin password, local groups, certificates, hardening, and more. Devices apply it, put it back within the hour
when something changes it, and undo it when it is removed; each device shows per configuration and per part whether it
worked and why not. Start from a ready-made security baseline, try a change on some devices before it reaches all of
them, or only have devices report what differs. Passwords are never shown again after you save them and never sit in a
device's policy.

**Compliance.** One page answers which devices meet your security requirements (encryption, firewall, antivirus,
updates, a supported version of Windows, and their configurations), what each of the others is missing, and which are
excused and why. The report prints per client for audits and cyber insurance forms.

**Microsoft Defender, ASR, and BitLocker.** Policies set Defender's protections and attack surface reduction rules
(each rule on its own, with per-device overrides), and turning protections back on, scans, and threat actions are a
click away. When a threat is found, a device can be isolated from the network except for IT-Kajigger and an allow
list. BitLocker status is collected from every device, and one list shows every Windows drive that is ready for
BitLocker but not protected yet. Turn it on per device, or let a configuration do it everywhere; the recovery key is
stored first.

![Antivirus: Defender status, protections turned off, definition age, and active threats](docs/images/antivirus.webp)

**Scripting and automation.** A script library (PowerShell, cmd, Python, or bash) runs as SYSTEM or as the signed-in
user, with variables and secrets sealed at rest, from a device, from a bulk selection, from a policy schedule, or as
a scheduled task. Jobs stream their output live. Software is deployed and kept current through Chocolatey with a
curated package catalog.

**Ghost Shell.** Background administration that never touches the user's screen, keyboard, or session: event logs
(with filters and custom views), services, printers and print queues, processes, files, disk space (what uses it, and
how to free it), the registry, and a SYSTEM terminal, all in the browser. Workspaces are time-limited, can require an
authenticator code, check that nothing changed since the technician looked before applying a change, and are recorded
in the audit log.

**Backup monitoring.** Track backup jobs by email, webhook, SNMP trap, agent script, or API, with schedules that flag
missed runs. An agent on the client's network can relay SNMP traps from the backup server over its existing
connection, so unencrypted SNMP never leaves the client's network and nothing is exposed to the internet.

**And the rest of the toolbox:** software inventory with program icons, desktop previews (off unless a policy turns
them on), device groups and saved filters, and custom fields on devices that scripts and conditions can use.

## Remote access (ITKJ Remote)

![Remote control dialog on a device page](docs/images/remote-control.webp)

Remote control is built in, using **ITKJ Remote**, a hardened, rebranded build of [RustDesk](https://github.com/rustdesk/rustdesk)
with self-hosted rendezvous and relay servers (a patched [RustDesk Server](https://github.com/rustdesk/rustdesk-server)
that runs next to IT-Kajigger in Docker, or on its own host).

- **Started from the device page.** IT-Kajigger checks the technician's role, tells the agent to arm the device for
  that one session, and opens the desktop viewer already connected. No device has a standing password.
- **Policy decides the mode:** unattended, ask the signed-in user, or ask only when someone is signed in; clipboard,
  file transfer, and audio are on or off per policy.
- **The user knows who is connecting.** The accept prompt and connection window name the technician, and both sides
  can chat during the session. The chat, the reason given, and the start and end of every session are recorded in
  the audit log and the device's activity.
- **Managed by the agent.** The agent installs, configures, updates, and removes the module where a policy allows
  remote control. Installers are signed by your server. A device in network isolation can still be reached.
- **Guests, for a while.** A link lets a software vendor's support see or control one device until it expires: they
  download the viewer from the link's page, and each session ends at its time limit, 3 hours unless you choose
  otherwise. Off until an administrator turns it on.

We've refreshed RustDesk's viewer and device window, for example a labeled toolbar, chat docked beside the remote
screen, and permissions the user can see before accepting.

![ITKJ Remote viewer with the Actions panel open and the chat docked on the right](docs/images/remote-viewer.webp)

![The device's connection window: the accept prompt with its permissions, then the chat during the session](docs/images/remote-device.webp)

### Security changes we made to RustDesk

The patches are in [`remote/client/patches`](remote/client/patches) (device module, viewer, and ITKJ Remote Support) and
[`remote/server/patches`](remote/server/patches) (rendezvous and relay).

- The rendezvous server refuses connection and relay requests without a short-lived, signed session token that
  IT-Kajigger issues for that device, and rate-limits failed attempts per address.
- Every session's permissions come from the token: the terminal, TCP tunnels, camera, remote printing, remote
  restart, recording, and blocking the user's input are off unless allowed (upstream treats an unset option as on).
- Every session also needs a one-time password set by the agent, including attended sessions, so an intercepted
  token cannot even raise an accept prompt.
- Sessions that cannot be verified end to end with the server's key are refused instead of falling back to an
  unencrypted connection.
- No fallback to RustDesk's public servers, keys, or API, and a renamed executable can no longer redirect a client to
  other servers.
- Upstream's self-updater is disabled; the module is updated only by the agent, which checks the signature.
- The viewer opens only device IDs through the server it is set up for: links naming an IP address, `host:port`,
  another server or key, or any action other than "connect" are refused.
- The device module registers no link scheme or file type, and the viewer's installer adds no firewall rules.
- Privacy mode is removed, because upstream implements it by copying a Windows system executable and injecting a DLL
  into it.
- Launch links and session passwords are no longer written to debug output.

Known limits: Windows x64 only, a desktop viewer (no browser viewer yet), and the relay server itself does not check
tokens (it only pairs connections that the rendezvous server set up). Details, setup, and test results:
[docs/remote-access.md](docs/remote-access.md).

## Admin access (just-in-time)

Users keep standard accounts. When someone needs administrator rights to install a program or change a setting, they
ask, a technician approves that one piece of work on that one device, and the device enforces the limits itself, even
when it cannot reach the server. Every admin session ends with a cleanup result: the device reports whether it could
confirm that the rights were removed.

**Ways to ask.** "Run with IT approval..." on an `.exe` or `.msi` in Explorer, the Admin Access app on the desktop, a
hotkey that asks for Technician Mode, or the Windows elevation prompt itself (see below). Technicians can also start
access from the portal, and a technician at the device can sign in at the Windows sign-in screen by scanning a QR code
with a phone and approving it in the portal.

![The Admin Access app on a user's computer: asking to run an installer with a reason and a ticket number, then the window while access is active](docs/images/jit-app.webp)

**Never the user's own account.** The user is never added to Administrators, and nothing they ask for runs as SYSTEM.
An approved program runs under a temporary local administrator made for that one session: a new account with a
random password that never leaves the device, hidden from the sign-in screen and barred from network sign-in. When
the session ends, the account and its profile are deleted. Common fixes come from a task catalog and run as fixed
operations with no administrator account at all.

![Admin sessions: running sessions with their temporary accounts and time left, and ended ones](docs/images/jit-sessions.webp)

**Evidence, kept apart.** The technician sees the file's hash, its signature, a Microsoft Defender scan, optional
VirusTotal reputation, and what Windows showed on the prompt, each labeled by where it came from. There is no "trusted"
badge, and an approval makes no claim that a program is safe.

![A request waiting for approval: what it asks for, the user's reason and ticket, and each file check with its source](docs/images/jit-request.webp)

**Rules with guardrails.** Rules can approve a known program automatically (exact hash and arguments), deny elevation
for tools attackers like to misuse, and cap how long access lasts. A rule change can be tried against past requests
before it is published, and publishing can require a second person. The server signs policies and approvals, and the
device checks them against keys it pinned on first contact, so the agent that relays them cannot forge one. One switch
stops every approval for every client, and every request, decision, and session lands in a hash-chained audit log.

**The Windows prompt route.** Off by default. A policy can add one choice to a standard user's elevation prompt,
"Request access from IT" under "More choices". The user's session waits at the prompt while IT decides, and after an
approval the user's own "Yes" lets Windows continue as a temporary administrator. Typing an administrator's password
works exactly as it always did, whether or not the module is running. It is offered on Windows 10 (21H2 and 22H2) and
Windows 11, on workgroup and domain-joined PCs, for users at the console. It is not acceptance tested on any Windows
version yet, and the portal says so on every device that offers it. Another product's credential provider, which many
remote-support tools install, keeps the route off unless a setting allows it, for one client or for all; users then ask
through the Admin Access app instead.

The design, the agent and server contract, and what the product does not claim are in
[docs/jit-admin.md](docs/jit-admin.md); which Windows configurations support which route is in
[docs/jit-capability-matrix.md](docs/jit-capability-matrix.md).

## PSA

![Ticket with public replies, an internal note, a reply by email, time worked, and SLA targets](docs/images/ticket.webp)

**Service desk.** Tickets arrive by email (IMAP or Microsoft 365 through Graph, threaded by headers or ticket number),
the client portal, the agent's tray icon, alerts, or the API. Email goes out through SMTP, Microsoft 365, or Google
Workspace, without passwords for the last two ([docs/outgoing-email.md](docs/outgoing-email.md)). Public replies, internal notes, watchers, merging,
canned replies with placeholders, categories, custom ticket and contact fields, and automatic closing of resolved
tickets.

**SLAs.** Response and resolution targets per priority, measured in business hours with holiday calendars, paused
while a ticket is on hold, with escalation emails when a target is missed.

**Time tracking.** Time is logged with each reply or with a timer, and work types carry their own rates. Timesheets
show a technician's week.

**Quotes and projects.** Quotes are sent as a link the client can accept or decline online, then become a project
(with the quote as its budget) or an invoice. Projects group tickets and track hours and money against the budget.

**Agreements and billing.** Managed-service agreements bill per device, per contact, or a flat fee, with included
hours that time is drawn down against. Recurring invoices, unbilled time and materials swept into invoices on a
schedule, purchase orders and stock, and online payment by card or ACH through Stripe with saved payment methods,
autopay, and an optional card surcharge.

![Invoice editor with lines, payments, and notes](docs/images/invoice.webp)

**Accounting sync.** Clients, invoices, payments, vendors, bills, and Stripe payouts are sent one way to QuickBooks
Online, Xero, or QuickBooks Desktop, mapped to the accounts and items that already exist there
([setup guide](docs/accounting-setup.md)).

**Client portal.** Contacts sign in with a one-time email link or a password, open and follow tickets, view and pay
invoices, answer quotes, and read the knowledge base articles shared with them.

**Documentation.** A knowledge base with version history, an encrypted credential vault (each reveal is audited,
stored authenticator seeds show live codes, and a client's passwords import from the exports of the common password
managers and browsers), domains and TLS certificates with expiry tracking, software licenses, files, and vendors, per
client. When a client moves to another provider, an encrypted export hands over its passwords as a KeePass vault, its
documentation as Markdown, and its files, and is deleted after the days you choose
([docs/client-export.md](docs/client-export.md)).

**Reports.** Time and utilization, tickets and SLAs, revenue, receivables aging, recurring revenue, device health, and
a per-client summary.

## NetBox integration

![NetBox devices for one client, shown inside IT-Kajigger](docs/images/netbox-devices.webp)

We already documented our networks in NetBox, as many other MSPs and IT teams do, and it does that job very well.
Rather than rebuild it, IT-Kajigger integrates with the NetBox you run.

Each client maps to a tenant in a standard NetBox instance. Sites, racks, devices, virtual machines, interfaces,
IPAM, VLANs, circuits, wireless, VPN, and power are listed, viewed, created, and edited inside IT-Kajigger, live
against the NetBox API, so there is no second copy to drift. Devices enrolled in the RMM are found or created in
NetBox (as devices or virtual machines) and kept up to date. NetBox is never modified or forked.

## Administration and security

- Roles with fine-grained permissions, and technicians limited to selected clients.
- Single sign-on with OpenID Connect (Microsoft Entra ID, Google Workspace, Okta, Authentik, Keycloak, and others),
  plus authenticator-app two-factor sign-in.
- API keys and a documented REST API ([docs/api](docs/api)).
- An audit log of technician actions, and an activity feed per device.
- Stored secrets (credentials, authenticator seeds, integration tokens, webhook URLs) encrypted at rest with
  AES-256-GCM under a master key you hold.
- Your logo and company details on invoices, quotes, emails, and the portal, with editable email templates.
- Data retention settings, and one-click server updates with maintenance mode, a database backup, health checks,
  and automatic rollback ([docs/self-update.md](docs/self-update.md)).
- Nightly server backups of the database and files, kept by days, weeks, and months, checked when taken and test
  restored every week, with an alert when one fails or does not run. Copies go off the host to S3-compatible storage
  or an SFTP server, encrypted with the master key, and any backup can be downloaded the same way. Restore one, or
  roll an update back, from the interface; agents come back by themselves.
- Every update is signed and checked before it installs: the server and its updater each check the release's
  signature, and agents take only builds signed by a publisher their server listed.
- Release builds meet SLSA Build Level 2 from 0.1.27 on, by our own assessment: GitHub builds them from the public
  source and signs a statement that says so, which anyone can check
  ([docs/verify-a-release.md](docs/verify-a-release.md)).

![How IT-Kajigger checks every update: the signed release, the checks the server and its updater make, and the checks each agent makes before it installs a build](docs/images/update-trust.svg)

## Architecture

| Part | Stack | Location |
|---|---|---|
| Server: API, agent gateway, background workers | Go, PostgreSQL | `server/` |
| Web UI | React, TypeScript, Vite, Tailwind (built into the server binary) | `web/` |
| Endpoint agent and tray helper | Rust | `agent/` |
| ITKJ Remote: patches, build scripts, rendezvous and relay image | RustDesk fork | `remote/` |
| Docker Compose deployment and updater | | `deploy/` |

The server is a single binary that serves the UI, the API under `/api/v1`, and the agent WebSocket. The agent and
server contract is [docs/agent-protocol.md](docs/agent-protocol.md).
[docs/architecture.md](docs/architecture.md) names every part, everyone who acts on it, and every way in.

## Install

Requirements: a Linux host (x86-64, 2 GB of memory or more), and for production a host name for HTTPS. IT-Kajigger can
get and renew its own certificate from Let's Encrypt ([docs/https.md](docs/https.md)), or sit behind a
TLS-terminating reverse proxy. For the infrastructure pages, a NetBox 4.5 or later instance with an API token that has
write access.

### With the install script

On Ubuntu 22.04, 24.04, or 26.04, Debian 12 or 13, RHEL, Rocky Linux, or AlmaLinux 9 or 10, or Fedora:

```sh
curl -fsSLO https://github.com/Slopapalooza/it-kajigger/releases/latest/download/install.sh
less install.sh                 # it runs as root: read it first
sudo bash install.sh
```

It asks for the host name and how HTTPS is handled, installs Docker from Docker's repository if it is missing, checks
the release's signature, writes `/opt/itkj` with a `.env` that holds a new database password and master key, and
starts the server. At the end it shows the setup code, which the server's first-run page asks for, and the master key
once: store the key somewhere other than the server, because no backup can be read without it.
`sudo bash install.sh --help` lists the options for an install without questions, such as
`--yes --host rmm.example.com --https builtin`. Running it again keeps every setting and changes nothing that works.

It also offers what would otherwise wait for Administration, each one optional:

- **The first administrator**, created right away, so nobody has to enter the setup code on the first-run page. The
  steps below that change the server's settings need it.
- **A Let's Encrypt certificate** now, and the switch to https, when the server holds its own certificate and its
  name already points at it. If that does not work out, the server stays on http and Administration > HTTPS finishes it.
- **ITKJ Remote's servers** on the same host: built from source there (about 12 minutes), started, and connected.
  Running the script again after an update rebuilds them when the release changed them.
- **NetBox**: connect one you run, or install one on the same host, with its own database dumped every night (the
  server's backups do not include it). Its web page stays local to the host; open it through an SSH tunnel.
- **Security updates for the host**, installed automatically, and a swap file on a host with little memory.

`curl -fsSL https://github.com/Slopapalooza/it-kajigger/releases/latest/download/install.sh | sudo bash` does the same
in one line, without the chance to read it first. For a specific release, download `install.sh` from that release,
compare `sha256sum install.sh` with the checksum in its notes (that catches a damaged download, not a forged release),
and run it with `--version`.

### By hand

On a Linux host with Docker and the Docker Compose plugin:

```sh
git clone https://github.com/Slopapalooza/it-kajigger.git
cd it-kajigger/deploy
cp .env.example .env
# In .env: set POSTGRES_PASSWORD, KAJIGGER_MASTER_KEY (openssl rand -hex 32; back it up), KAJIGGER_PUBLIC_URL,
# and the two image lines from the notes of the release you install.
docker compose up -d
```

The server answers HTTP on port 8080 (`KAJIGGER_PORT`) and HTTPS on port 443 (`KAJIGGER_HTTPS_PORT`). Port 443 shows a
self-signed certificate until **Administration > HTTPS** gets a real one.

To build from source instead, leave `COMPOSE_PROFILES` empty and run `docker compose -f docker-compose.yml -f
docker-compose.build.yml up -d --build`; a source build never offers updates and carries no Windows builds, so set
`KAJIGGER_ALLOW_BUILD_UPLOADS=1` and upload them.

### After installing

Each release image carries the Windows builds made for it: the agent and tray, the admin access module, the ITKJ
Remote module and viewer, and ITKJ Remote Support. The server publishes them when it starts, signed with its own
code-signing certificate, so
there is nothing to upload. A new agent version reaches devices only when you roll it out under **Administration >
Agent updates**. The GitHub release attaches the same files.

The updater service installs later releases from **Administration > Server updates**, after a backup.

Open the public URL. The first-run page asks for the server's setup code, which the install script shows when it ends
and the server writes to its log. To see it, run this in the deployment folder:

```sh
docker compose exec kajigger /app/kajigger setup-code
```

Create the first administrator, choose MSP or single company mode, then (to set up a new server
from a backup of a lost one instead, choose **Restore a backup** on that page: [docs/self-update.md](docs/self-update.md),
"A new server from a backup"):

1. **Administration > NetBox integration**: enter the NetBox URL and token, and link clients to tenants (or import
   tenants as clients).
2. **Add device** (on the dashboard or Devices): pick the client and folder, then run the command it shows in an
   elevated PowerShell on a Windows device. The same command works for every computer of that client or folder, and
   leaves a computer that already has the agent alone, so it can run from a logon script.
3. **Automation > Policies**: review the default workstation and server policies, which apply to every device from
   the global level, and the default folders under **Administration > Settings > Device folders**.
4. Optional: set up remote access ([docs/remote-access.md](docs/remote-access.md), "Setting it up") and online
   payments and accounting (**Administration > Receivables** and **Accounting**).

[docs/user-guide.md](docs/user-guide.md) covers the everyday work from there.

A reverse proxy must allow WebSocket upgrades on `/agent/v1/ws`, pass `/remote/v1/` to the server when remote
access is used, and keep `itkj-remote-viewer:` in `frame-src` if it sets its own Content-Security-Policy. A proxy on
the same host that uses port 443 needs `KAJIGGER_HTTPS_PORT=127.0.0.1:8443` in `.env`, or the server cannot start.

The server takes the client's address (limits for sign-in and online payment, the audit log) and whether the request
came over https from the proxy's forwarding headers, and only from the addresses in `KAJIGGER_TRUSTED_PROXIES`:

- The proxy must set or append `X-Forwarded-For` and set `X-Forwarded-Proto`. A proxy that sets only `X-Real-IP`
  passes a client's own `X-Forwarded-For` along, which lets the client choose its address: for one like that, set
  `KAJIGGER_CLIENT_IP_HEADER=x-real-ip`.
- Without a proxy, set `KAJIGGER_TRUSTED_PROXIES=none`. With a proxy on another host, set its address. Left empty,
  every private address is trusted, which suits a proxy on the same host but also believes clients that Docker hands
  over from its bridge gateway (IPv6 clients of a host with an AAAA record, for example); the server logs a warning
  the first time that happens. The install script sets it for new installs.
- With a proxy on the same host, `KAJIGGER_PORT=127.0.0.1:8080` keeps plain http off the network. Docker publishes
  ports past ufw and firewalld, so a host firewall does not close it. The install script does this for `--https proxy`
  (`--proxy-address local`, the default) unless ITKJ Remote's servers run on the host too, which reach the server
  through that port.

## Develop

```sh
# Server (needs PostgreSQL; settings come from server/.env, see internal/config)
cd server && go run ./cmd/kajigger

# Web UI with hot reload (proxies /api and /agent to :8080, or to KAJIGGER_API in web/.env.local)
cd web && npm ci && npm run dev

# A simulated fleet that speaks the real agent protocol. It keeps its device keys in the user's cache folder; run again
# with -forget-keys to see computers that wait to be confirmed.
cd server && go run ./cmd/fakeagent -deploy <deployment ID from Add device> -prefix DEMO -count 8

# Demo clients and matching NetBox data (sites, racks, devices, VMs, IPAM)
cd server && go run ./cmd/devseed

# The browser-only demo with fictional data, as GitHub Pages serves it (docs/demo.md)
cd web && npm run build:demo && npm run preview:demo

# Agent, tray helper, and admin access module (Windows, MSVC toolchain)
cd agent && cargo build --release
```

A development server publishes builds of its own only with `KAJIGGER_ALLOW_BUILD_UPLOADS=1`.

`itkj-agent run --safe` runs the agent in the foreground without changing Defender, the firewall, installed
software, or power state; use it on a machine you care about. More in [agent/README.md](agent/README.md).

## Documentation

| Document | What it covers |
|---|---|
| [docs/user-guide.md](docs/user-guide.md) | Everyday work: adding devices, updates, tickets, invoices, and the actions that can do damage |
| [docs/architecture.md](docs/architecture.md) | How the parts fit together, who acts on them, and every interface |
| [docs/agent-protocol.md](docs/agent-protocol.md) | Enrollment, the WebSocket protocol, job kinds, policy format, self-update, signing, Ghost Shell, SNMP relay |
| [docs/api](docs/api) | REST API reference for PSA, billing, RMM, admin access, NetBox, reports, and the server itself |
| [docs/remote-access.md](docs/remote-access.md) | ITKJ Remote design, setup, code signing, and test results |
| [docs/jit-admin.md](docs/jit-admin.md) | Just-in-time admin access: design, agent and server contract, and limits |
| [docs/jit-capability-matrix.md](docs/jit-capability-matrix.md) | Which Windows configurations support which admin access route |
| [docs/https.md](docs/https.md) | HTTPS handled by the server itself, with Let's Encrypt |
| [docs/configurations.md](docs/configurations.md) | Configurations: named bundles of Windows settings applied by policy or to single devices |
| [docs/client-export.md](docs/client-export.md) | Handing a client's passwords, documentation, and files over to another provider |
| [docs/ghost-shell.md](docs/ghost-shell.md) | Ghost Shell design and safety rules |
| [docs/single-company-mode.md](docs/single-company-mode.md) | What single company mode hides and keeps, and switching between modes |
| [docs/self-update.md](docs/self-update.md) | Releases, one-click server updates, server backups, and updating by hand |
| [docs/threat-model.md](docs/threat-model.md) | What each kind of attacker could do, what stops them, and which test proves it |
| [docs/building.md](docs/building.md) | Building every part, and how its libraries are chosen, fetched, and tracked |
| [docs/development.md](docs/development.md) | How the code is written and checked: what AI does, what a person decides |
| [docs/verify-a-release.md](docs/verify-a-release.md) | Checking a release yourself: its signature, where it was built, and what it is made of |
| [docs/accounting-setup.md](docs/accounting-setup.md) | Connecting QuickBooks Online, Xero, or QuickBooks Desktop |
| [docs/demo.md](docs/demo.md) | The browser-only demo: how it is built and how to update its data |
| [agent/README.md](agent/README.md) | Building, installing, and how the agent is put together |

## Contributing

Bug reports, ideas, and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) says how to report a bug, how to
send a change, and what a change needs. [GOVERNANCE.md](GOVERNANCE.md) says who runs the project. For a security
problem, see [SECURITY.md](SECURITY.md) instead.

## License and attribution

IT-Kajigger is licensed under the GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)).

The PSA data model and several workflows are adapted from [ITFlow](https://github.com/itflow-org/itflow) (AGPL-3.0).
ITKJ Remote is a modified version of [RustDesk](https://github.com/rustdesk/rustdesk) and
[RustDesk Server](https://github.com/rustdesk/rustdesk-server) (both AGPL-3.0); see [remote/NOTICE](remote/NOTICE).
IT-Kajigger is an independent project and is not affiliated with or endorsed by ITFlow, NetBox Labs, or
RustDesk. NetBox is used through its public REST API and is not modified or redistributed.

Software logos come from [Simple Icons](https://simpleicons.org) (CC0-1.0). The logos are trademarks of their owners,
are shown only to identify their products, and do not imply endorsement; see
[docs/software-icons.md](docs/software-icons.md).
