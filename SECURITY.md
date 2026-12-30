# Security policy

IT-Kajigger runs scripts as SYSTEM on managed devices, stores client credentials, and controls remote access, so we
take reports seriously and fix them before anything else.

## Reporting a vulnerability

Report it privately through GitHub: **[Report a
vulnerability](https://github.com/Slopapalooza/it-kajigger/security/advisories/new)** (the Security tab, then "Report
a vulnerability"). Please don't open a public issue, pull request, or discussion for a security problem.

A useful report says:

- what an attacker can do, and what they need first (an account and its role, network position, a device);
- the version (Administration > Server updates shows it) and the part affected: server, web UI, agent, tray, admin
  access module, ITKJ Remote, install script, or release process;
- the steps to reproduce it, or a proof of concept.

What to expect: an acknowledgment within a week, then updates in the advisory as the fix moves. Once a fixed release
is out, we publish the advisory and credit you, unless you'd rather not be named. Published advisories are listed [on
GitHub](https://github.com/Slopapalooza/it-kajigger/security/advisories), each with the versions it affects and what
to do.

We aim to release a fix within these times, counted from when we confirm the problem:

| Severity | Fix released within |
|---|---|
| Critical | 7 days |
| High | 30 days |
| Medium and low | With a regular release |

## Supported versions

Only the latest release gets security fixes. Servers update themselves from Administration > Server updates, and
agents follow their server's rollouts, so staying current is one click.

## Scope

In scope: everything in this repository, including the patches in `remote/` that change ITKJ Remote, and the
releases built from it. Out of scope: weaknesses in the upstream projects themselves (report those to them; tell us
too if IT-Kajigger is affected), attacks that need an administrator account or control of the server, and denial of
service by volume.

Some addresses are chosen by administrators and reached by the server: notification channel webhooks, code signing
timestamp services, off-site backup storage. These may be on private networks by design (an on-premises chat server, a
NAS). The server refuses link-local addresses for them, where cloud hosts answer metadata requests, and notification
channels and timestamp services also refuse loopback addresses.

## What an attacker could do

[docs/threat-model.md](docs/threat-model.md) goes through each kind of attacker, from a stolen technician account to a
compromised server, with the limits that hold and the ones that don't. [docs/architecture.md](docs/architecture.md)
lists every part and every way in, [docs/development.md](docs/development.md) says how the code is written and
checked, and [GOVERNANCE.md](GOVERNANCE.md) who has access to what.

## How releases are protected

Each release's `release.json` lists the exact server and updater images by digest. The maintainer signs it offline
with the project's release key, which is never stored on GitHub, and servers install only releases whose signature
matches the key built into them. Agents install only builds that their own server signed, from publishers on a list
they pinned at install. [docs/self-update.md](docs/self-update.md) has the details and a diagram.
