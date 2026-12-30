# Threat model

IT-Kajigger runs commands as SYSTEM on every computer it manages. This page says what each kind of attacker can do
with it, what stops them, and which test proves that. Where nothing stops them, it says so.

Written against `main` on 2026-12-29. The tests named here run on every change (`.github/workflows/test.yml`). A limit
without a test is marked "no test": it is in the code, but nothing would notice if it broke.

## The short version

| If an attacker has | They can | The main limit |
|---|---|---|
| [The server](#1-the-server) | Run anything as SYSTEM on every device it manages | None on the devices. Protect the server first |
| [An administrator account](#2-a-technician-account) | The same, through the interface | Two-factor sign-in, if it is turned on |
| [An ordinary technician account](#2-a-technician-account) | Run scripts on, and see secrets of, the clients it can reach | Its role and its list of clients |
| [A client contact's portal account](#3-a-client-contact) | See that contact's tickets, and for managers and billing contacts the client's invoices | One client, no devices |
| [A managed device](#4-a-managed-device) | Read every secret sent to that device and lie about its own state | Reports are filed under the device's own key |
| [A standard Windows account on a device](#5-a-standard-windows-user) | Ask for help or for admin access | Windows permissions on the agent's folders and pipes |
| [The network path](#6-the-network-path) | Nothing over HTTPS. Everything over plain HTTP | HTTPS |
| [The release key or the GitHub account](#7-the-release-key-or-the-github-account) | Little with one of them. With both, ship a malicious update | The key is never on GitHub |

## 1. The server

Whoever controls the server controls every device it manages. **Jobs are not signed.** The agent runs a script
because its server sent it, so a compromised server can run any script as SYSTEM on every connected device. No setting
changes this.

They can also read every stored credential: the database holds them encrypted, and the server holds the key.

What still holds:

- **A copy of the database or of a backup is not enough to read credentials.** They are sealed with the master key,
  which is in the server's `.env` and never in a backup. Off-host backup copies are encrypted under it too
  (`TestCopyNeedsTheMasterKey`). Client names, tickets, and documents in the database are not sealed.
- **The server container cannot install a server version of its choosing.** The updater, the only part with access to
  Docker, checks the release signature itself and refuses an older version (`TestNoDowngradeAndNoForeignSignature`).
- **The server container cannot delete the last backup.** The updater keeps the newest one whatever it is asked
  (`TestBackupRequestsPinAndDelete`). Someone with root on the host can delete everything.

Agents install only builds from publishers on a list they pinned, and grants of admin access are signed. Neither
helps here: the server holds the keys for both.

**What to do:** treat the server like a domain controller. Keep it off the open internet where you can, patch its
host, limit who can sign in to that host, keep `.env` and the backups apart, and set up off-host copies.

## 2. A technician account

Three roles come built in, and administrators can make their own.

| Role | Can | Cannot |
|---|---|---|
| Administrator | Everything, for every client | |
| Technician | Run scripts as SYSTEM, open remote sessions and Ghost Shell, edit policies, reveal credentials and BitLocker keys | Change accounts, roles, or settings; delete tickets; approve admin access |
| Read-only | See tickets, billing, documentation, and devices | Change anything, run anything, or reveal a secret |

A technician account reaches all clients unless an administrator limits it to some. So one stolen technician account
without that limit can run a script on every device.

What limits a stolen account:

- **The role**, checked for each API route (`TestCheckRoute`). A write that has no permission assigned needs an
  administrator, and a test fails when a new one is added without a decision (`TestEveryWriteRouteHasAPermission`).
- **The list of clients**, checked on the record, the query, and the body of a request (`TestCheckBodyClients`,
  `TestRemoteReviewSessionClientCheck`). Not every kind of record has its own test.
- **Guessing the password.** Five wrong tries per address and account in ten minutes, 30 per address, 20 per account.
  An account on hold still accepts addresses it signed in from before, so an attacker cannot lock its owner out
  (`TestLoginLimiterPerAddressAcrossEmails`, `TestLoginHoldKeepsKnownAddresses`). Passwords are stored with argon2id.
- **Sessions** end after 12 hours without use by default, and after 30 days at most (`TestSessionEndsWithoutUse`).
- **A stolen session** cannot change the password, add an authenticator, make an API key, or make a client export
  without the password, or a recent sign-in for accounts that use only single sign-on
  (`TestAPIKeyNeedsIdentity`, `TestTOTPSetupNeedsIdentity`, `TestExport`).
- **Client exports** hold everything stored for one client. Only administrators can make them until a role gets the
  permission, and API keys cannot make, open, or delete them (`TestExport`). The file and its keys are deleted after
  30 days at most (`TestExpiry`). Until then, a stolen session of someone with the permission can download the file
  and show the keys.
- **API keys** carry their owner's role and skip the second factor. They cannot open Ghost Shell or approve admin
  access (`TestGhostShellGrants`, `TestIntegrationJIT`), but they can run scripts.

What does not:

- **Two-factor sign-in is optional**, and no setting requires it for everyone. Each technician turns it on, or the
  identity provider enforces it with single sign-on.
- **The audit log records actions; it does not stop them, and it is not proof against an administrator.** No route edits
  or deletes an entry. An administrator can shorten how long entries are kept, to a year at the least, or restore an
  older backup, which replaces everything after it.

**What to do:** use single sign-on that requires a second factor, or have every technician turn on two-factor sign-in.
Limit each technician to the clients they work for. Keep administrators few, and give scripts their own account and
role rather than an administrator's API key.

## 3. A client contact

A contact signs in to the portal with a link sent by email, or with a password they set there.

They can open tickets and follow their own. Contacts marked as managers see all of their client's tickets, except those
opened by monitoring. Managers and billing contacts see invoices and quotes.

- Internal notes, internal files, unshared articles, and colleagues' tickets stay hidden (`TestPortal`).
- Every query uses the client of the signed-in contact, never one from the request. No test signs in contacts of two
  clients and compares.
- Portal sessions and technician sessions are separate, so a portal session opens nothing in the technician API (no
  test).
- Sign-in links work once, for 30 minutes (`TestPortal`). Changing a contact's email address ends their sessions
  (`TestContactPortalGrant`).

There is no second factor. Whoever reads the contact's email can sign in as them.

## 4. A managed device

Someone with administrator rights on a managed computer has the agent's key, and can be that device.

They can read everything sent to it: scripts, and the secrets of the configurations assigned to it, such as Wi-Fi
passwords. Some of those are shared with other devices. They can also report false data about that device.

- **They cannot report as another device.** The device comes from its key, not from what the message says
  (`TestGhostStateBoundToDevice`, `TestRemoteReviewReportsStayOnTheirDevice`).
- **They cannot fetch a secret or file that is not assigned to the device** (`TestConfigurations`, `TestFileLibrary`).
- **They cannot take over a device the server knows** by copying its name and machine ID; that enrollment waits for a
  technician (`TestEnrollKnownDeviceWithoutProof`). The exception is a record less than an hour old whose key was
  never used.
- **Size and rate limits** bound what one device can make the server store (`TestBoundEventData`,
  `TestHelpRequestBudget`).

**Fake devices.** The deployment ID in an installer is not a secret. With manual approval, the default for new
installations, a new device can do nothing but wait (`TestReviewPendingAgentFrames`). With automatic approval it is
trusted at once and receives what a real one would, configuration secrets included. New devices are limited per address
and per deployment (`TestEnrollConnectedDevice`).

**What to do:** keep approval manual. Treat a custom field that scripts can write as untrusted input: any device of that
client can set it.

## 5. A standard Windows user

A user without administrator rights can read the agent's public folder, use the tray, ask for help, and ask for admin
access.

- They cannot read or change the agent's data, scripts, or logs. The service refuses folders planted before it was
  installed (`planted_entries_in_the_data_folders_are_refused`).
- They cannot stand in for another user, or for the service, on the tray's pipe
  (`a_tray_connects_is_identified_by_windows_and_answers`, `the_name_cannot_be_served_twice`).
- They cannot use the admin access module's internal pipes (`real_pipes_have_the_contract_dacls`), or present someone
  else's identity on the one they may use (`ui_callers_must_allow_impersonation_and_present_their_own_token`).
- They cannot make a grant of admin access. The module checks its signature, and that it is for this device and this
  start of Windows (`every_common_check_refuses`).

An approved program runs as an administrator, and the module cannot make it harmless. [jit-admin.md](jit-admin.md)
says what an approval covers.

## 6. The network path

Over HTTPS, someone between the device and the server can block traffic and see which server is used, but not read or
change what is sent.

- The agent accepts certificates from the public authorities and from the ones Windows trusts on that computer. A
  company that inspects TLS traffic with its own authority can therefore read and change the agent's traffic, jobs
  included. The agent does not pin the server's certificate.
- Downloads must come from the agent's own server (`download_urls_must_stay_on_the_server`), and once the agent holds
  a publisher list, a build must carry a signature from it (`a_refused_build_is_deleted_and_reported`). Only the
  server's key can replace that list (`a_pinned_list_is_only_replaced_by_one_its_key_signed`).
- Remote sessions are encrypted between the technician and the device, and the relay cannot read them
  ([remote-access.md](remote-access.md)).

**Plain HTTP has none of this.** Anyone on the path can read the device's key and send it jobs. The agent refuses to
install over plain HTTP unless told otherwise (`plain_http_needs_a_flag_unless_it_stays_on_this_computer`), but a server
also answers on HTTP until "HTTPS only" is turned on (`TestMiddleware`).

**What to do:** set up HTTPS before the first device, then turn on "HTTPS only" ([https.md](https.md)). Get the
first installer over a channel you trust: until the agent has its publisher list, nothing on the device checks it.

## 7. The release key or the GitHub account

A release reaches servers only when it is published on GitHub and signed with the release key, which is kept offline.

| Stolen | What it allows |
|---|---|
| The GitHub account | Changing the source and publishing files. Servers refuse a release without a valid signature. People who install from the repository without checking the signature are exposed, and so is anyone who runs a changed `install.sh` |
| The release key | Nothing by itself. It has to reach servers through the project's releases on GitHub |
| Both | A malicious update that servers accept. Installing it still takes an administrator's click, and then it controls every device of that server |

There is no way to tell servers that a key is no longer trusted.
[self-update.md](self-update.md#12-a-lost-or-stolen-release-key) says what happens when it is lost or stolen.

A flaw in a library, or in the project's own code, needs neither. Dependencies are pinned and scanned on every change,
each release lists what it is made of ([verify-a-release.md](verify-a-release.md)), and [development.md](development.md)
says how the code is checked.

## Not covered

- Denial of service by volume.
- Physical access to a device or to the server.
- Flaws in Windows, Docker, PostgreSQL, and the projects ITKJ Remote is built on.
- Whether the code has flaws nobody has found. No independent security assessment has been done yet.

Found something this page gets wrong? [SECURITY.md](../SECURITY.md) says how to report it.
