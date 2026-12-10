# TODO

Planned work that is not scheduled yet.

## ITKJ Remote Viewer: more than one IT-Kajigger server

Today the viewer works with one IT-Kajigger server: the one it was built for, or the first one a technician confirmed.
Links from any other server are refused until `ITKJ-Remote-Viewer.exe --forget-server` is run, so a technician who
works with two servers (for example a lab and production) has to switch back and forth.

Plan (viewer only; links already carry their server and key, so the IT-Kajigger server does not change):

1. Keep a list of servers (rendezvous address and key) instead of one. The server a viewer is set up for today moves
   into the list.
2. A link from a server on the list, with its key, opens as today.
3. A link naming a new server asks first, like the first-server question today, naming the servers already kept;
   No is the default. The server is kept only after it proves it holds the key (patches 0071, 0094).
4. A kept server with a different key is refused; the message names the command that forgets that one server.
5. A device ID typed by hand goes through the server whose link last opened that device; with no such link, through
   the only kept server; otherwise it is refused with "start the session from IT-Kajigger".
6. `--forget-server` forgets all servers, `--forget-server <server>` one. Both show their result in a window: the
   viewer is a windowed program, so text it prints never reaches the console.
7. At most 10 servers.
8. A viewer built for one server (`build.ps1 -PinRendezvous`) stays limited to that server.

Trade-off: a viewer that is already set up refuses links from unknown servers without asking today. After this
change it asks instead, the same question every new viewer already asks about its first server.

Work: `src/itkj.rs` and its callers in `src/client.rs`, unit tests (list, migration, each refusal, typed IDs), a new
client patch and README row, `remote/VERSION` 1.5.3-itkj.11; docs in `docs/remote-access.md` (viewer and security
sections) and `docs/api/rmm.md` (viewer paragraph); a GitHub Actions build; a test with one viewer and two servers;
ship in the next IT-Kajigger release.

## ITKJ Remote Viewer: custom zoom steps of 5%

The - and + buttons next to the custom zoom slider change the zoom by 1% (`nudgeScale` in
`flutter/lib/common/widgets/custom_scale_base.dart`). They should move to the next multiple of 5 instead: from 102%,
+ goes to 105% and - to 100%; from 100%, + goes to 105% and - to 95%. Still within 5% to 1000%, and the slider still
moves in 1% steps. A small client patch, with a test for the rounding (exact multiples, values in between, both
limits).

## ITKJ Remote: the session survives switching users

Switching users on the device ends the remote session, and the technician has to start a new one from IT-Kajigger.
Likely cause: the module's host process moves to the new console session, which drops the connection, and the
viewer's automatic reconnect is refused because the one-session password and token from arming are used or past the
arming time.

Plan:

1. Reproduce on a lab device with two local accounts: switch user, sign out and in, lock and unlock, and an RDP
   connection taking over the console. Note which ones drop the session, from the module's and the agent's logs.
2. Use the reconnect mechanism planned for "Restart remote device" (`docs/remote-access.md`, Safe Mode restart):
   IT-Kajigger keeps the session open in a "reconnecting" state; the agent, which is already told about session
   changes, arms the module again for the same session with a new password and token; the viewer says "The device
   switched users, reconnecting..." and reconnects without a new link.
3. Consent: with "ask the signed-in user", the newly signed-in user is asked again, since they did not accept the
   session, and the technician sees who is being asked. At the sign-in screen the session continues as the policy
   allows with nobody signed in.
4. A time limit for the reconnect (for example 2 minutes), after which the session ends as today, with the reason.

Building this mechanism also gives "Restart remote device" a restart that reconnects.

## Ghost Shell printers: the signed-in user's printers, with status, queue, and job actions

The Printers panel lists only printers installed for the whole computer, because the agent runs as SYSTEM. Printers a
user mapped for themselves (`\\printserver\printer`) live in that user's profile and do not show, and when one is the
user's default printer, no default shows for that user at all.

Plan:

1. The tray, which runs as the signed-in user, lists that user's printers through Windows with the user's own
   sign-in: name, print server, status, and job count, and which one is the default.
2. The panel shows them with the computer's printers, marked with the user they belong to. Each signed-in user with a
   running tray adds their own.
3. The queue and the job actions (pause, resume, restart, cancel) for a user's printer run through that user's tray,
   with the same permits and audit as for the computer's printers.
4. Where no tray runs (the server policy turns it off, or it was closed), the agent still lists the user's printer
   connections from their loaded profile in the registry, without status, queue, or actions.
5. The agent itself never opens a `\\server\printer` connection: as SYSTEM, Windows would sign in to that server as
   the computer, which a relay attack can use against other servers (see `agent/crates/agent/src/ghost/printers.rs`).

Work: a tray request for printers and jobs and its message to the agent (`docs/agent-protocol.md`), the registry
fallback next to `defaults_by_user`, the Printers panel in the web UI, tests, a new agent and tray version, and a test
on a device with a mapped network printer.

## Ghost Shell: Files panel

Planned in `docs/ghost-shell.md` (Files: browse, properties, hashes; staged upload, download, rename, delete). Points
to settle when it is built:

1. Browse local drives as SYSTEM, with paging and sorting for large folders and long paths. Works with nobody signed
   in, unlike file transfer in ITKJ Remote, which runs in the user's session.
2. Properties: size, times, attributes, owner, file version, and the digital signature; SHA-256 on request.
3. Reparse points (junctions, symbolic links) are shown with their target and never followed without a click.
4. Network paths (`\\server\share`) and mapped drives are refused: as SYSTEM, Windows would sign in to that server
   as the computer (the same relay risk as printers).
5. Download and upload with a size limit, streamed through the agent's connection; uploads go to a staging folder
   first and move into place only when the target is still as expected. Every transfer is audited with its hash.
6. Writes (rename, delete, upload over a file) carry the size and time or hash they expect, so a changed file is not
   overwritten or deleted.
7. Credential stores are not downloadable: the registry hive files and their backups under
   `System32\config`, `ntds.dit`, and similar files. They are listed, not read.
8. Policy: `ghost.read` / `ghost.write` gain `files`, so a policy can allow browsing without writes.

## Ghost Shell: Registry panel

Planned in `docs/ghost-shell.md` (Registry: browse, search a key, values; write and delete with the value it
expects to replace). Points to settle when it is built:

1. Roots: HKLM, HKU (loaded profiles labeled with the user's name, so a signed-in user's HKCU is easy to find), HKCR,
   HKCC; the 32-bit view (WOW6432Node) as well as the 64-bit one.
2. Values with their types: strings, expandable and multi-strings, DWORD and QWORD in hex and decimal, binary as hex,
   with a size limit; keys the agent cannot open show "access denied".
3. Search under a key by key name, value name, or data, with a time and result limit, and cancelable.
4. Never read `HKLM\SAM` or `HKLM\SECURITY` (password hashes and stored secrets), and mask secrets stored in plain
   values such as the automatic sign-in password (`Winlogon\DefaultPassword`).
5. Writes: create a key, set, rename, or delete a value, delete a key. Each carries the value it expects to replace,
   exports what it replaces first so the change can be undone from the audit entry, and is audited with before and
   after.
6. Policy: `ghost.read` / `ghost.write` gain `registry`.

## Email alert monitoring for hardware (RAID controllers, Dell iDRAC, HPE iLO, Synology, and more)

Many devices without an agent report problems only by email: RAID controller managers, server management
controllers, NAS units, UPS cards. IT-Kajigger should turn those emails into alerts, with templates so that each new
email sample can extend the supported devices.

Plan, building on backup monitoring, which already gives each monitor its own email address (an alias of a ticket
mailbox), offers incoming email to monitoring before ticketing, and reads results with rule sets and a rule tester:

1. A template per device family, as data files in the repository: what identifies its emails (sender, subject),
   how to read severity (critical, warning, information, recovered), which fields to extract (device name, service
   tag or serial number, IP address, component, message) with patterns, and a deduplication key.
2. Email samples for each template kept in the repository (redacted), with tests that run every template against
   its samples. Supporting a new device means adding samples and a template, and the tests prove it.
3. Matching an alert to a device: a monitor for one device, or the extracted name, serial number, or IP address
   matched against IT-Kajigger devices and NetBox devices (management controllers and NAS units are often only in
   NetBox). Unmatched alerts go to the client of the monitor.
4. A "recovered" email closes the open alert it matches; repeats of an open alert count on it instead of opening new
   ones; alerts can open tickets like other alerts.
5. Emails from a monitored sender that no template reads are kept as "unread samples", with a button to start a
   template from one in the rule tester. Admins can add their own templates the same way.
6. Optional "no email in N days" warning for devices that send regular status emails, as backup monitors do.
7. First templates, as samples allow: Dell iDRAC, HPE iLO, Synology DSM, Broadcom (LSI) MegaRAID, Microchip
   (Adaptec) maxView. The same templates could later read SNMP traps through the existing trap relay.

## Agent installers: show an enrollment token's install command again

An enrollment token and its install commands are shown once, when the token is created; the server keeps only a
hash of the token (`enrollment_tokens.token_hash`). A technician who closes the dialog has to create a new token.

Plan:

1. Also keep the token sealed with the server's vault (`token_enc`, like stored credentials), next to its hash.
2. Administration > Agent installers gets "Show install command" on each active token. The command is built at that
   moment from the current server address, so after a switch to HTTPS or a new name it shows the new address.
3. Only technicians who may create tokens can show them; every showing is audited. Expired, used-up, and revoked
   tokens cannot be shown.
4. Tokens created before this change have only a hash and cannot be shown; the dialog says so and offers to create a
   replacement with the same settings.
5. `crud.Scrub` already drops `*_enc` columns from lists; the token leaves the server only through the new endpoint.

Trade-off: a token stays readable on the server for its lifetime instead of only at creation, so expiry dates and
use limits matter more. New tokens could default to an expiry (for example 30 days).

## Patching: delayed auto-approval for every update, and patch groups (Testing, General Release)

Today a patch policy's Deferral holds auto-approved Windows updates for a number of days after their release
(`defer_days`, Patching section of a policy). Third-party app updates install as soon as a scan finds them, an
update with no release date is not held at all, and every device under a policy gets an update on the same day.

Plan:

1. The delay covers every automatic approval: third-party app updates too, counted from when IT-Kajigger first saw
   the update on any device when it has no release date, and per package version, so a new version starts its own
   delay. Definitions stay exempt. A technician's approval and an Auto approve rule for one update still take effect
   at once.
2. Patch groups, defined once for all clients under Patching > Groups, in order. Defaults: Testing, then General
   Release. Each later group has a delay ("7 days after Testing") and a gate: the update installed on at least a set
   number of devices in the group before it (default 1) and failed on none.
3. A device's group comes from its policy (`patching.group`), so a folder or a policy can make a set of devices
   Testing, and a device override can move a single device. Devices without a group are in the last one.
4. The first group gets an update when the policy's deferral ends. Each later group gets it when its delay since the
   group before has passed and the gate holds, so updates move through the groups in order. The gate is checked
   on a timer as well as on scans, since it can open without a new scan.
5. A failure in an earlier group holds the update for the later groups and raises an alert, with "Release anyway"
   and "Block" next to it. A technician can also move an update on to the next group early.
6. The Patching page shows where each update is, for example "Testing: installed on 4 of 5; General Release in
   3 days", or "Held: failed on PC-12".
7. The gate counts devices of all clients, since an MSP's own Testing devices test for everyone; a group can instead
   require Testing devices of the same client, for clients with their own line-of-business software.

Trade-off: updates reach General Release later than today, by the Testing delay. Critical security updates may need
a shorter path: an option per severity to skip the later groups' delays once the gate holds.

Work: a table of when each update and package version was first seen; group definitions and their API
(`docs/api/rmm.md`); the group setting in the policy config and the policy's Patching section; the decision in
`patches.go` and `patch_rules.go` (waits on the group's delay and gate) and the timer; the alert; per-group status on
the Patching page; tests (delay from first seen, package versions, gate passes and fails, group order, device
overrides).

## Patching: install windows with an end time, set in the policy

A policy's Install window for Windows updates, and the schedule for app updates, is only a start time (daily,
weekly, or monthly at a set time). A run missed because the device was off is made up when it next comes online, up
to 24 hours later, so a laptop that was off at 18:00 can install and restart at 9:00 the next morning. Nothing keeps
a long install from running into working hours.

Plan:

1. A window has a start and an end, on chosen days of the week or a day of the month, in the device's time zone. A
   policy can have more than one (for example weeknights 22:00 to 05:00, and all of Sunday). Windows updates and app
   updates share the policy's windows unless app updates get their own.
2. Installs start only inside a window. The agent installs one update at a time and starts no new one after the end;
   the one in progress finishes, since Windows cannot stop an install safely. The rest wait for the next window.
3. Restarts happen only inside a window. An install that finishes after the end leaves the device "restart pending"
   until the next window, unless the policy says to follow the restart setting anyway.
4. Missed windows wait for the next window by default. A policy setting catches up outside the window after a number
   of missed windows (for laptops that are never on at night); the signed-in user still gets the restart warning
   with the policy's delay and message.
5. Time zone: the device's own by default, or a fixed zone set in the policy (for example servers on UTC).
6. The device page and the Patching page show when the next window opens. A technician's "Install now" ignores the
   windows, as it does today.

Patch groups (see the entry above) get different windows through their policies.

Work: a window type in the policy schedule (`Schedule` in `policy.go`) with validation; the scheduler's due check and
missed-window rule; a deadline on the install job (`docs/agent-protocol.md`) so the agent stops starting updates and
holds the restart, which needs a new agent version; the window editor in the policy's Patching section and app update
settings; next-window display; tests (windows across midnight, daylight saving changes, missed windows, a deadline
reached mid-install).
