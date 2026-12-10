# itkj-jit-broker

The endpoint side of JIT admin (`docs/jit-admin.md`). One program, `itkj-jit-broker.exe`, is the privilege broker
service, the lifecycle supervisor service, the scheduled backstop, and the installer. Standard users stay standard;
the broker grants administrator rights for one approved piece of work at a time and takes them away again, and it
enforces that locally, even when the server is unreachable.

## Modes

| Command | What it does |
| --- | --- |
| `service broker` | `ITKJJitBroker`: serves the UI, logon, and agent pipes; evaluates requests; redeems grants; runs leases |
| `service supervisor` | `ITKJJitSupervisor`: reads the journal and ends temporary-account leases without the broker |
| `sweep` | The scheduled backstop (`\ITKJ\JIT cleanup` every 5 minutes and at startup, plus one task per lease) |
| `install [--qr-login]` | Data folder, services, backstop task, UI Run entry, context-menu verbs, Credential Provider (only with `--qr-login`), the UI's notification app ID |
| `repair [--qr-login]` | Rewrites only the backstop task, UI Run entry, context-menu verbs, Credential Provider (removed without `--qr-login`), install state, and the UI's notification app ID, then starts a stopped service (the supervisor first); never drains or stops the services; fails when the programs or services are missing or a service does not start |
| `uninstall` | Ends every lease, removes the module's accounts, unregisters everything it registered; keeps the data folder while closures are not acknowledged by the server or a profile folder waits for a restart. When nothing is left to report, it first has the broker retire its key (waiting up to 30 seconds for the server), so turning admin access on again is trusted on first use instead of held as "key changed" |
| `prepare-update` | No new work, waits for open leases (at most 30 minutes), stops both services |
| `status` | One JSON object: the inventory section `jit` (contract 4.1) plus details |

`desktop-acl grant|revoke <logon-sid>` and `idle-probe` are internal: the broker starts them as SYSTEM inside a user's
session, to give a lease's logon SID access to that session's desktop (then take it back) and to read the session's
idle time. They run as SYSTEM with every privilege removed from their token, without a console, and with process
mitigations. The broker tries the strongest setup first (Administrators and the service SIDs deny-only, no dynamic
code, no child processes, plus no extension points, no remote or low-label images, System32 first for DLLs). If a
helper dies before its own code runs (for example `STATUS_DLL_INIT_FAILED`) twice in a row, the broker steps down one
setup, down to module 0.1.28's (privileges removed, base mitigations only). It keeps the setup that works, tries the
strongest again an hour after a step down, and sends one `helper_token_fallback` warning per weaker setup naming the
setups that failed. A failure every setup shares (an exhausted desktop heap) changes nothing.

The per-session UI is replaced after an update: the broker ends UI copies the update renamed aside (`*.old` in the
program folder) when it starts, and answers a UI of another version with `replace` in `hello`, then starts the
installed UI in that session once the old one has exited.

## What a lease is

1. A user asks (context menu, UI, catalog, Technician Mode palette). The broker learns who asks from the pipe
   connection, never from the message.
2. Evidence: the file is opened without following links and without letting anyone write or delete it, hashed on
   that handle, and checked for a protected location (every folder above it writable only by SYSTEM, Administrators,
   TrustedInstaller, or a trusted owner). Anything else is copied into the broker's staging folder and hashed again.
   Signature, version resource, Zone.Identifier, a Defender scan, and posture are recorded separately; nothing is
   collapsed into a "trusted" verdict.
3. Local decision from the signed policy: halt, hard denies, guardrails, a detection, or an automatic rule that names
   the exact digest and arguments (or, for a task, the catalog item). A catalog item never approves itself, nothing
   is approved automatically when part of the argument text was hidden or shortened for approvers, and an automatic
   start runs in the program's own folder unless the rule names another. A rule approves only the routes it lists, so
   a rule that lists no routes approves nothing. Everything else goes to the server.
4. A technician's approval arrives as a `decision`, which authorizes nothing by itself. Run now (online only) opens
   the file again, measures it, scans it again when the last scan is more than 10 minutes old, and sends an `attempt`
   naming the decision's slot and the manifest v2 digest. The server answers with a grant signed for that attempt
   alone, redeemable for at most 60 seconds. The grant, or a local automatic approval, is checked again right before
   use and consumed in the journal before anything changes. Every grant gets exactly one `grant_state` (`consumed` or
   `void`), journaled before it is sent; the first fate is final.
5. An elevated application runs under a new local administrator account made for this lease alone (random 32-byte
   password that never leaves the broker, hidden from the sign-in screen, network, RDP, batch, and service logon
   denied, account expiration as a backstop), launched into the user's session through the account's elevated token,
   with desktop access for that logon only, a controlled environment, created suspended inside a job object that
   forbids breakaway and kills on close. The token must be a full administrator token (full elevation type, high
   integrity or above, Administrators enabled), and its logon ID is journaled.
6. Countdown warnings at 5 and 1 minutes, a notice at the deadline, and closure at the deadline plus grace. Closure
   reports two things apart. Access closure is the security fact: the job terminated, processes ended, sessions logged
   off, the account disabled, Administrators membership, logon rights, and desktop access removed, and a released
   credential closed. The lease is `access_closed` only when every check passed; otherwise `closure_unverified`, an
   access incident retried every minute by the broker and the supervisor. Disposal is maintenance: the account,
   profile, staging folder, and backstop task deleted, retried every 10 minutes and marked `intervention` after 7
   days. A disposal step that fails (a profile folder held open, a registry hive a killed broker never unloaded) never
   makes access unverified; a profile Windows still holds is removed at the next restart, with one warning.

A `revoke` of a lease the broker has no record of (its journal was lost) is journaled, so a later grant naming that
lease is refused; one worker then runs the sweep for orphaned temporary accounts for every such revoke waiting (at most
32) and answers each with a short closed, unverified `no_record` lease envelope (contract 4.3), once per lease and
broker run. The server drops those answers while the broker's key is held, so when the key is approved the broker
forgets them, and the revokes the server sends again are answered afresh. A `revoke` of a grant is journaled whether or
not the broker has seen that grant, so a grant frame that arrives after its revoke is refused, also after a restart, for
the rest of the boot (contract item 82). A revoke the journal cannot write still refuses: it is kept in memory and
written first when the journal can be written again. The server sends every unexpired revoke again after each
`register`, which covers a broker that stopped before that; a revoke already recorded is accepted again and changes
nothing.

Profile folders are deleted by the broker's own walk, never by `DeleteProfileW`'s: the folder is locked to SYSTEM
(owner and the folder's own DACL only, nothing inside changes) and moved into the trash, or, when it cannot be moved,
removed in place by handle without following links. `DeleteProfileW` runs only once the folder is gone.

Restricted tasks (service restart, print queue, DNS, DHCP, approved package install, diagnostics) run inside the
broker as typed operations with parameters picked from the policy, and leave a change receipt.

A native lease (contract 2, D27: the user's own elevation prompt continues with a temporary administrator) is tracked
by the account's SID; it has no job object. The account is created disabled before anything is released, and the
grant is held for it. One synced journal write consumes the grant and marks the credential released, before the
credential leaves the broker. The credential is closed (new random password, account disabled, both confirmed) at the
earliest of the account's sign-in (its LSA logon session), its first process, or `native_auth_s`. A credential the
provider reports `dropped` is closed first and then reported `void`; any other released credential is reported
`consumed`, once its outcome is known.

The account's first process is taken only from the process-creation watch, never from a sweep that looks a moment
later. For a program prompt it must be the file the broker held: at the held path, with the held file's identity,
and not renamed since it started. Anything else ends every process of the account and raises a critical alert. The
native route runs only while that watch runs: without it a prompt is refused (`unsupported_route`) and falls back to
the hand-off.

## Trust in its own files

The broker and the supervisor refuse to start unless `%ProgramData%\ITKJ`, the data folder below it, and every file
they read (key, pins, state, policy, journal, heartbeat, control file) are owned by SYSTEM or Administrators and
changeable by nobody else. `install`, `prepare-update`, and `uninstall` talk to the running broker only through a
control file in that folder; custom service controls are ignored, and the services carry a DACL that lets ordinary
users only query them.

## Crash safety

The journal (`%ProgramData%\ITKJ\JIT\journal`) lists every account before it is created, records every process
start before it happens, and records grant consumption before any mutation; each record is flushed to disk first. A
torn last record is ignored (its mutation never started); damage anywhere else stops new privileged work until the
next restart repairs it. The supervisor and the sweep read the same journal and close what is due under a shared
lock, recording their steps in `cleanup.jnl`. When the broker starts, every lease an earlier broker left open is
closed and verified (its programs already ended when that broker's job handles closed). A native lease's account is
disabled before anything else; an exchange whose outcome was never journaled is settled `authenticated` when the
account has a logon session and `unconfirmed` otherwise, and its grant is reported `consumed`. A grant held for an
account that was never released is reported `void`. An attempt whose grant was consumed is never reported stale: the
consumption record ends it. A temporary account is
identified by the SID the journal recorded, never by its comment; a lease is `verified` only once that SID no longer
resolves and is not in Administrators. An account that looks like the lease's but cannot be proved to be it is left
alone and reported as a critical closure failure.

The sweep removes an orphaned `itkjjit_` account only when the journal or the product marker under
`HKLM\SOFTWARE\ITKJ\JIT\Accounts` names its SID (or, after a crash between creating it and recording it, when the
journal listed its name and comment beforehand and the marker names the same lease). Any other `itkjjit_` account is
reported and left alone.

## Enforced versus observed

Enforced by this module (on a trustworthy Windows):

- Who may use each pipe: the UI pipe requires a signed-in user outside session 0; the logon pipe only
  `System32\LogonUI.exe` as SYSTEM in the named session; the agent pipe only the agent service's program as SYSTEM.
  Pipes are created first-instance, remote clients rejected, and no client may create further instances.
- Grant checks: signature with the pinned key under the contract 2 domain, audience, device, boot, redemption time on
  both the wall and the interrupt-time clock, single use (grant ID and nonce), revocation, policy revision, halt, key
  approval, clock rollback, the exact request, requester, logon, session, file, and arguments; the attempt and slot
  the grant answers, its route (certified here and not turned off for this Windows build), adapter and enforcement
  revisions, evidence bounds, and the manifest v2 digest.
- Offline automatic approvals stay inside the rule's `start_by` and `finish_by` (the lease deadline is capped by it)
  and its launch count (`max_launches`, 10 when the rule does not say, per rule and policy revision, counted in the
  journal across restarts). Nothing is renewed offline.
- A Technician Mode lease begins closure (deadline moved to now, closure grace with a notice) after
  `presence_loss_close_s.techmode` (120) seconds without a server connection. QR sign-in leases close this way only
  when the bundle sets `login` above 0; their hard deadline already bounds them.
- Policy checks: signature, audience, device, rollback (revision floor kept in the journal), replay, age.
- The approved file cannot be changed between the check and the start (held handle or protected staging copy).
- The program never runs as SYSTEM or as the requesting user; the user is never added to Administrators.
- Lease deadlines, on the interrupt-time clock as well as the wall clock, with the supervisor and a scheduled task as
  independent backstops; a reboot voids every unredeemed grant.
- New login grants are refused while the supervisor is not running.

Observed only (reported, not prevented):

- Child processes inside a lease's job are reported with the approval's `child_policy`; they are not individually
  approved. Strict descendant control is not available (`strict_descendants: false`), so a rule or guardrail that
  requires it denies the request, and a grant that says this device enforces its child policy is refused.
- A job object does not capture work delegated to services, scheduled tasks, WMI, or COM. In particular an MSI
  install runs mostly inside the Windows Installer service, outside the job.
- A full administrator (an elevated application or a QR technician sign-in) can act outside the product: create
  accounts, services, tasks, or change security settings. Closure removes the product's account and ends what it can
  see; it cannot undo or fully detect everything such a program did.
- Technician Mode inactivity is the session's own last-input time, read every 10 seconds by a short-lived copy of the
  broker started as SYSTEM in that session (`idle-probe`, `GetLastInputInfo`). Input a program in the session
  synthesizes counts as activity, so the pause guards against a forgotten session, not against the signed-in user.
  When the idle time cannot be read, nothing pauses for inactivity.
- QR scanning is not proof that the technician is at the device.
- The native route's check of the first program comes after it starts. A different program running as the
  administrator account can act in the moment before the check, and a change made to the file before the broker held
  it is not seen. A program that ends before the broker can open it is reported unchecked
  (`native_first_process_unseen`), not stopped.
- An approval is not evidence that a program is harmless; a timer reaching zero is not proof that access was removed
  (only `closed` with `verified: true` is).

## Limits of this build

- A file with several hard-link names (Windows' own tools in `System32` are links into WinSxS) runs in place only
  when its own access rules and every one of its names are administrators' alone (D6); otherwise it is refused, never
  staged.
- Files in cloud-synced folders (OneDrive placeholders are reparse points) and on removable or network drives are
  refused; the user moves them to a local folder first.
- `software.install` applies `require_scan` and `deny_on_scan_unavailable` to the package's scan as for elevated
  applications: a package that could not be scanned is never installed on a local automatic approval alone.
- `.msi` requests may carry only UI switches (`/qn /qb /passive /norestart /quiet`) and public `NAME=value`
  properties; transforms, patches, and logging to files are refused.
- The working folder of a request must be in a protected location (a writable one would let a user plant DLLs the
  elevated program loads).
- Device isolation by security tools (`posture.quarantined`) is not detected; it is reported `false`.
- A restart of the broker cancels pending requests (their evidence and approvals are not kept across processes) and
  closes every running lease.
- Offline automatic approvals need an offline-eligible exact rule that lists the route and carries `start_by` and
  `finish_by`, a policy younger than its maximum age, at most 30 minutes, and no virtual machine unless policy allows
  it. VM detection uses the firmware strings; when they cannot be read, the device counts as a virtual machine.
- Run now needs a connection to the server; only local automatic approvals start offline.
- Native release grants are refused (`unsupported_route`) until the elevation prompt side is in this build; the
  native lease itself is ready for it.

## Development

```powershell
cargo build --release -p kajigger-jit-broker
```

```powershell
cargo test -p kajigger-jit-common -p kajigger-jit-broker
```

```powershell
cargo clippy -p kajigger-jit-common -p kajigger-jit-broker --all-targets
```

Unit tests never change the machine. Tests marked `#[ignore]` with `Lab:` need SYSTEM on the test VM (they create
accounts, services, tasks, registry entries, and desktop access); run them there with `-- --ignored`.

### Lab checks (need the test VM)

Behavior the reviews could not confirm without a real machine:

- Replacing a file with `MoveFileEx` while readers hold it open (journal compaction, policy and pins writes).
- The first `LoadUserProfile` of a new temporary account: how long it takes, and that the elevated program starts
  with that profile.
- The services' required-privilege lists against `DeleteProfileW`, catalog installers (`msiexec`, exe switches), and
  `MpCmdRun`.
- Registration of the scheduled-task XML with `schtasks.exe` (backstop and one-shot lease tasks).
- Desktop access for a lease's logon SID while the session is locked, and after logoff.
- QR sign-in timing on a freshly created account (credential release to sign-in within the deadline).
- RDP disconnect and reconnect, fast user switching, and Modern Standby: Technician Mode pause and resume, deadlines.
- The boot ID with the SysMain service off and after a Fast Startup (hybrid) boot.
- `msiexec` receiving `"NAME=value with space"` as one property.
- Hardened password and logon-right baselines (password complexity, deny-logon GPOs) with temporary accounts.
- `close_all` at operating-system shutdown (consider preshutdown handling).
- Job-object behavior for `msiexec` (the work runs in the Windows Installer service, outside the job).
- A USB disk that reports `DRIVE_FIXED` (staged, never run in place).
- A Thunderbolt or USB4 NVMe enclosure, a disk on an eSATA port, a disk in a hot-swap SATA bay, and a Storage Spaces
  volume over USB disks: each staged, never run in place (`lab_a_carry_in_disk_is_external`).
- A second internal NVMe or SATA disk that is not the system disk: runs in place
  (`lab_a_second_internal_disk_runs_in_place`). Note what a virtual machine's data disks report; hypervisors that
  offer disk hot-add may mark them removable, which stages programs on them.
- A standard user denied `sc stop` and custom controls on both services (`sc sdshow`).
- The device's adapter list offered for `network.set_dns` and `network.renew_dhcp` when policy lists `"*"` (real
  names, loopback and tunnel adapters left out; a name that disappeared before the run is refused).
- The idle probe on the console and in an RDP session: Technician Mode does not pause while someone types, pauses
  after the inactivity limit, and resumes on the next key press (`lab_idle_follows_input`).
- Idle, then the screen locks: the pause becomes a lock pause, and moving the mouse at the lock screen does not
  resume Technician Mode; unlocking by the same user does.
- The session helpers (`desktop-acl`, `idle-probe`) start and work with the privilege-stripped token and the
  mitigation policy (check the token in Process Explorer: SYSTEM, only `SeChangeNotifyPrivilege`), and an
  `idle_unknown` warning reaches the server when the probe is made to fail three times in a row.
- Profile deletion of a lease whose profile ACLs were opened to the signed-in user: the folder is locked down and
  moved into `trash` in the data folder before deletion, nothing outside the profile is deleted when a junction was
  planted in it, and `DeleteProfileW` with the folder already moved removes the `ProfileList` entry (or the
  fallback does).
- With the broker killed: a QR session and an app lease closed within 15 seconds, several QR leases closing at the
  same time, and a hive left loaded by the killed broker unloaded before its profile is deleted.
- A profile folder held open by a file in use: the lease stays cleanup pending, naming the folder, until a retry
  removes it.
- A QR technician sign-in and an app lease, each closed normally and after a broker kill: the profile folder (paths
  well over 260 characters) is removed completely from `trash` (17-character `<tag>.<random>` names), no
  `cleanup_pending`; trash entries left by module 0.1.28 (`<SID>.<uuid>`) are removed by the next retry.
- After a broker kill, if `RegUnLoadKeyW` on `HKU\<SID>` still fails with error 5: note `RefCount` under
  `ProfileList\<SID>` before the closure (the closure details quote it), check the lease closes verified with
  "removed at the next restart" and a single `profile_at_restart` warning (not repeated at later broker starts), the
  folder is SYSTEM-only, and after a restart the folder and the `ProfileList` entry are gone (`profile_deleted`
  journaled by the broker or the sweep).
  Uninstall in that state exits 3 and keeps the supervisor and data folder until the restart.
- The session helpers start with the `hardened` setup (no `helper_token_fallback` event; `desktop-acl` grants and
  revokes, idle time follows input). If the event arrives, its `failed` list names the setup that broke them and the
  exit code; report it with the `used` setup. On the `hardened` setup, check in Process Explorer (pause the helper
  with a debugger or a slow probe): Administrators and `NT SERVICE\...` deny-only, owner SYSTEM, only
  `SeChangeNotifyPrivilege`, no console host child, "dynamic code prohibited" and "child process creation
  restricted".
- An update with a user signed in: the old UI (renamed `.old`) is ended when the new broker starts and the new UI
  appears in that session; a UI of another version that knows `replace` exits and is started again by the broker;
  no `.old` UI file is left once nothing runs it.
- A `revoke` for a lease the device has no record of: the server receives the `no_record` envelope and closes the
  lease as unverified.
- A `revoke` of scope `request` while the request starts: sent while the file is being scanned again (a large file
  makes the window wide), no account is created and nothing starts, the request ends `revoked` with the revoke's
  reason, and an unused grant is voided. Sent after the lease opened and before the program runs, the lease closes
  and the request ends `revoked` too, with the revoke's reason (not `access_closed`). The same for a task sent
  between Run now and its start. Without a revoke, a launch that fails after its lease opened (for example a program
  that cannot start as the account) ends `failed`, not "Administrator access ended". A `grant` revoke during the
  scan: the request keeps `canceled` and nothing starts. In both cases after the lease opened, watch the session UI:
  the user must not get an "Administrator access ended" notice before the failed or revoked one. The broker reports
  the request `closing` and then `access_closed` while it closes the lease, before the final state; if the UI shows a
  notice for those, note it as a UI follow-up for WS6 (the broker's interim states stay as they are).
- Uninstall right after closing leases while connected: it waits until the closures are acknowledged, then removes
  the data folder; while disconnected it keeps the data folder and exits 0.
- Turning admin access off while connected with nothing open: uninstall says the server released the broker key, and
  turning it on again registers the new key without a "key changed" hold. Disconnected: uninstall warns after 30
  seconds and goes on.
- A changed key the server holds ("key changed"), accepted by a technician while the broker runs: the broker
  registers again at once, and the device record shows this installation's version, OS and capability report
  without a broker restart. With a reinstall over a lost journal and a lease of the old installation revoked on the
  server: once the key is accepted, that lease closes as unverified on the server and the "check for a leftover
  administrator" notice arrives, also without a broker restart.
- After a broker restart with a lease closed meanwhile, no countdown warning or "ends in" notice appears for it.
- Supervisor and sweep notes (`unknown_account`, `closure_mismatch`): each reaches the server once, and not again
  after a broker restart or later sweep passes that find the same thing. More than 300 waiting: one `notes_dropped`
  warning with the count.
- A profile folder that cannot be moved to the trash (keep a handle open inside it from the user's session): the lease
  stays cleanup pending, `DeleteProfileW` is not called while the folder exists, and a retry removes it once the
  handle is closed. A child folder whose DACL denies SYSTEM is still listed and removed (backup semantics).
- A revoke for an unknown lease, then a Technician Mode or renewal grant naming the same lease ID: refused
  (`grant_refused`, revoked). Many such revokes at once: one sweep, every revoke answered.
- A grant revoke that reaches the broker before its grant frame (hold the frame back on the server, or restart the
  broker in between): the frame is refused as revoked. An attempt-bound grant is voided (`policy_denied`) and
  answered, so the server frees its slot; any other raises `grant_refused`.
- A pipe client that is not the UI saying `hello` with another version gets `replace: false`, and the session's UI
  replacement is still available to the real UI.
- Sleep through a lease's deadline: on wake, no "ends in" warning for a lease past its deadline plus grace (it
  closes); waking inside the grace shows one warning with the seconds really left.
- Notifications from the UI show "Admin access" and the shield icon in their header (app ID `ITKJ.JitAccess`,
  `itkj-jit-ui.ico` next to the UI); uninstall removes the key and the icon file.

Contract 2 (broker core):

- Approve, Run now, launch, close: one `attempt`, one grant, one `grant_state` `consumed`, the lease `access_closed`
  with its checks and its disposal steps.
- Run now with the server unreachable: refused with "needs a connection", nothing journaled.
- Kill the broker between consumption and launch, and after launch: after the restart the attempt is not reported
  stale, the grant is reported `consumed` once, and the lease closes with its account removed.
- A profile folder held open: access closure verifies (`access_closed`) while disposal stays `retrying` and names the
  folder; after 7 days it reads `intervention`.
- A session that cannot be logged off: `closure_unverified` with `sessions_logged_off` failed, retried every minute.
- A module update with a lease open: the lease drains or closes as before, and the new broker reads the old journal.
- Technician Mode: pause and resume as before; unplug the network and the lease begins closure after 120 seconds,
  with the grace notice.
- An offline rule with `start_by`, `finish_by`, and `max_launches` 2: two offline launches, then the third goes to the
  server; the lease ends at `finish_by` when that comes first.
- The token check on a real elevated token (passes) and on a filtered one (the launch is refused and the lease
  details say why).
- The per-session UI's request list shows each request's `lease_state`, and `disposal` once access is closed; on a
  native lease also `exchange` and `workload` (after WS5 is merged).
- Renew a native lease while its program runs: the deadline moves, the account stays as it was, no prompt appears.
  Renew it after the program ended: refused with `grant_refused`.
- Native release after a withdrawal (needs WS5b): approve a prompt, then before Yes revoke it without `urgent`, sign
  out, or send a halt. The account is removed, the grant is reported `void`, and Yes is refused. The same when the
  revoke arrives while the account is being created.
- Revoke a running managed or native lease without `urgent`, then deliver a renewal for it inside the grace: refused
  with `grant_refused`.
- Revoke a running native lease without `urgent`: the "ends in 60 seconds" notice, the lease page shows the moved
  deadline at once, and the program keeps running until the grace is over (record the time from the notice to
  workload `terminated`). With `urgent`, it ends at once.
  Let another run to its deadline: "Save your work now", then the same 60 seconds.
- The requester's tray app follows a native request without a reconnect: "Administrator access is active" with the
  countdown at the release, each countdown warning and the revoke's notice tied to the request, and the end once the
  lease closes (the request shows `access_closed` or `closure_unverified`, not `active`).
- A bundle override for `managed_launch` on this build: a program an automatic rule names is refused with
  `unsupported_route`, online and offline, and so is a Technician Mode convenience launch.
- Kill the broker right after a native release and keep it stopped: the supervisor closes the lease within a few
  seconds and its verdict carries `credential_closed` and the LSA `sessions_logged_off` check. Start the broker: the
  grant is reported `consumed` once.
- Restart the broker with a QR sign-in and a released native lease open: the native account is disabled before the QR
  session's logoff begins (journal order).
- After a native program ends: `closure_unverified` does not appear for a logon session LSA lists for a moment after
  the last process (the check waits up to 3 seconds).
- A release's logon session that Windows holds after the work ends (S1.1's 0x2904836, S1.2's 0x2b4accd): the lease
  closes `access_closed`, with `sessions_logged_off` passed and its detail naming the session, and the lease's
  `account.profile` `pending_restart`; the broker log has the same line at Info. Battery S1.3 showed the session is not
  the broker's: both sessions and their loaded hives survived a restart of the broker and of the supervisor, and were
  gone after a reboot, when both leases closed `access_closed`. Still to check with this build: the negative cases
  fail (a session of another type, one from before the release, one that started after the credential's close, one
  with a process, an account that still exists).
- A mismatch (needs WS5b; R2's variants a and b): approve a prompt whose location line names an installed program
  while Windows starts a changed copy. On the copy's start (record the time to its end) the credential is closed,
  every process of the account ends (including children it started), and the lease closes with workload `terminated`,
  `reason_code` `native_mismatch`, `first_process.sha256` the copy's hash, and the sentence "A different program ran
  as administrator on this device before it was ended. Check the device." The critical alert carries the path and
  hash. Nothing waits for `native_quiet_s`.
- The first process is identified from its process handle (prototype R2 rerun N1). Two variants, each a mismatch
  with the image's `\Device\...` name in `first_process.image`: (a) a per-session drive letter (`subst` in the
  requester's second logon session) that names a decoy there and the real program in the console session; (b) a
  decoy that renames its own folder at start and leaves a junction to the real program's folder in its place. The
  real program started as approved still matches, also when it is started from a folder named by its 8.3 short name
  (an installer extracted to `%TEMP%` under a user name with a space, `C:\Users\JOHNDO~1\...`).
- W3V2-M1: a decoy, started as the account from the approved file's volume, renames its own file and hard-links the
  approved file under its old name before the check: a mismatch (today's build before the fix read it as a match).
  The same with the decoy's folder renamed and a new folder of the old name holding the link: a mismatch. Confirm
  too that the held file pins its path when the holder is SYSTEM and the other side an administrator: renaming the
  file, its folder or the folder above is refused while the prompt is open.
- W3V2-L1: an elevated program started from a share (`\\server\share\app.exe`): a mismatch when a file was held,
  and the server sees no connection from the device's account at the check; with no file held, the name is reported
  as text and nothing is opened.
- A first process that ends within milliseconds (decision 38 as revised): an approved short command whose process
  ends before the broker opens it at the creation notice, leaving nothing of the account running, reads `matches`
  null with the warning `native_first_process_unseen`, no hold, and the lease carries on. The same with a child of
  the account still running is a mismatch. An approved program that starts a child and exits at once matches (the
  notice decides, not a later sweep), with the notices arriving in either order.
- W3V2-M2: stop the process-creation watch (WS5b), then approve a native prompt: `prepare` is refused with
  `unsupported_route` ("The process watch is not running.") and the prompt falls back to the hand-off; stop it
  between approval and Yes: Yes is refused the same way and the lease closes.
- W3V2-L2: stop the broker during a mismatch's ending passes (a process of the account that resists ending), then
  start it: the lease closes with `native_mismatch` and one critical alert `native_mismatch` (`after_restart`), and
  the server holds the route.
- A session whose user name shows but whose SID cannot be read (the verification's nit 1; hard to produce, read the
  closure's details instead when it happens): the sign-in check is `unknown` and the closure `closure_unverified`.
- W3V2-M1 in rule 3's exception: the decoy of the W3V2-M1 check renames its file, links the approved file under its
  old name and exits before the broker opens it: a mismatch (the creation notice's name opens the link, whose path is
  not the held file's), not the unseen warning.
- W3V2-L4: on an ordinary desktop, closures of every lease kind still verify (every process outside session 0 has a
  user, read from its token or reported by Windows); if one has none, the closure reads
  `closure_unverified` with "processes outside session 0 have no user that can be read". A process of the account
  whose token the broker cannot read counts as the account's by the user Windows reports for it.
- W3V2-L7: fill the broker's disk so the journal cannot be written, send a `revoke` for a grant before its frame,
  free the disk, then send the frame: refused as revoked. The same with the broker restarted before the disk is
  freed: refused once the server has sent its revokes again after `register`.
- WS5 delta review D1: hang the process-creation watch's thread (a debugger break) or make it panic: within its
  renewal deadline a native prompt's `prepare` is refused with "The process watch is not running.", as when it is
  stopped, and once the thread renews again the route works.
- WS5 delta review D2 with X1: measure how far each creation notice's `TIME_CREATED` lies from the process's own
  creation time on a busy device. A process may be created at most `NOTICE_AFTER_TOLERANCE` (100 ms) after the
  notice's time and at most `NOTICE_BEFORE_LIMIT` (10 s) before it; the measurement sets both. Any notice stamped
  before its process was created is worth reporting, since that is the side a reused ID uses. Then let the first
  process exit and a helper of the account start the approved file until it takes the freed process ID: a mismatch,
  never a match. On a device whose stamps fall outside the window, WS5b's canary stops the watch and the route falls
  back to the hand-off.
- WS5 delta review D6 with W3V3-L1: let the watch lapse (break its thread past the deadline) after Yes and before
  the account's first process. Within a watcher round the lease closes (workload `terminated`,
  `enforcement_unavailable`), the account's processes are ended, and when the account had signed in one warning
  `native_first_process_unseen` arrives; no process is judged first, no mismatch, no hold. A decoy started just
  before the lapse is ended with it. Restart the broker while a native lease runs: the lease closes at the start,
  with the same warning under the same conditions. A renewal more than 30 s ahead keeps the watch live for 30 s only.
- W3V3-M1, on a device without the Linux subsystem too: can a standard user mark a folder case-sensitive
  (`fsutil file setCaseSensitiveInfo`), and is such a folder on a disk prepared elsewhere honored? Where it can: a
  decoy at `P\DIR\setup.exe` beside the approved `P\dir\setup.exe` renames `DIR` away, then either makes a new `DIR`
  with the held file hard-linked in or a junction `DIR` to `dir`: a mismatch both ways (the unit test
  `a_case_sensitive_folder_tells_only_by_exact_names` reproduces the names on a developer PC).
- W3V3-L2: honest starts still match, since the start name must equal the held path or the name the hold was
  opened by, exactly: started from Explorer, from `cmd` with the path typed in another case (all lowercase), from the
  Run box, and an installer extracted to `%TEMP%` under a user name with a space (8.3 short path). If a typed case
  reads as a mismatch, report it: the start name and the held names are then not formed alike. Then, as an
  administrator, try giving a decoy folder's 8.3 short name to the held file's folder while the file is held
  (`fsutil file setshortname`): refused, or a mismatch.
- W3V3-L3: what runs as the account before its first process during a UAC credential sign-in: nothing is expected
  (a match needs nothing older of the account still running). Then a decoy whose own notice is dropped (stop the
  watch's query for it, or flood process starts) starts the approved file from the held path: a mismatch, with the
  decoy recorded as the first process.
- W3V4-M1: an approved installer that starts several short-lived helpers at once (with about 20 other process starts
  a second running on the device) matches every time; a helper that ends while the broker lists processes is never
  read as an older process. Each judgment's log line names the start name, the opened path and the two held names.
- Decision 66: let the account's first process exit at once and start a process of another user (a scheduled task
  as another local user, say) until it takes the freed ID within a second of the first one's creation, before the
  notice's stamp: a mismatch (the process at the ID is not the account's), never a match. Count how often an honest
  first process that ends at once has its ID taken by another user's process that fast: each such case is a false
  mismatch. An honest first process that keeps running still matches, and the report's `created_at` for it is its
  own creation time, not the notice's.
- W3V5-L2 with W3V6-L1: when a watch gap closes a lease with no sign-in on record while the account's sessions
  cannot be read, or while the round sees a session or process of the account (an `unconfirmed` exchange), the
  warning `native_first_process_unseen` arrives with `sign_in` `not_ruled_out` (unit tests cover the round; a failed
  read at a chosen instant is not practical on a device).
- Verification nit 2 of a933684: stop the broker right after a first process that ended at once is recorded
  (before its warning): the warning still arrives, at the lease's close or the next start, never not at all.
- W3V7-L1: on an ordinary device, how often does the LSA list a logon session it cannot describe
  (`lsa::all_sessions`'s `skipped`)? A round that skips one rules out no sign-in, so a device where that is constant
  would raise `native_first_process_unseen` at every watch-gap close. A unit test covers the round.
- Decision 76: on the same device, a skipped session also keeps `dropped` from being honored (grant consumed, the
  release watched), turns `unused` at `native_auth_s` into `unconfirmed`, keeps startup from voiding a dropped
  credential, and fails the closure's `sessions_logged_off` (`closure_unverified`, retried). A device where it is
  constant would show all four on every native release; unit tests cover each decision. Since decisions 82 and 85 the
  closure fails only a session still undescribed when read again: at the next read, or, for one first skipped at the
  read the time limit ends on, when the LSA is asked about that ID alone (`lsa::lookup`).
- Decision 77 (lab item 14): set the wall clock back 5 s (and, separately, forward 15 s) while an approved program
  starts and while it starts a child. Expected: the broker logs that the wall clock changed; the approved program is
  never a mismatch (it matches when its notice is tied, else `native_first_process_unseen` with `clock_changed`); a
  child is never a mismatch; and a decoy that sets the clock back as it starts is still a mismatch. No outcome is a
  match because of the change. Also check that time sync's own slewing never logs a change over an hour.
- WS5b review Y2: the unseen warning for a first process that ended before it was checked carries the notice's
  process name as `process_name`; a decoy's name that reads like the approved program's changes no outcome.
- A program prompt whose file the broker held, approved, where the account signs in but no process of it is seen
  (stop the process-creation watch, or make the launch fail): the lease ends with workload `no_process` and one
  warning `native_first_process_unseen`, no hold. Close the broker during that closure and start it again: the
  warning still arrives, at most twice (a stop between the warning and its record repeats it; W3V2-L5), never not at
  all. An installer package prompt that runs nothing as the account, and a prompt whose file was not held, end
  `no_process` with no warning.
- A prepared native prompt (approved, Yes not chosen yet), then a policy bundle whose `route_overrides` turns
  `native_uac` off for this build: the prepared account is removed and the grant reported `void` without waiting
  for Yes, and Yes is refused. The same for a bundle with `halt`. Disconnect the session before choosing Yes: the
  release is refused with `changed_session` and the lease closes.
- An automatic rule that names a signer, on a file whose signature is trusted but whose revocation the local cache
  cannot confirm (`offline`): the request goes to a technician, online and offline. The same rule approves once the
  revocation reads `good`. A rule on the digest alone approves either way.
- A hard deny that names a signer, on a copy of that signer's file whose certificate is revoked (signature `invalid`),
  whose root is not trusted, and whose revocation reads `offline`: each is denied with the rule's message. A file of
  another signer, and an unsigned file, are not caught by it.
- Decision 84: with an automatic rule in force, have the server send a newer bundle the broker refuses (for example
  one whose stored rule row lost a field): `state` reports the refusal in `policy_status` and the refused revision
  in `policy_refused_revision`, the rule no longer approves on its own (online and offline; the request goes to a
  technician), and Technician Mode's convenience setting asks too. Restart the broker: the same holds, and the
  server's events show one `policy_refused` for that revision, not one more at each start. A bundle of that revision
  or higher, once accepted, ends it.
