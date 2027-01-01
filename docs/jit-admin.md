# Just-in-time admin (JIT admin)

Standard users stay standard. When someone needs administrator rights for a specific piece of work, they ask, a
technician (or a pre-approved rule) says yes for that work on that device, and the endpoint enforces the limit
locally, even when the server is unreachable. Every grant ends with a verified cleanup result.

This document is the build contract between the server (`server/internal/jit`), the web UI (`web/src/pages/jit`),
the endpoint agent (`agent/crates/agent`), and the JIT module (`agent/crates/jit-*`). Change both sides of any
interface together and keep this file current. The product design this implements is
`Windows_JIT_Administrative_Privilege_System_Design v2.md` (v2.0, 2026-12-07) with its supplement S2,
`Windows_JIT_Native_UAC_Architecture_Revision.md`. The older text cites v1.0 of the design
(`Windows_JIT_Administrative_Privilege_System_Design.md`, 2026-12-06) as "design 12.3"; the newer text cites v2.0 as
"v2 3.2" and the supplement as "S2 10". The plan that maps the design onto this code is `docs/plans/jit-design-v2.md`.

**One contract: contract 2.** It is the work of design v2: D22 to D31, the elevation pipe (section 3.4), the native
route (section 11), and the capability matrix (section 12) came with it. Contract 1 (the server on `main` and agent
0.1.25) is dropped on every side before the first release (maintainer, 2026-12-08; delegation item 95): no component reads
or sends its forms, and a broker that does not register with `proto: 2` is refused (D31). The shared types of every
side (`agent/crates/jit-common/src/states.rs` and `elevate.rs`, `agent/crates/jit-broker/src/wire/v2.rs`,
`server/internal/jit/wire/`, `web/src/pages/jit/contract.ts`) and the JSON samples in `docs/jit-samples/` are part of
this contract: the Rust and Go tests read the same files. A session that finds this contract wrong records the
deviation in its hand-over notes instead of editing this file; the integration workstream reconciles them.

## 0. What this build covers

| Area | This build | Placeholder or later |
| --- | --- | --- |
| Elevated application (design 2.2) | Yes: per-lease temporary identity, launched into the user's session | Same-user elevation (not offered) |
| Restricted tasks (design 2.1) | Yes: a fixed set of typed task adapters | Signed PowerShell task packages |
| Technician Mode (design 2.4, 13) | Yes: hotkey request, portal-started lease, palette, portal-confirmed launches | Integration with remote tools beyond evidence |
| QR technician login (design 12) | Yes: Credential Provider, phone opens the portal approval page | Native mobile app (API stubs only) |
| Policy (design 8) | Guardrails, rules, defaults, scopes, decision trace, simulation, two-person publish | Rollout rings beyond "publish" |
| Blocklist (design 9) | "Deny elevation" profile with a few seeded entries and categories | Full curated list, "block execution" enforcement |
| Scanning (design 6.3) | Microsoft Defender custom scan adapter; separate evidence fields | Other EDR adapters (report `unavailable`) |
| Descendant control (design 7.2) | Baseline profile: job object, no breakaway, kill on close, observed children | Strict profile (needs a driver or App Control): always reported unavailable, so rules that require it fail closed |
| Mobile app and push (design 10.3) | Interfaces and `501` endpoints | APNs/FCM delivery, app enrollment |
| Native route: credential release to the verified Windows prompt, offered per configuration (v2 3.2, S2) | An optional "Request access from IT" choice in a standard user's elevation prompt, off by default (`jit.native_uac`); where it is offered: D27 | Continuing without the user's own Yes; workflow policies (AppLocker, App Control); the credential-free hand-off is the fallback if the lab gates fail (section 11.9) |
| Lifecycle records (v2 5.1, 14.3) | Request, decision, attempt, grant, and lease are separate records (D23); access closure is reported apart from disposal (D25) | Reopening a denied request as a linked revision |
| Capability matrix (v2 3.2, 3.5) | The broker reports each route's state and the surface table; the server refuses what the device does not report certified (D26, section 12) | Certification beyond the first configuration |

## 1. Decisions

These answer the open questions in the design for this build. Each is binding on every component. D1 to D21 came
first; D5 and D21 have since been amended. D22 to D31 came with design v2.

**D1. A separate module, not part of the agent.** The privileged work runs in its own services, installed and updated
by the agent like ITKJ Remote: `ITKJJitBroker` ("ITKJ JIT Broker") and `ITKJJitSupervisor` ("ITKJ JIT Supervisor"),
both LocalSystem, plus a per-session UI and a Credential Provider DLL. The broker never opens a network connection and
never parses the server's WebSocket protocol; the supervisor and the scheduled backstop work without the broker.

**D2. The agent is the communications worker.** It already holds the device identity and the only outbound
connection. It relays opaque JIT frames between the server and the broker over a local pipe and interprets nothing in
them (it enforces size limits only). The broker does not trust the agent for authorization: grants and policy are
signed by the server with keys the broker pins, and the broker signs what it sends so the server knows the broker
wrote it. (The agent runs as SYSTEM and the RMM can run scripts as SYSTEM: like any remote support tool with SYSTEM
access, that remains a separate privileged route the JIT module does not constrain, design 18.3.)

**D3. Keys.** Three Ed25519 key pairs, none shared with anything else:

- *Broker key*: generated by the broker at first start, kept in its data folder (DPAPI machine scope, SYSTEM-only
  ACL). Its public key is registered with the server on first contact (trust on first use, through the agent's
  authenticated connection). A different key for an already registered device is held as "key changed" until a
  technician with `jit.security` approves it in the portal (clone or reinstall detection, design 14.1). Until then
  the device gets no grants. The one exception is a removal the server ordered: a broker uninstalled because the
  device's policy turned admin access off retires its key first (`retire`, section 4.3), and once the server accepts
  that, the next key for the device is trusted on first use again, while the policy turns admin access on.
- *JIT policy key* and *JIT grant key*: generated by the server, sealed in the vault, separate from the publisher-list
  key, the release key, and each other. The broker pins both from the server's answer to its registration. A pinned
  key is replaced only by a rotation statement signed with the old key, or by reinstalling the module. Pins also start
  over, taken from the next `pins` frame as on first use, when the broker's own key is replaced (its stored key could
  not be read: a copied installation or damage, reported as `broker_key_replaced`) or when `pins.json` cannot be read;
  the server sends new pins only after a technician approved the new broker key. Whoever could send that frame
  already controls the agent's connection, which runs scripts as SYSTEM, so a stricter rule protects nothing until
  the connection itself proves the server (see "The session is authenticated by TLS alone" in
  `docs/agent-protocol.md` section 2.5).

**D4. Isolated identity, never the user.** The requesting user is never added to Administrators, and the broker never
launches a requested program as SYSTEM. An elevated application runs under a temporary local administrator account
created for that one lease (new SID per lease, random 32-byte password that never leaves the broker, hidden from the
sign-in screen, denied network, remote interactive, and service logon), launched into the requesting user's session
with access to that session's desktop granted to the lease's logon SID only. Restricted tasks run inside the broker
as typed operations. QR login creates a separate temporary account per login lease.

**D5.** The module never changes UAC settings and never denies, delays, hides, reorders or pre-empts any part of a
native elevation prompt. Typing an administrator's user name and password works exactly as it does without the
module, on every prompt, whether or not the module, its broker or the server is running. When policy turns the
native route on, the module adds one optional choice under "More choices" and does nothing to a prompt until the
user selects that choice. After that it may open the prompt's own "Show more details" so the program's location
can be read, and it operates no other control. Only when an approval covers that prompt does the module answer
it, by giving Windows the credentials of a temporary administrator account through the credential provider
interface: at the user's own "Yes", or, where the tenant has turned on automatic continuation, after the "Yes"
with which the user sent the request. The module never selects its own choice on a prompt where the user has
not, never submits on a prompt where the user has not pressed "Yes", never closes or prolongs a prompt, never
filters or wraps another provider, and never signals or ends the consent process.

Other ways to ask: the Explorer context menu ("Run with IT approval..." on `.exe` and `.msi`), the per-session UI
("Request administrator access", the task catalog), the Technician Mode palette, and technicians through the portal.
Anything else stays with Windows. (Reworded 2026-12-07 for S2, plan decision U17, and again the same day for the maintainer's
answers to questions Q1 and Q2 in plan S2.8: opening "Show more details" and automatic continuation are each built
only where their gate, P3 and P1, measured them harmless. If the conditional workstream WS9 is built, D5 gains this
sentence: "Where the antimalware interface is used, the module's provider sees each elevation request before its
prompt, keeps the request's facts in memory for a short time, always answers that nothing was detected, and never
blocks or delays a request." The native route is D27 and section 11.)

**D6. Artifacts.** A file in a protected location (every component of its resolved path writable only by SYSTEM,
Administrators, TrustedInstaller, or the file's own trusted owner) is launched in place: the broker opens it with no
write or delete sharing, verifies file identity (volume serial number and file ID) and SHA-256 on that handle, and
holds the handle until the process has started. A file anywhere else is copied into the broker's staging folder for
the lease (ACL: SYSTEM and Administrators full control, the lease account read and execute) and hashed again there;
only single-file artifacts (`.exe`, `.msi`) can be staged. Multi-file installers need a catalog package. Junctions,
symbolic links, hard links with more than one name, alternate data streams, UNC and mapped network paths, and
removable drives are refused for staging-free launch and reported. A file with several hard-link names (Windows' own
tools in System32 are linked into WinSxS) is accepted in place only when its own DACL lets nobody but SYSTEM,
Administrators, and TrustedInstaller write or delete it and every one of its names (`FindFirstFileNameW`) is in a
protected location; otherwise it is refused. A changed digest, file identity, argument string,
working directory, requester, or session invalidates a pending or approved request (design 1.3 invariant 5).

**D7. Evidence fields stay separate.** Policy status, signature state, malware result, reputation, endpoint health,
and evidence age are reported and shown separately; there is no "trusted" badge. The scan adapter for this build is
Microsoft Defender's custom file scan (`MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation`), whose
result is one of `no_detection`, `detected`, `unavailable` (Defender not active or not present), `timeout`, `error`.
Running as SYSTEM, `MpCmdRun` holds a lock file for its whole scan, and one started meanwhile gives up at once with
the exit code of a detection (2) and no output. So the broker runs one scan at a time: a scan waits up to ten minutes
for the broker's other scans, and its own two-minute limit starts when it is its turn, so filing slow files first
cannot use up a later request's scan time. A silent 2 (another SYSTEM job holds the lock) is tried again until the
scan's time limit, then the result is `error` (not scanned), never `detected`. Exit code 2 with any output stays
`detected`.
Reputation is `unknown` in this build.

**D8. Descendants.** Baseline profile only: the launched process is created suspended, assigned to a job object that
forbids breakaway and kills on close, then resumed. Child processes inside the job are reported as observed events.
`strict_descendants` is reported `false`; a rule or guardrail that requires strict enforcement denies the request
(design 7.2 "fail closed").

**D9. Restricted tasks.** Built-in typed adapters, each with validated parameters that come from the policy, never from
free text: `service.restart` (service name from the rule's list), `print.clear_queue` and `print.restart_spooler`,
`network.flush_dns`, `network.renew_dhcp`, `software.install` (an approved catalog package: digest-pinned file,
fixed MSI properties or fixed installer switches; the scan guardrails `require_scan` and
`deny_on_scan_unavailable` apply to the package exactly as to an elevated application), `diagnostics.collect` (fixed set, output to a folder the user
can read). Each records a change receipt (design 24).

**D10. QR login.** The Credential Provider shows a tile "Temporary technician access" on the sign-in and unlock
screens only (never in credential dialogs, `CPUS_CREDUI`). It asks the broker for a challenge over a pipe that only a
genuine `LogonUI.exe` running as SYSTEM may use. The QR encodes a portal URL `{server}/jit/qr/{challenge_id}`, where `{server}` is the server's public URL
(`KAJIGGER_PUBLIC_URL`); the broker accepts it only with the path `/jit/qr/<challenge_id>` and an `https://` scheme (or
`http://` when the agent itself talks to an `http://` server), without comparing host names (the URL comes in the
`login_challenge` answer, which is not signed, so whoever controls the agent's connection could show a look-alike
portal's address; the same holds for the decision text the user interface shows; nothing runs without a signed
grant); the technician opens it on a phone browser, signs in normally (with two-factor sign-in), compares the device and the
match code, and approves. The native mobile app is a later phase.
The tile is a provider tile of its own (not a variant of a user's tile), and its picture is the QR code. When the
session LogonUI runs in belongs to a temporary account with a live lease, the tile asks for surface `unlock`, also
from the normal sign-in scenario (`CPUS_LOGON`), which Windows uses on the lock screen under the default policy; it
never creates a second account for a technician's locked session.

**D11. Technician Mode.** The hotkey only creates a request. A technician starts the lease from the portal for that
device and session. Launches from the endpoint palette are proposals that the technician confirms in the portal by
default; a tenant may turn on the labeled "shared desktop convenience" setting that lets anyone at the desktop launch
the lease's catalog items without per-launch confirmation (design 13).

**D12. Scope mapping.** Design MSP organization = global, customer company = client, site = device folder
(`device_folders`), endpoint = device. Device groups (`device_groups`) are selectors, not a level.

**D13. Who evaluates.** The server evaluates every request and keeps the decision trace. The broker evaluates locally
only (a) hard denies, guardrails, and the halt switch from the signed policy, and (b) automatic-approval rules in the
signed policy (exact digest and argument match), which is how automatic and offline elevation work without a
round trip (design 14.2 "narrowly described local decision capability"). A local automatic approval still reports its
request and lease to the server.

**D14. Offline.** Only rules marked offline-eligible, matching an exact digest, with policy no older than the policy's
`offline.max_policy_age_s` (default 24 hours) and a lease of at most 30 minutes. Technician Mode and QR login always
need the server. Virtual machines get no offline grants unless the guardrail `offline_allow_vm` is set (design 16.2).

**D15. Time and boot.** Every deadline is checked against both the wall clock and the interrupt-time clock
(`QueryInterruptTime`, which keeps counting through sleep and hibernation; the "unbiased" variant does not and must
not be used for deadlines). The broker's boot ID is the Windows boot counter (`HKLM\SYSTEM\CurrentControlSet\Control\Session
Manager\Memory Management\PrefetchParameters\BootId`) combined with the boot time; grants are bound to it, so a reboot
voids every unredeemed grant. A wall clock that moved backward by more than 5 minutes relative to the journal blocks
new high-risk work until the next policy from the server. A clock that is simply behind the server's is told by the
policy itself: a policy issued more than 5 minutes ahead of the device clock has no measurable age, so the broker's
offline approvals (which need a policy younger than `max_policy_age_s`) stay off until the clock is right, and the
broker reports a `clock_behind` event (warning, data `behind_s`) when such a policy arrives. Smaller skew is normal.

**D16. Audit.** Server-side JIT events are append-only rows with a per-device sequence and a hash chain (each row
stores the SHA-256 of the previous row's hash and its own canonical content), so missing or altered rows are
detectable (tamper-evident, not tamper-proof). Technician actions also go to the existing audit log.

**D17. Permissions** (added to `server/internal/auth/perms.go`; Administrator has all of them):

| Key | Label | Write |
| --- | --- | --- |
| `jit.view` | View admin access | no |
| `jit.approve` | Approve admin access | yes |
| `jit.technician` | Use Technician Mode and QR sign-in | yes |
| `jit.policy` | Author admin access rules | yes |
| `jit.publish` | Publish admin access rules | yes |
| `jit.security` | Manage admin access security (blocklist, exceptions, emergency controls, key approval) | yes |

A published automatic rule that names catalog items is bound to those items' content (kind, adapter, `allowed`): editing
an item takes the rule out of force until a revision naming the new content is approved and published.
Publishing an automatic-approval rule whose scope is a whole client or global needs a second person with
`jit.publish` (the author cannot be the second reviewer). So does a device rule whose match is already published,
without a second person, as an automatic rule on 2 other devices of the client: one rule per device must not reach
what a client-wide rule would without the review (amended 2026-12-18). Approving or using JIT is limited to the clients a
technician can access.

**D18. Refused platforms.** The broker refuses temporary-account modes on domain controllers and reports Windows
Administrator protection (`TypeOfAdminApprovalMode = 2`) as `admin_protection: true`; the server refuses elevated
application and login grants for such devices until that combination is certified (design 3.4).

**D19. Tickets.** A request can carry a ticket number (typed by the user or linked by the technician). Decisions and
lease outcomes are added to that ticket as internal notes, never with credentials or grant tokens.

**D20. Names.** Feature: "Admin access" in the UI, "JIT admin" in code and docs. Files: `itkj-jit-broker.exe`
(broker service, supervisor service, backstop sweep, installer), `itkj-jit-ui.exe` (per-session UI),
`itkj_jit_credprov.dll` (Credential Provider, CLSID `{648cd6f3-87e8-46e0-837c-79732ec4e3b4}`),
`itkj_jit_elevprov.dll` (elevation provider, CLSID `{e88e057a-1439-488b-be14-c3708acfcdef}`, a fourth module file) and
the broker mode `itkj-jit-broker.exe observe` (the observer, D27).

**D21. Review outcomes (2026-12-06).** Decisions taken after the security reviews, binding on every component:
catalog items never approve anything by themselves (running one without a technician needs a published rule naming
the item or the exact digest); grant-producing actions (decide, QR approve and deny, Technician Mode start and launch,
renewals) are for signed-in people only, never API keys, and QR approval and Technician Mode start need a sign-in
that used a second factor; so are the actions that make grants flow with no person involved or remove a stop (rule
approval and publishing, accepting a changed module key, lifting a halt or a technician's suspension, creating an
exception, and changing guardrails or settings), while API keys can still halt, suspend a technician, block a digest,
read, claim, and revoke (amended 2026-12-18); rule approval and publishing name the revision and content hash the reviewer saw; when the
broker hid or shortened part of the argument text (`arguments.redacted`, `arguments.truncated`), approving needs
`jit.security` and nothing is approved automatically; programs run in place only from the system volume or internal,
non-hot-pluggable disks; pipe clients accept only the installed broker running as SYSTEM; a temporary account is
identified by its recorded SID, never by its comment, and a lease is `verified` only once that SID is gone. (Contract
2: D25 replaces the last clause. Access is closed once every access check passes; the SID being gone is disposal,
reported apart.)

**D22. Routes.** Every piece of privileged work goes by one of four routes, chosen before approval and named in the
manifest (D24), the decision, the grant, and the lease. A route that cannot keep its contract on a device is reported
as not certified there (D26) and is never quietly replaced by a weaker one: the user is offered the alternative the
surface table names.

| `route` | What runs | `identity` | `closure` |
| --- | --- | --- | --- |
| `fixed_task` | A catalog task adapter, run by the broker itself (D9) | `broker_task` | `task`: the task ends inside the broker |
| `managed_launch` | A program the broker opens, checks, and starts under a temporary administrator in a job object (D4, D6, D8); also Technician Mode launches of app items | `temp_account` | `job`: the job is closed, then the account |
| `native_uac` | The program in the user's own Windows elevation prompt, started by Windows under a temporary administrator whose credential the broker released (D27) | `temp_account` | `sid`: work is found and ended by the account's SID; there is no job object |
| `technician_login` | A technician's QR sign-in and unlock (D10) | `temp_login` | `session`: the session is logged off |

Request `kind` is `app`, `task`, or `techmode_launch`: a native request is `kind` `app` with
route `native_uac`. Lease kinds are `app`, `task`, `login`, `techmode`, and `native`. A Technician Mode lease carries
route `managed_launch`; each launch inside it carries its item's route. Catalog items carry `route`:
`managed_launch` for app items, `fixed_task` for the task adapters (`software.install` included).

**D23. Records, Run now, and slots.** Design v2's "support case" keeps the name request. What happens after approval
moves to records of its own:

- *Request*: `captured`, `evaluating`, `awaiting_approval`, `awaiting_confirmation`, `approved`, `denied`,
  `canceled`, `superseded`, `expired`. It stops at `approved`.
- *Decision*: one approval, holding one *execution slot*. `redeemable` (until `redeem_until`, set from `redeem_s`),
  `reserved` (a grant is out for an attempt), `spent`, `expired`, `revoked`.
- *Attempt*: one try to act on a decision: the user's Run now, a technician's launch intent, or one native prompt.
  `observed`, `verified` (native: the prompt's host is verified), `waiting`, `ready` (a verified grant is held),
  `released` (native: the credential left the broker), `canceled`, `stale`, `expired`.
- *Grant*: signed, bound to one attempt and to the decision's slot, valid for at most `attempt_grant_s` (60 seconds)
  and never past `redeem_until`. The server's states are `issued`, `consumed`, `invalidated`, `expired`.
- *Lease*: the access that runs (D25).

Run now needs the server (plan decision J4). Approval sends the broker an unsigned `decision`, which authorizes
nothing. Run now creates an attempt: the broker opens and re-verifies the file and keeps that handle, then sends
`attempt`. The server checks that the decision is redeemable and that the attempt matches it, reserves the slot, and
issues a grant for that attempt. The broker verifies the grant, journals its consumption, launches, and answers with a
signed `grant_state` `consumed`. A grant that was not used gives its slot back only when the broker has journaled it as
void and says so in a signed `grant_state` `void`; the decision is then redeemable again until `redeem_until`. With no
answer the slot stays reserved: the server asks with `grant_query`, and once `redeem_until` passes without an answer
the decision ends `spent` with `reason_code` `execution_unconfirmed` (it may have run). Nothing is reissued on a
guess. Section 5.2 has the whole protocol.

Automatic and offline rules stay local (D13, D14): the broker records a local decision, an attempt, and the
consumption under its signed bundle and reports them, with no round trip. The native route is the exception (D27).
Technician Mode launches chosen in the portal go through an attempt too: the server sends `launch_intent`, the broker
measures the item and answers with `attempt`, and the grant binds the manifest digest the broker reported. While a
decision is redeemable, the same request again (same fingerprint, D24) attaches to it without a new queue item or
notification.

**D24. Manifest v2.** The broker alone computes the manifest digest, and it now binds the route, identity, adapter
revision, and closure as well as the inputs: SHA-256 over `itkj-jit-manifest-v2`, a newline, and the canonical JSON
of a fixed 16-key object (section 5.1). Child policy and
required enforcement stay grant fields, because policy sets them at decision time, after the manifest exists. The
request fingerprint (joining equal requests, cooldown) is client, device, requester SID, logon ID, kind, route, and
manifest digest.

**D25. Access closure and disposal** (amends D21). A lease's *access* is closed when every way its account could still
act is gone: its processes ended (the job is empty, or no process runs with its SID), its sessions logged off, the
account disabled and out of Administrators, its logon rights and desktop access removed. Each is a check the broker
reports (`pass`, `fail`, `not_applicable`, `unknown`). A logon session the LSA lists but cannot describe may be the
account's, so `sessions_logged_off` fails while a skipped session's ID is still listed at the next read, as for a
session left, never `pass`; a skipped session no longer listed has ended, and each session ID first skipped at the last
read is asked about once more (delegation items 93, 98, and 104). On the native route, the release's own logon that
Windows holds after the account is deleted, with nothing running in it, passes with a detail naming it (section 11.5,
delegation item 106). `access_closed` needs every check to pass or not apply; anything else is `closure_unverified`,
an access incident that raises an alert: critical when a check failed or the account is `enabled` or `unknown` (a
temporary administrator that may still act; C16), major otherwise.
*Disposal* (deleting the account, its profile, the staging folder, and the lease task) is maintenance: it is reported
on the lease apart (`not_required`, `pending`, `retrying`, `complete`, `intervention`) and never reopens access. A
disposal backlog raises a minor alert that becomes major after 7 days. An admin access alert open for the same device
and key is replaced when a later report is more severe: the open alert is resolved and the new one opened in one
transaction, so the new text shows and someone is notified, and no path leaves neither open (WS1, W1T3a-L2 and
W1T3d2-L2). A less severe report leaves the open alert as it is. While the device is in maintenance mode or not
approved, nothing is replaced or opened, so the open alert stays. Lease states are `starting`, `active`, `closing`,
`access_closed`, and `closure_unverified`.

**D26. Capability matrix.** The certification table is compiled into the broker; a row changes only through a code
change, recorded in `docs/jit-capability-matrix.md` with its lab evidence. The native route may be offered on a release
before the lab ran there; the report then says `acceptance_tested` `false` for it and the portal shows a notice (the
maintainer's decision of 2026-12-30). Certification is per Windows feature release (for example 25H2), not per monthly
build. The broker combines the table with what it detects on the device and reports the result in its signed `register`
(`capabilities` v2, section 12), sent again whenever the result changes. The agent's inventory is not used for this,
because the agent is not trusted for authorization (D2). The server stores what the broker reports, keeps no second copy
of the table, and refuses work whose route or enforcement the device does not report as certified (`unsupported_route`,
`enforcement_unavailable`). The policy bundle's `route_overrides` turn a route off for a range of Windows builds without
a new module; the broker then reports that route `off` with the override's reason. When a route stops being certified on
a device that rules rely on, the server records an event and raises an alert. A grant waits for the device to
acknowledge the newest policy revision the server sent it, for at most 10 seconds, and is then refused with a reason the
technician can read.

**D27. The native route.** When the device's RMM policy turns it on (`jit.native_uac`, default off) and the device
reports the route certified, a standard user's Windows elevation prompt offers "Request access from IT" under "More
choices". The elevation provider (`itkj_jit_elevprov.dll`, loaded by `consent.exe`) does nothing until the user
selects it (D5). Then:

- The broker verifies the consumer: the pipe client is `%SystemRoot%\System32\consent.exe`, running as SYSTEM at
  system integrity in the requester's session, started by the Application Information service, and signed by
  Windows. It keeps that process open for the whole exchange. One provider instance makes one connection and one
  attempt. It also checks the certified scope on every prompt: the console session, not remote; a user who is not a
  member of Administrators; the prompt on the secure desktop (section 11.1).
- The observer (`itkj-jit-broker.exe observe`, a short-lived LocalSystem process on the prompt's desktop) reads the
  one window the provider reported. In its first reading, at once after the user selects the tile and where the matrix
  certifies it, it may open the prompt's own "Show more details" once to read the program's location, only if the
  prompt itself shows our tile selected with keyboard focus on our tile's item (read again, reads only, for at most
  1.5 seconds after the observer starts). It never types; the only focus change
  it causes is the one Windows makes when the link is opened (U4 as corrected after the prototype's gate review,
  section 11.3). What it reads decides the evidence class (D28).
- Release needs a server-signed `native_release` grant bound to the attempt, to the prompt (host process ID, creation
  time, session), and to the manifest digest. There is no local or offline native release: when its signed policy
  predicts an automatic approval (once automatic rules apply to the route, D28), the broker sends the request at once,
  and the server decides. Automatic continuation also needs the grant to say so (`native.continuation: auto`).
- The broker creates the account disabled, journals that it owns it, confirms the supervisor and the lease task are
  armed, and only then shows "Approved". At the user's Yes, or at automatic continuation where the tenant turned it
  on (U2), it checks everything again (section 11.4), journals the release, enables the account, and sends the
  credential in the reply to `release`. No other message on any pipe carries it.
- The credential is closed (a new random password, the account disabled) at the earliest of the account's sign-in
  (its logon session), its first process, and `native_auth_s`. The lease ends at its deadline plus the closure grace
  (as a managed lease does: "Save your work now" at the deadline, the account's processes ended when the grace is
  over), or early once the account has had no process for `native_quiet_s`. A non-urgent `revoke` moves the deadline
  to now (never later), reports the moved deadline at once, and gives the same grace, its notice saying the seconds
  really left (fewer when the deadline had already passed); an urgent one closes the lease at once.
- What runs is observed, not prevented. For a program prompt whose file the broker held (section 11.3), a first
  process whose image is not that file (compared by path and file identity; the held handle stands for the hash) is
  ended with the account's other processes and raises a critical alert (`native_mismatch`), and a sign-in whose first
  process was not seen raises a warning event; where no file was held there is nothing to compare and nothing is
  raised. Work handed to the Windows Installer service, services, and scheduled tasks runs as other identities and is
  reported as outside the lease's closure.
- Where it is offered: Windows 11 21H2 to 26H2 and Windows 10 21H2 and 22H2, on workgroup, domain-joined, and
  hybrid-joined PCs, for a standard user's prompt on the secure desktop in the console session. It is acceptance tested
  on none of them yet, and the report and the portal say so (the maintainer's decision of 2026-12-30, which replaces
  plan decision U14). Everywhere else the route reports `unsupported` and the provider is not registered.
- If the lab gates (plan S2.5) fail, the route is the credential-free hand-off instead (section 11.9), and nothing
  returns a credential to a prompt.

Section 11 is the whole contract.

**D28. Evidence says what was checked.** Each evidence field states what was really checked:

- Signature: `revocation` (`good`, `revoked`, `not_checked`, `offline`), from the local certificate cache only, so the
  broker still opens no network connection (D1). It is read from the certificate chains, not from Windows' result code
  alone, because Windows' default policy accepts a chain whose revocation status is unknown: `revoked` when any
  certificate in the signer's chain or the timestamp's chain is revoked; `good` only when every certificate below the
  root in both chains has revocation information that says it is not revoked; otherwise `offline` (security review of
  WS4, F2). A revoked certificate makes the signature `invalid`. `source` is `embedded` or `catalog`. Revocation does
  not change the class or `class_reason`: a `trusted` signature whose revocation is `offline` can still be
  `identified` on a managed launch, or `location_from_requester` on the native route. It decides automatic approval
  instead (decided by the coordinating session, N6 of the verification of WS4's fixes): an automatic approval
  (`auto_approve` or `user_confirm`) whose match rests on the publisher (a signer match) needs revocation `good`. With
  `offline` or `not_checked`, a technician decides (support approval): the request gets the flags `auto_blocked` and
  `revocation_unconfirmed`, and the trace's `rule` step is `downgraded` and says why. The broker's local and offline
  rules apply the same test, so such a match never approves on the device. A match on the SHA-256 digest alone, such
  as a managed launch on an exact rule, does not depend on revocation. Restricting rules match broadly (decided by the
  coordinating session, item 77): a `deny` or `security_review` rule that names a signer, by subject or thumbprint,
  matches it whenever the signature carries one, whatever its state and revocation (`trusted` with any revocation,
  `invalid` with a revoked certificate included, `untrusted_root`), because a revoked certificate is when such a rule
  matters most. Automatic rules do not apply to the native route (below); there the technician's dialog says when the
  revocation was not confirmed (section 8).
- Scan: names the content it scanned (`sha256`, `file_id`). A result for other content is not evidence for this file;
  while a scan of the exact content runs, the reason is `scan_pending`.
- Posture: `quarantined` is `null` when the broker cannot tell, never a guessed `false`.
- Native evidence class: `displayed` or `unidentified`. `identified` is not used on the native route. The broker
  learns which program a prompt is for only from the prompt, and the prompt's "Program location" line is the command
  line the requesting program supplied, not the file Windows starts (prototype rerun R2: in 6 of 6 runs the prompt
  named an installed file while Windows started a changed copy from a folder the user can write). The name and the
  publisher on the prompt come from the file Windows starts. `displayed` means the observer read the name and
  publisher. `unidentified` means nothing usable was read, or the prompt's text blocks are not a layout the observer
  knows (H22). The broker still examines the file the location line names (section 11.3), carries that file's
  evidence, and compares the first process with it (section 11.5). `class_reason` is never null on the native route:
  it is the first step of section 11.3 that failed, or `location_from_requester` when every step passed. That value
  says the named file is in a protected location, was checked through one held handle, and agrees with the publisher
  Windows showed (unless the prompt's publisher marker was not read, delegation item 88), and that nothing shows
  Windows will start that file. A native request that carries `identified` is
  invalid. An installer package is `displayed` with `not_a_program` (H25): its hash does not cover transforms or
  properties on the command line. Text read from the prompt is untrusted, shown as read, and labeled with its source.
  The requester of a native request is the user signed in to the prompt's session (`requester_basis: session_user`);
  the process that asked for elevation is `initiator: unknown`. The same-file check runs as that session's user, with
  the session's user token (section 11.3, delegation item 87).
- What may approve a native prompt. **Automatic rules do not apply to the native route** (gate review C1 and its
  rerun ruling). Nothing read from a prompt approves it without a person: the requesting program chooses what the
  location line says (rerun R2), and a program's arguments choose its work (rerun R1). `auto_rules` is `off` on every
  configuration (section 12.1). Where a rule would have approved a native prompt, evaluation sends it to a technician
  and records why (trace step `rule`, result `downgraded`, detail `native_auto_rules_off`), and the technician sees
  that reason. Automatic rules can return only in a later contract, with a source for the started file that the
  requesting program cannot set, behind that source's own gate. Hard denies, the blocklist, and the scan apply to
  every native request that carries evidence (the broker opened the prompt's file), whatever its class; the class,
  `class_reason`, and the prompt kind decide only who may approve (security review round 2, N2). For `displayed` the
  technician is told what Windows showed, what the requesting program supplied, and what the broker found in the file
  at that location (section 8). `native_displayed: deny` refuses a `displayed` prompt unless its `class_reason` is
  `location_from_requester` (`program_unexamined`, section 7.2): hygiene that makes sure the blocklist and the scan
  ran on the named file, not a stop for a program that names one file and starts another. Where Windows shows no
  verified publisher, or the `class_reason` is `publisher_inconsistent`, the technician must acknowledge that before
  approving, and the server enforces it (section 8). `unidentified` is denied (`program_unidentified`) unless the
  tenant setting `native_unidentified` is `technician`, which sends it to a technician who must acknowledge that
  nothing identifies the program. A prompt whose details the broker did not read, for any reason, is `unidentified`
  with `class_reason` `details_not_read`, never `displayed` (item 107): its kind, location, and command line are
  unknown, so nothing that needs them can run (the blocklist, the scan, and the hard denies on its file, the refusal
  of COM elevation, and the first-process comparison). The broker still sends it and does not refuse it by itself;
  the user can always type an administrator's password (D5). Approving any `unidentified` native prompt needs
  `jit.security` and an acknowledgment that names what is unknown (section 8). Kinds `installer_package` and
  `packaged_app` reach a technician at most whatever
  their class; `com_class` is refused (`unsupported_route`), because the program that receives the elevated object is
  unknown. After a `native_mismatch`, the device's native route is held until a technician clears the hold (section
  11.5). (Narrowed three times on 2026-12-08, after the WS0 security review, after the prototype's gate review, and
  after the gate review's rerun ruling: plan decision U6 allowed every `identified` prompt; see items 17, 27, and 65
  below.)

  Note for that later contract, not in force: the conditions the gate review set for an automatic rule on a native
  prompt, to be checked again against the new source. An automatic rule would apply only when all of these hold: the
  new source names the started file, and that file is in a protected location (`evidence.location.protected` true and
  `owner_allowance` present and false, every component of the resolved path writable only by SYSTEM, Administrators,
  or TrustedInstaller, no junction or symbolic link in the path, a local fixed disk); the prompt kind is `program`
  (section 11.3); its full command line was read (`observation.arguments` present, neither cut nor redacted, and at
  most 256 characters until the matrix certifies longer readings, section 11.3); the rule binds the file's SHA-256,
  its path, and the exact command line (`match.sha256`, `match.path`, and `match.arguments_exact`; H24); and where
  Windows showed a verified publisher, the signature's revocation is `good` (Signature, above). A program that runs
  what its arguments name (`mmc.exe`, command interpreters, script hosts, installers) is never approved by a rule on
  the program alone (rerun R1).

**D29. Rule combination.** Evaluation is deterministic and does not depend on database or group order. A deny dominates;
then security review, then support approval, then user confirmation, then automatic approval. The limits of the rules
that apply intersect: the shortest time, the strongest assurance (a scan is required if any rule requires one), the
narrowest child policy, the smallest launch count. The one exception is an override (`overrides_rule_id`): a rule of
narrower scope that names a broader rule, neither a deny nor a security review, replaces that rule when both apply,
limits included, so the override's limits hold even where they are wider than the replaced rule's (a longer time, a
looser child policy). They still intersect with those of every other rule that applies, and publishing an override needs
a second person's approval (WS2 security review L3). The `conflict` outcome and the `conflict_result` setting are
retired. A rule covers only requests of its own kind, on the server and on the broker alike (C12, delegation item 105):
a launch from the Technician Mode palette, of an application or a task, is kind `techmode_launch` and is matched only by
`techmode_launch` rules, never by an `app` or `task` rule, and a `techmode_launch` rule covers nothing else. Rules list
the routes they cover (`routes`), and a rule that lists none covers none. The list governs only the actions that can
lead to approval (`support_approval`, `user_confirm`, `auto_approve`). The restricting actions `deny` and
`security_review` apply to every route the rule's kind can take (`app`: `managed_launch` and `native_uac`;
`techmode_launch`: `managed_launch`; `task`: `fixed_task`), whatever the rule lists: a deny beats everything (WS2
security review M3). Existing rules keep the routes their kind covers today (`app` and `techmode_launch` →
`managed_launch`, `task` → `fixed_task`) and never gain `native_uac`: a rule that can approve covers the native route
only when someone adds it and that revision is approved and published (plan decision U18). A rule drafted from a request
(a pilot rule) expires after `pilot_rule_days` (14) unless someone reviews it: the expiry, `pilot_until`, is a field of
the rule itself (row and record), never of its editable body. Only the server sets it, when it drafts the rule, and
clears it when a later revision of the rule is approved and published. Past `pilot_until` the rule is out of force:
evaluation skips it, the next bundle leaves it out, and no bundle entry's `start_by` is later than it. Rules that carry
no `pilot_until` are not touched. A rule that can approve matches a signer by SHA-256 certificate thumbprint (64 hex
characters), never SHA-1. It may also bind the file's exact full path (`match.path`, section 6), which narrows it and
never matches alone; an automatic rule that covers `native_uac` must (D28, H24).

**D30. Offline bounds and presence.** Offline automatic rules carry `start_by` (no start after it), `finish_by` (no
lease runs past it: the deadline is capped by it), and `max_launches` per rule and bundle revision (default 10).
Nothing is renewed offline. A technician's lease begins closure after `presence_loss_close_s` without contact with the
server: 120 seconds for Technician Mode, and 0 (off) for QR sign-in, where the local hard deadline already bounds the
session (plan decision J5). The broker decides this from its signed policy; the server keeps raising `jit:presence`.

**D31. Contract version.** A broker registers with `proto: 2` in `register`; contract 2 is the only contract. Anything
else is refused with `update_required`: the server issues such a broker no grant, ends its requests `canceled` with
`reason_code` `update_required`, and shows "module update required" in the portal (delegation item 95). Unknown values: an unknown route, identity, evidence class, class reason, prompt kind,
decision, attempt, grant, lease, disposal, exchange, workload, or route state makes the frame invalid (an
`attempt_state` frame may carry only `canceled`, `stale`, or `expired`), and so does an `attempt_update`,
`grant_state`, `native_attempt`, or `lease` that leaves its state out; an unknown reason code reads as `internal`,
an unknown tile phase as `unavailable`, an unknown `native_unidentified` or `native_displayed` as `deny`, an unknown
`native_auto_continue` as `off`, an unknown, null, or absent `auto_rules` on the native route as `off`, an absent
`owner_allowance` on a native request as not `false` (security review round 3, N14), an unknown request state in the
per-session UI as `failed`, an unknown request or catalog item `kind` there as `other` (shown neutrally; a broker
never sends it), and an unknown value of any other field of its request view as absent, for display only: the UI pipe
carries no authority to the UI, while between the server and the broker the same values do, and there an unknown one
makes the frame invalid (section 3.1). An unknown `trigger` on the elevation pipe is refused.

**Decisions taken under delegation for contract 2** (WS0, 2026-12-07; each is the plan's recommended or the more
restrictive choice, and none touches what happens when someone types an administrator's password):

1. Native release always needs a server-signed `native_release` grant. There is no local or offline native release,
   even under an automatic rule.
2. `decision` is unsigned and authorizes nothing. A new down frame, `attempt_state`, lets the server end an attempt;
   it can never make one ready.
3. Grant v2 is signed under its own domain, `itkj-jit-grant-v2`.
4. Manifest v2 is the canonical JSON of a fixed 16-key object, with test vectors in `docs/jit-samples/`.
5. A Technician Mode lease's route is `managed_launch`. A native request is `kind` `app` with route `native_uac`.
6. When its signed policy predicts automatic approval, the broker sends the native request right after it verifies
   the prompt, and the tile says "Allowed by IT policy. The answer is coming." (`allowed`, `yes: none`) until a
   grant is held.
7. Design v2's `consumer_mismatch` is named `consumer_unverified`: the broker can say a host was not verified, not what
   it was.
8. `cleanup_pending` is retired as a state and as a reason code.
9. `update_required` reaches the device as `request_state` with that reason code; a broker below `proto` 2 is refused
   (D31).
10. Rules list routes; an empty list covers none.
11. Unknown authority values are refused; display values fall back as D31 lists.
12. `presence_loss_close_s` of 0 turns closure on presence loss off.
13. On the native route a grant is *held* from the moment the account is prepared and *consumed* in the same journal
    write as the release (section 11.4). A prompt that closes before Yes, a recheck that fails, or a `dropped`
    acknowledgement voids the grant once the credential is closed, and the decision stays redeemable.
14. `native_auto_continue` takes `off` or `on`; an unknown value reads as `off`.
15. The provider reports leaving and reselecting its tile (`selection`), and `release` names its `trigger`. The
    broker offers automatic continuation in the tile's status only while every condition in section 11.4 holds, and
    refuses an automatic `release` it did not offer. The observer opens "Show more details" only while the tile is
    selected. Both are narrower than D5 requires.
16. `observation.details_opened` records that the observer opened "Show more details".

After the security review of this contract (2026-12-08), also under delegation:

17. **For the maintainer: this narrows plan decision U6.** An automatic rule approves a native prompt only when it is
    `identified`, a program prompt, its full command line was read, and its file passes D6's location test in place
    (D28). A program the user can place next to files of their own (a planted library, a retargeted junction) is no
    longer approved without a technician. The broker's file handle is held until the first process is compared or the
    lease closes, and the first process is compared with that file by file identity. After the gate review's rerun
    ruling automatic rules do not apply to the native route at all (items 27 and 65), and these conditions are kept
    only as a note for a later contract with another source (D28).
18. **For the maintainer: the observer's "Show more details" (the maintainer's answer to Q1) keeps a guard.** The prototype measured that
    opening it moves keyboard focus to the link (P3, 20 of 20). The observer opens it at most once per prompt, at once
    after the user selects our tile and never later, and only if the prompt itself shows our tile selected with
    keyboard focus on our tile's item right before the action (gate review H21). It may read that again, reads only,
    for at most 1.5 seconds after it starts (lab 0.1.29); the provider's `selection` report is
    a second condition. It does not restore focus, which would be a second action. It stays off until the matrix row
    records three certification conditions: a keyboard user can reach Yes, No, and the password option from the link
    (rerun R6); the password typed while the observer opens details arrives intact (10 of 10); and the prompt's close
    time with and without the opening. U4's sentence "never types or moves focus" now reads "never types; the only
    focus change it causes is the one Windows makes when the link is opened". The focus move is listed among the
    route's accepted limits (section 11.8).
19. A grant gets one `grant_state`, and the server keeps the first. A consumed grant is never reported void, except a
    native release whose credential the provider `dropped`, and then only after the credential is closed
    (`credential_dropped`). A `grant_state` changes a slot only if its grant holds that slot's reservation.
20. Plan decision U9 changes: the credential is closed at the account's sign-in (its logon session appears), not at
    the first process; the first process and `native_auth_s` stay as later triggers (measured safe in prototype P6, 64
    of 64, and required by the gate review, H16). A release Windows took whose sign-in the broker did not see is
    `unconfirmed` (`sign_in_unobserved`), not `unused`.
21. Plan decision U8 changes: `native_wait_s` defaults to 100 seconds instead of 120, counted by the broker on a
    monotonic clock from the tile's request, and the server refuses more than 105 (Windows closes the prompt about
    122 seconds after it opens or after the last input in it, pointer movement included, and never earlier than 122
    seconds after the Yes that sent the request). The wait is advice to the user and the technician, never a safety
    control: release still needs the live host. Provisional until the prototype's reruns R3 to R5 (section 11.6).
22. Prompt kinds: `program`, `installer_package`, `com_class`, `packaged_app`, `unknown`. Only `program` can be
    approved automatically; `com_class` is refused on the native route. (Amended by item 107: the kind is read only
    from the prompt's details line, so a prompt whose details were not read has kind `unknown` and may be COM
    elevation or an installer; it is `unidentified` with `details_not_read`, and its acknowledgment says so.)
23. The setting `native_displayed` (`technician` by default, or `deny`) lets a tenant require `identified`. (Amended by
    item 107: a prompt whose details were not read is `unidentified`, so `native_unidentified` decides it, never
    `native_displayed`.)
24. The `native_release` grant says whether the work may continue without a second Yes (`continuation`), set by the
    server from what it told the approver; the request says whether the user's Yes sent it (`sent_by_user`).
25. A new provider instance in a prompt ends the older attempt of that prompt (`stale`); a re-grant keeps the
    attempt's ID.
26. At most 10 tile selections per session in 10 minutes start an observer, and at most 2 accounts are prepared per
    session at a time; beyond that the tile shows `unavailable` (`rate_limited`).

After the prototype's gate review (2026-12-08, verdict: go with conditions), also under delegation:

27. **For the maintainer: automatic rules are off for the native route** (capability `auto_rules`, D28). Technician approval
    ships without them, and evaluation records why a rule did not approve. The gate review made this last until the
    matrix recorded reruns R1 and R2; its rerun ruling made it permanent while the prompt is the only source of the
    program's identity (item 65).
28. `identified` also requires a strict path parse and a location the requesting user cannot write (H23); a file the
    user could change is `displayed` (`location_user_writable`). An installer package is `displayed` at most this
    round (H25). A prompt layout the observer does not know is `unidentified` (H22).
29. Once the user leaves our tile after the Yes that sent the request, automatic continuation is withheld for the
    rest of the attempt, even if the user comes back, and it is never offered after the wait budget (H27). The broker
    decides from the provider's `selection` reports.
30. The logon session decides a release's outcome; security-log events can confirm but are never the only signal,
    because audit policy can turn them off (H15).
31. The elevation pipe is SYSTEM only (H8). The provider trusts the pipe only if its server is LocalSystem in session
    0 running the installed broker, opens it at identification level (H5), and does nothing at all before the user
    selects its tile (H1).

After round 2 of the security review (2026-12-08), also under delegation:

32. A serialized credential Windows hands the provider (`SetSerialization`) is never copied, kept, unpacked, or
    changed; the provider answers `E_NOTIMPL` (N1). This replaces the gate review's H3, which had the provider wipe
    it: after a wrong password on the password option that buffer holds what the person typed, and wiping it could
    cost the option its retry state, which D5 forbids. The broker recognizes a rejected release from the new provider
    instance instead (section 11.5).
33. A native request carries the evidence of every file the broker opened, whatever the class, and the manifest holds
    its SHA-256 whenever it was measured. Hard denies, the blocklist, and the scan apply to every request with
    evidence; the class decides only who may approve (N2). The broker opens a file only for a path parsed strictly.
    `class_reason` is an enum on every side (N10).
34. Until the matrix certifies that long command lines are read in full, a reading longer than 256 characters counts
    as cut (N7). At release, a field read at approval and not shown again counts as unchanged (N8).
35. A `dropped` is honored only while the exchange is `released` and no logon session or process of the account exists
    after the close (N3), and no logon session was skipped because the LSA could not describe it (delegation item 93).
    Only a 4625 whose caller process is the verified host marks a release `failed`, and a sign-in seen after `failed`
    wins (N4). A `grant_query` for a released grant is answered once its outcome is known (N5). `continuation: auto` is
    issued only in a grant for the attempt the request named (N9).
36. `evidence.location.owner_allowance` says whether `protected` rests on D6's trusted-owner allowance; native
    `identified` needs it false (N6). A prompt is `program` only on a positive reading (N10).

After the first workstream hand-overs (WS6 per-session UI and WS7 web, 2026-12-08), also under delegation:

37. The shared state enums stay strict, because between the server and the broker they carry authority. The
    per-session UI reads an unknown value of a view field as absent instead (D31, section 3.1), which
    replaces WS6's workaround of dropping such keys before parsing.
38. A `native_handoff` event names its attempt (`attempt_id`), and the request view carries the lease's `workload`,
    so the UI can say a program finished (`ended`) or that completion is unknown (`no_process`).
39. Request rows' count of asks is renamed `ask_count`, so `attempts` names only the record's list of attempts.
    WS7 suggested `attempt_count`; that name would read as the length of `attempts[]`, which counts something else.
40. A native request's record carries `native.continuation_if_approved`, so the approver sees before deciding
    whether the work would start without a second Yes. The approval sends back the value it showed, and the grant
    says `auto` only when both are `auto`.
41. Each route in `GET /jit/capabilities` and on the device tab carries `automatic` `{available, reason}`, which the
    server derives from the route's state and, for the native route, the device's `auto_rules`. Lifting C1 then
    needs no web release.
42. `pilot_until` is a field of the rule, set and cleared only by the server, and cleared when a later revision is
    published (D29).
43. `conflict_result` leaves the settings document: stored values are dropped, and a `PUT` that sends it is refused
    as an unknown key.
44. The lease list filters `access=unverified` and `disposal=open` replace `cleanup=1`, which stays as an alias of
    `access=unverified`; the summary counts `closure_unverified` and `disposal_open` instead of `cleanup_pending`.
45. A native lease can be renewed under the same rules as a managed launch. A renewal extends only the deadline of
    the work already running: it never re-enables the account, sets or releases a credential, or needs a prompt
    (section 11.5).
46. A native request's `source` is `elevation_provider`, as a QR sign-in's is `credential_provider`; a hand-off
    request is `session_ui`. WS7 assumed `native_uac`, which names the route, not where the request came from.

After round 3 of the security review (2026-12-08), also under delegation:

47. The native approval wording says what is known (N11). After the gate review's rerun ruling every native dialog
    opens with three lines, each labeled by its source: what Windows will do, what Windows shows for the program it
    will start, and the location and command line the requesting program supplied, which may name a different file.
    Then it says what the broker found in the file at that location, and that a different file would be found only
    after it starts (section 8). The `identified` wording and its caveat about rerun R2 are gone. A sign-in whose
    first process was not seen is a warning event, and the broker watches process creation rather than sweeping.
48. The first process is compared with the held file for every program prompt whose file the broker opened, not only
    for `identified` ones (N13).
49. The provider latches as well as the broker: once the user leaves its tile after the Yes that sent the request,
    it never asks Windows to enumerate again or sends `release` `auto` on that instance. Requests on the elevation
    pipe may overlap, so `selection` is never queued behind a pending `status` (N12).
50. An absent `owner_allowance` on a native request is not `false`, and a null or absent `auto_rules` is `off` (N14).
51. `native_displayed: deny` refuses every `displayed` prompt, examined or not, and its wording now says so (N15). A
    middle value that refuses only what was not examined was considered and left out: it can be added later as a
    new value without changing the existing two.
52. A released instance that says `bye` or loses its connection while the host process lives, with no logon session
    5 seconds later, marks the release `failed`, so a rejected release is closed without waiting for the user to
    select the tile again (N16). The 5 seconds are provisional until the matrix records check 5.

After WS2's hand-over and security review (2026-12-08), also under delegation:

53. An unknown request or catalog item `kind` in the per-session UI reads as `other` and is shown neutrally, so it
    never fails the view (D31). Nothing reads authority from the kind.
54. Rules gain `match.path`, the file's exact full path (compared ignoring case after normalization, never a
    pattern), so an automatic native rule can bind the path as D28 and H24 require. It decides nothing on the native
    route until gate condition C1 is lifted, and is ready then.
55. Decided by the coordinating session: the restricting actions `deny` and `security_review` apply to every route
    of the rule's kind, whatever its `routes`; route opt-in (U18) governs only the actions that can lead to approval
    (WS2 security review M3). `support_approval` stays with route opt-in, because the decision names only the two
    restricting actions.
56. An override replaces the rule it names, limits included, so its limits can be wider than the replaced rule's.
    D29 now says so, as `docs/api/jit.md` already implied (WS2 security review L3).

After WS4's security review (2026-12-08), also under delegation:

57. The broker examines the prompt's reading exactly as read: it opens the path as read, cleaning applies only to the
    copies stored and shown, and a reading that cleaning would change, or that holds an invisible character, is never
    `identified` (`path_unparsed`, and that path is never opened; `command_line_incomplete`;
    `publisher_inconsistent`). `arguments.exact` is the command line as read. The 256-character limit is measured on
    the whole line as read, before it is split (F1, F3).
58. Before `identified`, the broker opens the path again as the requester and requires the same file; otherwise
    `file_unreadable` (F5; item 63 says which token). The technician's dialog says so when such a request carries
    evidence, and says when the configuration is not certified to read the path.
59. `identified` needs the matrix row's observation level `path`; a path read on a `name_publisher` row is
    `path_not_shown` (F4).
60. Revocation is read from the signer's and the timestamp's certificate chains: `good` only when every certificate
    below the root says not revoked, `offline` when any cannot tell (F2).
61. The row column `long_command_lines` gets no report field now, because no row sets it and the server's own
    256-character limit for automatic approval can only be stricter than the broker. Before any row sets it, the
    report gains a field for it and the server checks it (WS4's delta review, D3).
62. Each row records Windows' prompt limit (`prompt_limit_s`, 122 seconds from P1t), which the broker reads from its
    own row. It stays off the wire, because the server's bound on `native_wait_s` is fixed (100 by default, never
    above 105; gate review C3).
63. The same-file check runs as the requester, with the token of the process that asked for elevation, whose logon ID
    must equal the request's `requester.logon_id`. Without such a token the step fails (`file_unreadable`). The token
    of the interactive session's user is not enough, because drive letters belong to the logon session and a user can
    start a process in a second logon session of their own without a password (N1 of the verification of WS4's
    fixes). The rerun ruling made a rerun of this case moot, because the requesting program can name any file; WS8
    keeps one case: an honest request from a drive letter that exists only in the user's session classes
    `file_unreadable` and raises no false `native_mismatch`. Revised by item 87: the check now runs with the prompt
    session's user token.
64. Decided by the coordinating session: revocation does not change the class or `class_reason`. An automatic
    approval (`auto_approve`, `user_confirm`) whose match rests on the publisher needs revocation `good`; with
    `offline` or `not_checked` a technician decides, the request is flagged `revocation_unconfirmed`, and the approval
    dialog says the revocation was not confirmed. A match on the SHA-256 digest alone does not depend on revocation
    (N6 of the same verification). On the native route automatic rules do not apply, and the dialog says so wherever
    a trusted signature's revocation is not `good`.

After the gate review's rerun ruling (2026-12-08, reruns R1 to R9; verdict still go), also under delegation:

65. **For the maintainer: automatic rules are off on the native route for good, and `identified` leaves it** (narrows U6
    again). Rerun R2 showed that the prompt's location line is the command line the requesting program supplied, so a
    standard user's program can make it name a file Windows does not start; rerun R1 showed that a program's
    arguments choose its work. Native prompts are `displayed` or `unidentified`, and a native request that carries
    `identified` is invalid. `class_reason` is never null on the native route; `location_from_requester` says the
    named file passed every step of section 11.3, which H23 now defines instead of `identified`. Automatic rules
    return only with a source for the started file that the requesting program cannot set, with R2's variants run
    again on that source, and after a new gate review (C1). Where items 17 to 64 say `identified` for a native
    prompt, read `class_reason` `location_from_requester`: `native_displayed: deny` lets through the same prompts as
    before (item 51).
66. **For the maintainer: two acknowledgments.** A technician may approve a `displayed` prompt for which Windows shows no
    verified publisher, or one whose `class_reason` is `publisher_inconsistent`, only after acknowledging what it
    means; the server enforces both, as for `unidentified` (section 8). The stricter choice for each is to deny it by
    default. Every other native approval needs no extra step, because a tick given every time stops meaning anything.
67. A mismatch at the first process ends the account's processes at once, with no grace period, in the order of
    section 11.5; the lease's workload is `terminated` with `native_mismatch`, the alert carries the path and hash of
    what ran, and the decision is spent. This is detection, not prevention, and does not bring automatic rules back.
68. **For the maintainer: decided by the coordinating session, the device's native route is then held.** After a
    `native_mismatch` the server refuses native requests from that device (`native_route_held`), issues no
    `native_release` grant to it, refuses to approve its native requests already waiting, and refuses to renew any
    native lease on it (`409 native_route_held`, item 85), until a technician with `jit.security` clears the hold.
    The grants and the waiting requests are included so that no decision made before the mismatch can still be
    redeemed (accepted by the coordinating session). Clearing needs a note and is audited (section 11.5). The gate
    review recommended the hold and left it to the coordinating session as new behavior.
69. The product sends no input to the prompt's desktop (H28): rerun R4 showed that a pointer move every 10 seconds
    kept a prompt open for 200 seconds, and D5 forbids prolonging a prompt. The one exception is H21's single guarded
    UI Automation invoke, which is not input.
70. Gate condition C3 is met (reruns R3 to R5 and R7): item 21's values are no longer provisional, and the wait
    budget has no second end at the prompt's start plus 115 seconds. C4's keyboard part is met (rerun R6); the H21
    guard and the opening's two other certification measurements stay open (item 18). (2026-12-09: on the lab row the
    guard's checks failed on every prompt, so no run of the product has opened the details yet; see item 107.)
71. An `unidentified` prompt's `class_reason` is `layout_unknown` when the prompt's layout is unknown. When nothing
    usable was read, it is `path_not_shown` if the prompt showed no details line and `path_unparsed` if it showed one
    that cleaning leaves empty: the first step of section 11.3 that fails. So `class_reason` is never null on the
    native route. The ruling did not name a value for this case; WS4 decided it. (Amended by item 107: a prompt from
    which no details line was read is `details_not_read`, whatever else was read.)
72. The request block that `consent.exe` reads in the Application Information service's memory stays excluded (plan
    section 4.2). Lifting that is the maintainer's decision.
73. The dialog's sentence that the device could not confirm the publisher's certificate is not revoked now shows on
    any native dialog whose file has a trusted signature with revocation not `good`, since the `identified` part of
    the dialog it sat in is gone (section 8; accepted by the coordinating session).
74. D28 keeps, after the ruling's paragraph on the native evidence class, its sentences on text read from the prompt
    (untrusted, shown as read, labeled with its source), on the requester (`requester_basis: session_user`, the
    asking process `initiator: unknown`, its token used only for the same-file check), and on installer packages
    (`not_a_program`, H25), because the ruling's paragraph replaces only the definition of the class (accepted by the
    coordinating session).
75. The names the rerun ruling left open, agreed with WS7 and WS1: the decide body's
    `acknowledge_no_verified_publisher` and `acknowledge_publisher_inconsistent`; the device's `native_hold`
    `{since, reason, request_id?, lease_id?, image?, sha256?, alert_id?}` or null; `POST
    /jit/devices/{id}/native-hold/clear` with a required note, audited as `jit.native_hold_clear`, with the event
    `native.hold_cleared`; `409 native_route_held` on approve; and `workload.first_process.sha256`, the hash of the
    image that ran (item 76 says when it may be absent).

After WS3's hand-over (2026-12-08), also under delegation:

76. A lease report's `workload` gains `reason_code` (optional, absent unless set), which says why the workload reached
    its state: a mismatch is `terminated` with `reason_code: native_mismatch` (section 11.5). The broker reports
    `first_process.sha256` on every mismatch whose image it can read; when the image cannot be read it is absent, and
    the server accepts the report and shows the hash as not reported.
77. Decided by the coordinating session: restricting rules match broadly. A `deny` or `security_review` rule that
    names a signer, by subject or thumbprint (`signer_subject`, `signer_thumbprint`), matches the file's signature
    whenever the signature carries that signer, whatever its state and revocation: `trusted` (revocation `good`,
    `offline`, or `not_checked`), `invalid` (a revoked certificate included), or `untrusted_root`. A revoked
    certificate is when such a rule matters most. Rules that can approve keep N6: a signer match approves only a
    `trusted` signature whose revocation is `good` (D28).
78. Decided by the coordinating session: after a mismatch the broker's passes to end the account's processes stop
    after at most 20 (WS3's `MISMATCH_PASSES`). A process that survives them fails the closure's `processes_ended`
    check, so the lease is `closure_unverified`; the mismatch alert and the native route hold stand as before
    (section 11.5).
79. Decided by the coordinating session (WS3's decision 33): a halt, or a policy that halts, turns the native route
    off, or overrides it, withdraws every prepared native lease at once instead of leaving it to fail its checks at
    release; the account is closed and the grant voided (`policy_denied`, section 11.4).
80. Decided by the coordinating session: the N11 warning for a first process the broker never saw. At lease close the
    broker raises `native_first_process_unseen` (warning, once per lease) when the prompt kind is `program`, a file was
    held, no process of the account was ever seen, and the account's sign-in was seen or could not be ruled out (a lease
    a watch gap closed, with no sign-in on record, in a round that could not read the account's sessions or saw a
    session or process of the account, or skipped a session it could not describe, or after the provider answered
    `returned`; WS3's decisions 72 and 74, W3V6-L1, W3V7-L1); the workload stays `no_process`, or is `terminated` when a
    watch gap closed the lease (item 90). It is never raised for `installer_package`, `com_class`, or other kinds, where
    `no_process` is normal (section 11.5). Amended by the coordinating session (W3V5-L2): "or could not be ruled out".
    The warning's details say which, `sign_in` `seen` or `not_ruled_out`, and the broker journals a sign-in it could not
    rule out before it closes the lease, so a restart still warns (WS3's decision 69). A warning is owed until it is
    stored and marked raised: a broker that stops in between raises it at the lease's close or its next start (WS3's
    decision 73). Item 86 escalates repeats.

After WS1's hand-over (2026-12-08), decided by the coordinating session:

81. Item 19 is refined (WS1's review, L5): evidence of use spends the decision whichever grant holds the slot. A
    `consumed` after a recorded `void`, or a lease from a grant that no longer holds the slot, ends the decision
    `spent` with `grant_reused`; the grant holding the slot is invalidated and revoked, and the major alert
    `jit:grant-reuse:<grant>` is raised (section 5.2). A `void` still changes a slot only for the grant holding it.
    `grant_reused` is in the shared reason-code list on every side (section 7.3).
82. WS1's review, L3: a broker may receive a `revoke` of scope `grant` before or after that grant's frame. It keeps
    the revoke and refuses a later `grant` frame with that `grant_id` (section 4.4, the `revoke` frame). The broker
    meets this by journaling the revoke for any grant ID, seen or not, for the boot the grant is bound to, and
    checking every grant frame against the journal, across a restart too (WS3's decision 42). Amended by the
    coordinating session after the Fable verification of WS3: after every broker `register`, the server sends `revoke`
    again for every unexpired revoked grant of the device, and a broker that cannot journal a revoke keeps it in
    memory where the grant checks look and writes it first when the journal recovers.
83. Decided by the coordinating session (the Fable verification of WS3, M2): the native route needs a live
    process-creation watch. Without one, `prepare` and `release` refuse with `unsupported_route` (section 11.5).
84. Decided by the coordinating session (WS5's review, item 7): on any failure of its link to the broker the
    elevation provider shows one fixed string, "IT cannot be reached from this prompt. Choose No, or enter an
    administrator's password." Password elevation always stays available (D5; section 3.4).
85. Decided by the coordinating session (the Fable verification of WS1, VN1): the native route hold also refuses
    renewals of any native lease on the device (`409 native_route_held`; item 68, section 11.5).
86. Decided by the coordinating session (the Fable verification of WS3): each `native_first_process_unseen` on a program
    prompt raises a major alert (`jit:native-unseen:<device>`). A second one on the same device within 7 days holds the
    device's native route with reason `first_process_unseen_repeated`, cleared like any hold (section 11.5). A watch gap
    that closes a lease right after its release counts here like an unseen first process (Fable's WS5b delta review,
    Y4): a standard user may be able to make the watch lapse, which turns a would-be mismatch into a gap closure.

From the Fable review of WS5b (815dc5c, B3), decided by the coordinating session:

87. The same-file step (section 11.3, step 3) runs as the user signed in to the prompt's session, with that session's
    user token (`WTSQueryUserToken`) and its logon ID. This revises N1 of the verification of WS4's fixes and item 63:
    the token of the process that asked for elevation is not available to the observer, because naming that process
    needs the request block, which stays excluded (item 72). A user can open a second logon session of their own with
    other drive letters, but rerun R2's N1 case showed that the elevated launch resolves the path in the global
    namespace, and the check after the start, by handle and path (section 11.5), catches a file that differs.
88. A null `publisher_verified` (the prompt's verified-publisher marker was not read) means not checked: it never
    gives `publisher_inconsistent` on its own (section 11.3, step 6), and a `displayed` prompt with it still needs
    `acknowledge_no_verified_publisher`, with its own sentence (section 8). A `trusted` signer must still match the
    publisher name shown, and "unknown" shown for a signed file stays inconsistent (WS4). A known gap, accepted:
    without the marker, a named file the broker finds unsigned while the prompt shows a publisher passes step 6; the
    first-process comparison (section 11.5) catches it. The marker is a lab item on the lab's build 26200.9974.

From WS3's verification fixes (69ed508, c771a86, 7901a39) and WS5's wiring review (225cd4f, 27f5af3), decided by
the coordinating session (section 11.5):

89. Exact names (WS3 decisions 57 and 58; Fable W3V3-M1, L2). The opened image's normalized final path must equal the
    held file's exactly, case included, and the kernel's start name must equal exactly the held path or the path the
    hold was opened by (8.3 short names kept). WS3 showed on a folder marked case-sensitive that ignoring case lets a
    decoy rename a folder and link the held file back in, or put a junction in its place. If the lab finds an honest
    start whose name differs, the fallback is to compare each component with the long or the short name of the held
    path's entry at that place, never to ignore case.
90. Gaps and older processes (WS3 decisions 59 to 62; W3V3-L1, L3, nits). A lapse of the watch after the release, before
    any first process is on record, closes a lease with a held file (`terminated` with `enforcement_unavailable`;
    `native_first_process_unseen` when the account signed in or that could not be ruled out, item 80); a lease with no
    held file is not closed. A matching first process is a mismatch while an older process of the account runs (the
    oldest is recorded as the first), and so is an unreadable process list. A renewal keeps the watch live at most 30
    seconds ahead. `prepare` refuses a `program` prompt whose file was measured through the hold but which arrives
    without it.
91. The notice window (WS3 decisions 63 to 65; WS5b wiring review X1, W3V4-M1). The window is one-sided: a process
    created at most 100 ms after the notice's `TIME_CREATED` and at most 10 seconds before it, both starting values
    for the lab. It replaces the two-sided 100 ms first written under item 83. A process that ended before it could
    be opened is not listed, so a short-lived helper does not turn an honest match into a mismatch. Each judgment
    against a held file logs the names it compared.
92. WS5 (wiring review X2; 225cd4f). The native route's process-start notice names only the image's file name, which
    cannot be opened, so no image name is compared from it: a first process gone before it is opened, with nothing of
    the account running, is always `native_first_process_unseen`, and item 86 escalates repeats. This is a stated limit
    (Fable's WS5b delta review): when a first process is gone before it is held, nothing of the account runs, and the
    notice names another image, the result is unseen, not a mismatch. It is acceptable for release only if the lab shows
    honest programs gone before the hold in fewer than 1 in 1,000 program elevations; above that, the route needs a
    better source, such as a real-time kernel process trace. A weak compare of the bare name waits for the lab's word on
    `ProcessName`. A held file whose path cannot be read refuses the grant (`enforcement_unavailable`), never passed on
    with no file to compare. The warning for a first process gone before it was opened carries the notice's process name
    in its details (`process_name`, cleaned, at most 260 characters), for the technician only: it is never compared and
    decides nothing (WS5b review Y2, WS3's decision 71).

From WS3's fixes (3aa58f8, 9397358, b732381), decided by the coordinating session (sections 11.4 and 11.5):

93. Nothing the broker could not see rules anything out (WS3's decisions 74 to 76; Fable W3V7-L1). A logon session the
    LSA lists but cannot describe (usually one that ended between the listing and the read) may be the account's, so a
    skipped session never lets the broker conclude the account is unused or gone. A watch round that skipped one does
    not rule out a sign-in, and no round does once the provider answered `returned` (item 80). A `dropped` is not
    honored while either look skipped one: the grant stays consumed and the release is watched as one with no answer
    (item 35, section 11.4). A release whose round at `native_auth_s` skipped one is `unconfirmed`
    (`sign_in_unobserved`), not `unused`. The closure's `sessions_logged_off` fails while a skipped session is still
    listed at the next read (D25, items 98 and 104), and a `dropped` journaled before a restart is voided at start only
    when the account is provably quiet. The warning raised when the release settles has its own text for each ending:
    `credential_unused` "The released credential was not used to sign in.", `sign_in_unobserved` "The released
    credential may have been used to sign in, but no sign-in was seen.", and `sign_in_failed` "Windows rejected the
    released credential." A device with a session the LSA can never describe would warn at every gap close; the lab
    checks how often that happens.
94. A wall-clock change never yields a match (WS3's decision 77, from lab item 14: the lab saw a process's creation time
    fall 3.2 s before its notice's across a 5 s backward step). The broker reads the wall clock against the interrupt
    clock, which cannot be set; a move of more than 50 ms plus 2 % of the time between two readings is a change, also
    measured over at least a second (item 97). `CLOCK_WINDOW` is 120 seconds, the most a noticed process can precede its
    judgment. Near a change no time comparison gives a match (section 11.5): a notice whose order against the record is
    ambiguous reads untold, unless it matches, which leaves the record as it is; a tie that fails is untold for the held
    file, not renamed, and gone for anything else (item 96); a tie that holds is taken as it stands; and after a change
    since the release, a match stands only while no other process of the account runs, and is otherwise untold. An
    untold first process is recorded with `matches` null and `clock_changed: true` and raises
    `native_first_process_unseen` with `clock_changed: true` in its details; item 86 counts it like any unseen warning.
    A mismatch stays final. WS3 narrowed the rule for a tie that fails: only the held file, not renamed, is untold, and
    anything else is judged as gone, so a decoy running as the administrator cannot set the clock back to turn its own
    mismatch into a warning.

From the Fable verification of WS3's fixes (3aa58f8 to 6474a08), decided by the coordinating session, item 95 by the maintainer
(sections 6, 11.5, D25, D31):

95. Contract 2 is the only contract, and the broker accepts version 2 policy bundles only (maintainer, 2026-12-08; WS3's
    decision 79). Contract 1 is dropped on every side before the first release: the server builds version 2 bundles only
    and refuses a broker that does not register with `proto: 2` (`update_required`, D31), and the web drops contract 1's
    forms. The broker refuses any other `v` as `malformed`. Every field section 6 shows is required in a version 2
    bundle (WS3, 6393f82 and d35b0ba, then coordinator decision 83, item 102): `route_overrides` is an empty list when
    none applies, so leaving a field out can never drop an override or a value the server set. A required field may be
    null only where its value is optional (a rule's `until` and `match.path`, for example), but it must be there. A
    `policy.json` of another version, left from an upgrade, is refused at start, and the broker runs with no policy,
    accepting no grant, until the server's next bundle (section 6).
96. Near a clock change the broker ties first (WS3's decision 80; Fable W3V8-L1). It ties a process to its notice by
    time, as on a steady clock. Only when that tie fails and a change lies within `CLOCK_WINDOW` does it open the
    process again without the time check, and only to recognize the held file, not renamed, which is untold. Anything
    else stays gone, a process that runs as another user or whose image cannot be read included, and is judged as a gone
    process always is (items 90 and 92). The untied open can give no result but untold, so a process ID taken over by
    another user's process never turns a gone first process into a mismatch.
97. A change made in small steps, and a reading split by a thread switch (WS3's decision 81; Fable W3V8-L2 and nit 3).
    The clock watch compares each reading with the one before it and also with a kept reading at least 1 second old,
    each with the allowance of 50 ms plus 2 % of the time between them, so a change made in steps that each stay under
    the allowance is still seen. Each reading reads the interrupt clock on both sides of the wall clock, and judges a
    change only when the two interrupt-clock reads agree, so a thread switch between the reads never looks like a
    change.
98. The closure's logoff check counts only a skipped session that is still there (WS3's decision 82; Fable W3V8-L3). A
    logon session that ends between the listing and the read is skipped, and any signed-in user can start and end
    sessions of their own, so counting every skipped session let one user turn another's closure into a major alert.
    `sessions_logged_off` asks whether a session is there now: it fails only for a skipped session whose ID the LSA
    still lists at the next read, and one no longer listed has ended (D25). `dropped` and `unused` ask about the past,
    so for them every skipped session still counts (item 93).

From the lab's W5 finding on 0.1.27-lab (2026-12-08), decided by the coordinating session (section 11.5):

99. The process watch's canary is created while the broker impersonates LocalService (WS5b; the WS5 delta review's W5).
    A start notice's `Sid` is the creating thread's effective token, not the new process's own. Measured on VM 165
    (build 26200.9974): a process that SYSTEM starts as another user with `CreateProcessAsUser`, without impersonating,
    is noticed as SYSTEM, while `runas` (the secondary logon service) and the UAC over-the-shoulder path (AppInfo),
    which create the process while impersonating the account, are noticed as that account (lab note
    `native-uac-proto-lab.md`, "Win32_ProcessStartTrace — SID and timing", the table by launch mechanism). On 0.1.27-lab
    the broker created the canary with `CreateProcessAsUserW` from its SYSTEM thread, so every canary notice named
    SYSTEM (`S-1-5-18`), the watch never went live, and no native lease could run on VM 165. Created while impersonating
    LocalService, the canary is noticed the way AppInfo's starts are, so a canary noticed as `S-1-5-19` proves what the
    watch relies on: a start made under the account's impersonation names the account. Where that creation fails, the
    broker creates the canary with `CreateProcessWithTokenW` (the secondary logon service, noticed as the target in the
    same table). A canary noticed as anyone else still clears the watch, so the route fails closed.
100. The account's first process is the first process created by a thread acting as the account, and running as it
     (Fable W5V1-L1; a known limit, accepted by the coordinating session on 2026-12-08). The watch ties a process to the
     account by its start notice's `Sid`, the creating thread's effective token (item 99). So a process running as the
     account that SYSTEM starts with the account's primary token and no impersonation is named SYSTEM in its notice, is
     never tied to the account, and is never opened or compared. Starting one needs the account's password or token,
     which a standard user never gets. A program elevated through the prompt is started by AppInfo while it impersonates
     the account, so it is noticed as the account (section 11.5, H20 and H26).
101. A `displayed` native approval needs a reading of the prompt at release; an `unidentified` one (only with
     `native_unidentified: technician`) releases without one, as before C3 (Fable W5V2-L1, decided by the coordinating
     session on 2026-12-08). Since C3 the grant's evidence age is counted from the read made at release (section 11.4,
     check 4), so the 120-second bound covers only the seconds inside one release call; how old the technician's view
     may be is bounded by the prompt's life, `pending_lifetime_s`, `redeem_s`, and the grant's `redeem_by` (Fable
     W5V2-N1). A `displayed` prompt had fields read at approval, and a read at release that fails, or no longer matches
     a known layout, cannot show they are the same, so it is a change. An `unidentified` prompt had nothing usable read
     at approval, so there is nothing to compare; the technician approved it knowing that.

From the Fable verification of WS3's 9925c50 (nothing of medium severity or higher), decided by the coordinating session
on 2026-12-08 (sections 4, 6, 11.5, D25):

102. Every bundle field is required (coordinator decision 83). Item 95 listed the fields whose default is looser than
     what the server may have sent; now every field section 6 shows must be there, those whose default is the stricter
     value (`native_unidentified`, `native_auto_continue`, `guardrails.require_scan`, `deny_unsigned_auto`,
     `offline_allow_vm`, and a rule's `routes`, `start_by`, and `finish_by`) and the advice `native_wait_s` included. A
     field added after contract 2 shipped is the exception, because servers released before it do not send it: it may
     be absent and then reads as its stricter value. There is one, `native_other_providers` (`false`). A
     field may be null only where the contract marks its value optional, and those are exactly (WS3, 9331585): the
     bundle's `client_id`; a route override's `min_build`, `max_build`, and `reason`; an automatic rule's `working_dir`,
     `until`, `start_by`, `finish_by`, and `max_launches`; a `match`'s `arguments_exact` and `path`; and a catalog
     item's `adapter` and `route`. A `match` list may be null, which reads as empty. A bundle with any other field null
     or left out is `malformed`, and so is a hard deny whose `match` names no evidence list (`sha256`,
     `original_filename`, `signer_subject_sha256`, and `item_id` all empty or null). The cross-side test checks that a
     bundle from the server's `buildPolicyV2` passes the broker's check with every field required. A refused bundle
     stops the whole module on that device: grants stop because the revision is never acknowledged, and the broker's
     own approvals stop too (item 103). So the cross-side bundle test is a required gate for any change to
     `buildPolicyV2`, the bundle types on either side, or the broker's policy parser: `go test ./internal/jit/ -run
     Cross` and the broker's `cross_down` and `cross_up` must pass (Fable, N2). A change that adds or removes a code
     in `decision_reasons.json`, or changes any shared fixture in `docs/jit-samples/generated/`, regenerates both
     sides with `KAJIGGER_UPDATE_CROSS=1`: the server first (from `server/`, `go test ./internal/jit/ -run Cross`),
     then the broker (from `agent/`, `cargo test -p kajigger-jit-broker cross`, never with `lab-certification`),
     because the broker builds its upstream fixtures from the server's. Then it runs the Go `Cross` tests and the
     broker's `cross_down` and `cross_up` again without it (WS8, after WS1's 554ea19 left the broker's side stale).
103. A refused newer bundle stops automatic approval (coordinator decision 84). When the broker refuses a bundle that is
     authentic (its signature verifies) and whose `revision` is above the one in force, the server has changed the
     device's policy in a way the broker could not take, so the bundle in force may no longer say what the server means.
     Until it accepts a bundle of at least that revision, the broker approves nothing automatically, online or offline,
     and reports that in its `state` frame (section 4): `policy_refused_revision` names the refused revision and
     `policy_status` stays at the refusal status, so the server's `jit:policy` alert (a status not `ok` for more than 2
     minutes, section 4.3) covers it. The refusal is journaled, so it survives a restart, and the `policy_refused`
     event carries the revision in its details. Only its own automatic approvals stop (automatic rules and Technician
     Mode's convenience setting ask a technician instead); hard denies still apply.
104. The closure's logoff check asks once more about a session skipped at the last read (coordinator decision 85). Item
     98 fails `sessions_logged_off` only for a skipped session whose ID the LSA still lists at the next read. A session
     ID first skipped at the last read has no next read, so the check asks the LSA once more about each such ID, and
     fails while the LSA still lists it (D25).

From a Fable finding, decided by the coordinating session on 2026-12-08 (D29):

105. A palette launch is matched only by `techmode_launch` rules (coordinator decision 87). The server matches rule
     kinds exactly, and a launch from the Technician Mode palette is kind `techmode_launch`, whether the item is an
     application or a task. C12 (WS3, 14782ec) stopped the broker applying an `app` rule to a palette launch; the broker
     still matched a palette task against `task` rules, so a device could approve a launch the server then found no rule
     for. Now neither side applies an `app` or `task` rule to a palette launch (D29).

From WS5b's lab battery S1 (answer 2), accepted by Fable and decided by the coordinating session under delegation on
2026-12-09 (section 11.5):

106. The release's held logon passes `sessions_logged_off`. Fable accepted it as a change to what WS3's decisions 76
     and 82 mean, for this one case. `sessions_logged_off` passes with an explicit detail when the account is deleted,
     its credential is closed, no process runs as it, and every session left is the release's own type 2
     (interactive) logon, started between the release and the earlier of the credential's close and the release plus
     `native_auth_s` (either alone when only one is known), with 5 seconds' tolerance, and every session described
     (items 98 and 104 unchanged). Windows keeps that logon with the loaded profile until a restart (lab S1.1 to S1.3:
     it survives restarts of the broker and of the supervisor, and clears at reboot). The upper limit is Fable's
     W5HL-L1 (WS5b, ba9de82), capped by the sign-in window in W5HL2-N1 (c2c5fca). A session the
     LSA could not describe is judged by decision 85's asking alone, not left to the next retry: the pass waits only
     while one is still listed undescribed at the next read, or is the account's or unread when asked alone (Fable's
     addendum on W5HL-N1; WS8's `held_logon_candidate`).

From Fable's assessment of native prompts whose details were never opened (lab VM 165, broker 0.1.29; ND-H1, ND-M1,
ND-M2), decided by the coordinating session under delegation on 2026-12-09 (D28, sections 8 and 11.3):

107. A prompt whose details the broker did not read is `unidentified` with `class_reason` `details_not_read`. In the
     lab the guard of item 18 failed on every prompt, and whether it passes rests on what the user does in the prompt,
     so the product cannot tell an accident from a choice. Until now such a prompt was `displayed` with
     `path_not_shown`, and everything that needs the details was skipped without saying so: the prompt kind (so COM
     elevation's refusal and the installer reason), the location (so the file, its hash, the blocklist, the scan, and
     the hard denies on it), the command line, and the first-process comparison. Now:
     - When the broker read no details line from the prompt, whatever the reason (the configuration does not certify
       the opening, the guard's checks failed, or the opening or the reading after it failed), the class is
       `unidentified` and the reason `details_not_read`, after `layout_unknown` and before every other reason. The
       request carries no evidence; the observation's kind is `unknown`, and its path, command line, and class ID are
       null; the name, the publisher, the publisher marker, and the origin are what the prompt showed, as read, and
       `details_opened` says whether the observer opened the details. The broker still sends it and does not refuse
       it by itself: the tenant decides, and the user can always type an administrator's password (D5).
     - The name and publisher of such a prompt come from a layout the observer knows, so unlike other `unidentified`
       prompts (H22) they are used: they stay in the manifest and its digest (the sample
       `up-request-native-details-not-read.json`), the technician sees them as Windows showed them (section 8), and
       the approval can be used only by a prompt that shows the same name and publisher and whose details were not
       read either (section 11.6). The dialog shows no location line for it, so it never says "The prompt showed no
       location" of a prompt whose details were not read (ND-M1). Its release needs a reading, as a `displayed`
       approval's does (section 11.4, step 4); item 101's release without one stays for prompts from which nothing
       usable was read.
     - The server applies the `unidentified` rule: denied by default (`program_unidentified`) with the hand-off to
       the desktop request, where the file is examined (section 11.9); a technician only where the tenant set
       `native_unidentified` to `technician`. It also treats as `details_not_read` a native request that carries no
       evidence, no path, no class ID, and `details_opened` false, whatever class and reason it names, so a broker
       from before this item cannot send such a prompt as `displayed` (Fable's point 2: decide from the fields, not
       only from the broker's reason).
     - Approving any `unidentified` native prompt, whatever its `class_reason`, needs `jit.security`
       (`approve_needs_security` is true for it), and the acknowledgment names what is unknown: the prompt's kind (it
       may be COM elevation or an installer), the command line, that no blocklist or scan ran, and that the first
       process will not be compared (section 8).
     - `path_not_shown` keeps only F4: a details line was read, but the configuration does not certify using the path
       it holds (item 59). Every other reason needs a details line that was read.
     - Lab results that need the details count only from runs that show them read (section 11.3): a first-process
       match or mismatch, a scan or blocklist refusal on the native route, COM elevation's refusal, and
       `not_a_program` count only where the run shows `details_opened` true and `file_held` true (and, for the
       comparison, a first process whose `matches` is not null). No product run has shown that yet, so these items,
       the mandatory D2/X1 included, are run again on the next lab build.

For the maintainer to confirm, from the gate review's rerun ruling (each changes something the maintainer approved or adds behavior):

1. Automatic rules on the native route are off for good, not "until measured" (narrows U6 again; item 65). They
   return only with a new source and a new gate.
2. `identified` leaves the native route. Native prompts are `displayed` at most (item 65).
3. Unsigned programs on the native route: a technician may approve after an acknowledgment (item 66). The stricter
   choice is to deny them by default, as `unidentified` prompts are.
4. A prompt that contradicts itself (`publisher_inconsistent`): a technician may approve after an acknowledgment (item
   66). The stricter choice is to deny it by default.
5. After a `native_mismatch`, the device's native route is held until a technician clears it (item 68). The gate
   review recommended it; the coordinating session decided it under delegation.
6. The Application Information service's memory stays excluded (item 72). If the maintainer wants a source the requesting
   program cannot set, the antimalware interface spike the maintainer already approved (Q5) is the first candidate.
7. The focus move when the observer opens the details (item 18). Rerun R6 shows keyboard users still reach Yes, No,
   and the password option.

The maintainer's own answers of 2026-12-07 (plan S2.8, Q1 to Q5) are not delegated: the observer may open "Show more details"
once the user has selected the tile (Q1, U4); continuing without a second Yes is a tenant option, off by default
(Q2, U2); `native_unidentified` stays `deny` by default (Q3, U6); and the antimalware interface may be used in the
product through the conditional workstream WS9 (Q5, U13), which writes its own contract additions from research R1.

## 2. Endpoint layout

| What | Where |
| --- | --- |
| Programs | `%ProgramFiles%\ITKJ\JIT\` (Administrators and SYSTEM write; users read and execute). The provider DLLs are SYSTEM and Administrators only, and so is the broker program (from agent 0.1.42, at the next module update) except that LocalService may read and run it, so a user cannot hold them open to stop an update; `itkj-jit-ui.exe` keeps the folder's rules. LocalService is there for the process watch's canary (section 11.5), which is the broker program opened as LocalService: agents 0.1.42 to 0.1.53 left it out, so on devices they set up every canary failed with "Access is denied" and every request from a Windows prompt was refused. From agent 0.1.54 the agent sets the rule when it places the file, and the broker's `install` and `repair` set it again whoever placed it |
| Data | `%ProgramData%\ITKJ\JIT\` (SYSTEM and Administrators only): `broker-key.bin`, `pins.json`, `policy.json`, `journal\`, `outbox\`, `staging\<lease>\` |
| Broker service | `ITKJJitBroker`, `itkj-jit-broker.exe service broker`, automatic start, restart on failure |
| Supervisor service | `ITKJJitSupervisor`, `itkj-jit-broker.exe service supervisor`, automatic start, restart on failure |
| Backstop | Scheduled task `\ITKJ\JIT cleanup` (SYSTEM, at startup and every 5 minutes): `itkj-jit-broker.exe sweep`; plus a one-shot task `\ITKJ\JIT lease <lease_id>` per temporary-account lease, due at its hard deadline plus 2 minutes |
| Per-session UI | `itkj-jit-ui.exe`, started in each user session from `HKLM\...\Run` and by the broker when a session appears |
| Context menu | `HKLM\SOFTWARE\Classes\exefile\shell\ITKJJitRun` and `Msi.Package\shell\ITKJJitRun`: `"…\itkj-jit-ui.exe" request "%1"` |
| Credential Provider | `itkj_jit_credprov.dll`, registered under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-…}` and `HKCR\CLSID\{648cd6f3-…}` only when policy enables QR sign-in |
| Elevation provider | `itkj_jit_elevprov.dll`, registered the same way under its own CLSID `{e88e057a-…}` only when policy turns the native route on and the device reports it certified (D27); it shows its tile only inside `%SystemRoot%\System32\consent.exe` |
| Observer | `itkj-jit-broker.exe observe`, started by the broker as LocalSystem in the prompt's session for one prompt, ending with it (D27, section 11.3) |

The journal is the broker's source of truth across crashes: grant consumption records, lease intents written before
each mutation (account created, process started, account deleted...), and lease outcomes. A journal that cannot be
written stops all new privileged work (design 16.3). The supervisor reads the journal; it never needs the broker to be
running. Temporary accounts are named `itkjjit_` plus 8 random lowercase hex characters, carry the comment
`ITKJ JIT temporary account <lease_id>`, and are listed in the journal before they are created.

Damage never stops the closing of leases. A journal with damaged lines, or whose snapshot (`broker.snap`) is
damaged, missing, or older than its logs (disk damage, a quarantine, a deleted file), is read from what is left:
the supervisor and the sweep apply every record of both logs whatever its generation and close every lease they
name that is due. The broker starts all the same, rebuilds the journal from that read, and raises a
`journal_repaired` event. When the damage may have lost records of the current boot (a grant consumed before it
could look unused), the event is `critical` and new privileged work is refused with `journal_unavailable` until the
device restarts; closures go on. Leases the lost snapshot held are found by their accounts' registry markers: the
sweep, and the supervisor once the journal has stayed damaged or unreadable for a minute, close every product
account a marker proves (failing closed, so such a lease may end early). A running broker writes a deleted
snapshot again from memory within seconds.

## 3. Local pipes

Framing on every pipe: a 4-byte little-endian length, then that many bytes of UTF-8 JSON. Limits: 64 KiB on the UI and
logon pipes, 4 MiB on the agent pipe, 16 KiB on the elevation pipe. A frame over the limit, malformed JSON, or an
unknown `op` ends the connection after an error answer where possible. All pipes are created with
`PIPE_REJECT_REMOTE_CLIENTS` and the broker derives caller identity from the connection (`GetNamedPipeClientProcessId`,
`GetNamedPipeClientSessionId`, `ImpersonateNamedPipeClient` + `OpenThreadToken`); a SID, session, or user name inside a
message is never trusted.

### 3.1 UI pipe `\\.\pipe\itkj-jit`

ACL: SYSTEM full control, `Authenticated Users` read/write (connect). The caller's token user, logon session LUID, and
session ID identify the requester; the caller must be in an interactive session (not session 0). The module's own
temporary accounts may only use `hello`, `wait_events`, `list_requests` (read-only, so a QR technician session shows
its countdown), and `end_access` for their own lease. They never request anything, on the elevation pipe either
(section 3.4).

Every request is `{"id": <u64>, "op": "<name>", ...}` and gets exactly one answer `{"id": <same>, "ok": true, ...}` or
`{"id": <same>, "ok": false, "error": {"code": "<reason>", "message": "<safe text>", "correlation_id": "<uuid>"}}`.

| `op` | Request fields | Answer fields |
| --- | --- | --- |
| `hello` | `ui_version` | `broker_version`, `session_id`, `user` `{sid, name}`, `branding` (section 6.2), `features` `{request, catalog, techmode, techmode_hotkey, reason_required, native_uac}` (`native_uac`: the native route is on and certified here, as the capability report says, and the policy in force does not turn it off, so the UI explains "Request access from IT" and shows native requests; a halt, being offline, or a lapsed process watch refuses each prompt and leaves the flag as it is), `online`, `replace` (true when `ui_version` is not `broker_version`: the UI exits at once without notices, and the broker then starts the installed UI in that session) |
| `request_app` | `path`, `arguments` (exact string, may be empty), `working_dir` (optional), `reason`, `ticket` (optional), `handoff_attempt` (hand-off fallback only, section 11.9: the native attempt whose prompt the user closed) | `request` |
| `list_requests` | | `requests` (this user's, newest first, at most 50) |
| `cancel` | `request_id` | `request` |
| `confirm` | `request_id` (for user-confirmation rules) | `request` |
| `run_now` | `request_id` | `request` (launch outcome) |
| `end_access` | `lease_id` | `request` |
| `catalog` | | `items` (section 6.3 catalog items the user may run) |
| `run_task` | `item_id`, `params` (object, validated against the item) | `request` |
| `techmode_request` | `note` (optional); at most 6 new requests per user an hour (`rate_limited` beyond; a request already pending or active is answered as it is and not counted) | `techmode` |
| `techmode_status` | | `techmode` |
| `techmode_launch` | `item_id`, `params` (object, choices from the item, as for `run_task`) | `request` |
| `wait_events` | `after_seq`, `timeout_ms` (at most 25,000) | `seq`, `events` |

`request` (the view the UI shows):

```json
{ "request_id": "<uuid made by the broker>", "server_request_id": 123, "kind": "app | task | techmode",
  "display_name": "Contoso Setup", "path": "C:\\Users\\pat\\Downloads\\setup.exe",
  "state": "evaluating | awaiting_approval | awaiting_confirmation | approved | starting | active | closing | access_closed | closure_unverified | denied | canceled | expired | superseded | revoked | failed",
  "user_message": "Please install the approved printer package from Company Software.",
  "reason_code": null, "attempts": 1, "created_at": "...", "expires_at": "...", "lease_id": null,
  "deadline": null, "correlation_id": "<uuid>" }
```

The view also carries optional fields (`docs/jit-samples/ui-request-view.json`), each left out when it does not apply:
`route`; `approval_expires_at` (when the approval can no longer be used, shown apart from the request's own
`expires_at`); `next_action` (`none`, `wait`, `confirm`, `run_now`, `restart_program` for an approval that outlived its
native prompt, `end_access`, `contact_it`); `decision` and `attempt` (their states, D23); `lease_state` and `disposal`
(D25); and for the native route `exchange` (section 11.5), `evidence_class` (D28), and `workload` (section 11.5: only
`ended` lets the UI say the program finished, and `no_process` means completion is unknown). `state` is the request's
own state until it is approved, then its lease's. `approved` is a decision the user may still use; `access_closed` means
every access check passed and `closure_unverified` that one failed or could not be made (D25); `revoked` means the
decision was taken back. An unknown value of an optional field of the view reads as absent, so one new value from a
newer broker never fails a whole answer (D31). An unknown `kind`, of the view or of a catalog item, reads as `other` and
is shown neutrally ("Administrator access"); a broker never sends `other`.

In a temporary account's own session (QR sign-in), `list_requests` and events carry one request of kind `login` for
that sign-in lease, with `lease_id` and `deadline`, so the UI can show the countdown and End access.

`techmode`: `{ "state": "none | requested | active | paused | ended", "technician": "Sam Ortiz", "deadline": "...",
"items": [catalog items], "convenience": false, "request_id": "<uuid>" }`.

Answers that would exceed the 64 KiB frame are cut to fit and carry `"more": true`.

`events`: `{ "seq": 41, "kind": "request_updated | countdown_warning | lease_ended | techmode_updated | notice",
"request": {...} | null, "techmode": {...} | null, "text": "..." }`. Events are kept per session for 10 minutes. Two
kinds serve the native route: `native_retry` (an approval arrived after its prompt closed; `text` tells the user to
start the program again and choose "Request access from IT", section 11.6) and, for the hand-off fallback only,
`native_handoff` (the prompt closed after the user chose the tile; the UI opens the request form, section 11.9), which
names the attempt in `attempt_id` for the UI to send back as `handoff_attempt` in `request_app` (sample
`ui-event-native-handoff.json`). Otherwise a native request gets the events any request gets. Each change of its view
goes to its requester as `request_updated`: sent, approved, released, closing, closed, or ended without a release. Its
lease's `countdown_warning` and `lease_ended` carry it too. Once released, its `state` is its lease's: `active` with the
running lease's `deadline`, then `closing`, then `access_closed` or `closure_unverified` with `disposal`, and never
`active` again. A `closure_unverified` closure that a later pass verifies is sent too, however late. The list, the
events, and the lease's events show one view of a native request: its live or released prompt's, else its kept
approval ("start the program again") while that is not over, else its end. An approval is not over while it is
`redeemable`, or `reserved` for a grant that may still be voided (a fresh prompt took it and ended before its grant;
the server sends `redeemable` again once the broker voids that grant), before its `redeem_until`. An ended prompt's end is sent once, without
the lease prepared for it, so a kept approval is never shown as canceled. A kept approval that can no longer be used
sends its own end once, whether or not the prompt that asked is still remembered: `expired` (`approval_expired`) when
its window passed, `revoked`, `superseded` when another prompt used it, or the request's own end. An unknown event kind reads as `notice`.

`reason_code` and `error.code` use the reason codes in section 7.3 (design 18.2 plus the module's own). An unknown
code reads as `internal`.

### 3.2 Logon pipe `\\.\pipe\itkj-jit-logon`

ACL: SYSTEM only. The broker accepts a connection only from a process whose image is
`%SystemRoot%\System32\LogonUI.exe` (resolved from the process handle, not from a name), whose token user is SYSTEM,
and whose session ID matches the session named in `begin`. A credential is released only on the connection that
called `begin` for that challenge, once. There is no other way to read a credential (design 12.3).

| `op` | Request fields | Answer fields |
| --- | --- | --- |
| `begin` | `surface` (`logon` or `unlock`), `session_id` | `challenge_id`, `qr_text`, `match_code` (6 digits), `expires_in_s`, `device_name`, `company_name` |
| `poll` | `challenge_id` | `state` (`pending`, `approved`, `denied`, `expired`, `failed`, `unavailable`), `message`, and when approved `credential` `{username, domain, password}` |
| `cancel` | `challenge_id` | |

`begin` answers `unavailable` (as `ok: false`, code `connectivity_required`, `enforcement_unavailable`, or
`policy_denied`) when the device is offline, the supervisor is not running, QR sign-in is off, or the platform is
refused (D18). For `unlock`, the locked session must belong to a temporary account with a valid lease; the approval
then unlocks only that account and never extends its lease. The tile sends `unlock` from `CPUS_UNLOCK_WORKSTATION`
and also from `CPUS_LOGON` when its own session belongs to a temporary account (D10). An update drain refuses
`logon` but not `unlock`: the drain waits for that lease to end, so the technician must be able to get back in.

### 3.3 Agent pipe `\\.\pipe\itkj-jit-agent`

ACL: SYSTEM only. The broker accepts it only from the agent service process (image
`%ProgramFiles%\ITKJ\Endpoint Agent\itkj-agent.exe`, token user SYSTEM). One long-lived, full-duplex connection;
either side may send at any time:

| Frame | Direction | Meaning |
| --- | --- | --- |
| `{"t": "hello", "agent_version": "0.1.24", "device_id": 42, "server_url": "https://..."}` | agent to broker | First frame. |
| `{"t": "link", "online": true}` | agent to broker | Whether the agent's WebSocket is up (sent on every change). |
| `{"t": "down", "payload": {...}}` | agent to broker | A `jit_down` payload from the server, unchanged. |
| `{"t": "up", "payload": {...}}` | broker to agent | To send as `jit_up`, unchanged. |

The agent buffers at most 256 `up` frames while offline and drops the oldest beyond that; durability is the broker's
job (its outbox is resent until the server acknowledges it).

The agent queues `down` frames for the broker, at most 4096 frames and 16 MiB, and its connection to the server never
waits for the broker. A `down` frame beyond either is dropped and logged, and the agent forces a reconnect, at most once
a minute, so the server sends everything open again; the queue is emptied at that reconnect, since all of it comes
again (WS4, b716b99 and a56424a). That relies on the server sending again, at every connect, everything a discarded
frame could carry: section 4.4 lists what it sends, and the rule for a new `jit_down` kind.

### 3.4 Elevation pipe `\\.\pipe\itkj-jit-elevate`

ACL: SYSTEM only (`D:P(D;;GA;;;NU)(A;;GA;;;SY)`, as for the logon and agent pipes), remote clients rejected, and the
first instance created with `FILE_FLAG_FIRST_PIPE_INSTANCE` (gate review H8). The broker creates it only while the
native route is on and certified (D27). Its one client is the elevation provider inside `consent.exe`. Before it answers
`hello`, the broker verifies the process behind the connection, found from the connection
(`GetNamedPipeClientProcessId`) and never from what the client says, against the consumer checks in section 11.1. It
opens that process, keeps the handle until the connection ends, and compares the process ID and creation time again
before `release`. One connection carries one provider instance and one attempt, keyed by the instance's `instance`
value. A `hello` with a new `instance` from a host process that already has a live attempt supersedes that attempt
(section 11.6). A second `hello` on a connection, or a `hello` from a process that fails a check, gets an error answer
(`consumer_unverified`) and ends the connection; a refused `hello` is also reported to the server as an `event`
(category `native_consumer_refused`, severity `warning`, with the process ID, image, and the checks that failed). A
`hello` from a prompt in a session of the module's own temporary accounts gets `policy_denied` before an attempt
begins: those accounts never request anything (section 3.1). It is reported too (category `native_requester_refused`,
severity `warning`, with the session ID and the account's SID). Each of the two categories is limited to 10 events in
10 minutes, counted apart, so one kind never holds back the other; every refusal is still logged. The broker serves at
most 4 connections at a time.

Requests and answers have the UI pipe's shape: `{"id": <u64>, "op": "<name>", ...}`, answered once with
`{"id": <same>, "ok": true, ...}` or `{"id": <same>, "ok": false, "error": {...}}`. Requests on one connection may
overlap: the broker answers each by its `id`, and a pending `status` wait never delays another request. The provider
sends `selection` at once, never queued behind a pending `status` (security review round 3, N12). Samples:
`docs/jit-samples/elevate-*.json`.

| `op` | Request fields | Answer fields |
| --- | --- | --- |
| `hello` | `instance` (base64 of 16 random bytes made by the provider instance), `window` (the prompt's window handle as an integer, 0 when it has none), `provider_version` | `attempt_id`, `status` |
| `status` | `after_seq`, `timeout_ms` (at most 25,000) | `status`, as soon as its `seq` is above `after_seq`, or at the timeout |
| `selection` | `selected`: `false` when the user left the tile after `hello`, `true` when they selected it again | |
| `submit` | `reason` (at most 500 characters; empty when no reason is asked) | `status`. A repeated `submit` on the attempt (a double Yes) sends nothing more |
| `release` | `trigger`: `user_yes` (the default) for the user's Yes on the "Approved" tile, or `auto` for automatic continuation (section 11.4); an unknown trigger is refused | `credential` `{username, domain, password}` when every check in section 11.4 passed; otherwise `ok: false` with the reason, and `status`. `domain` is the computer name |
| `ack` | `outcome`: `returned` (the provider gave the credential to Windows) or `dropped` (it got the credential and did not) | |
| `result` | `status`, `substatus`: what Windows reported back after the serialization (`ReportResult`). Optional and not expected: the elevation prompt was never seen calling it (prototype P4), so the broker learns the outcome as section 11.5 says | |
| `bye` | | The instance is going away. An attempt that has not released and has not ended ends `canceled` with `prompt_closed` |

`status` is what the tile shows: `{seq, phase, text, detail, yes, reason_needed, auto_continue}`. `seq` rises with every change.
`phase` is `checking`, `allowed`, `ask_reason`, `sent`, `still_waiting`, `approved`, `released`, `denied`, `ended`,
`handoff` (fallback only), or `unavailable` (also any phase the provider does not know, which offers nothing). `text`
(at most 200 characters) and `detail` (at most 400) are plain text written by the broker from its own wording and
from signed facts (the approver's name and the lease length come from the verified grant, never from the unsigned
`decision`). They never contain text read from the prompt or the user's own reason, so no program can put words on
the secure desktop in IT's voice. The provider shows them as they are and has no wording of its own beyond its tile's
title and one fixed string: on any failure of its link to the broker it shows "IT cannot be reached from this prompt.
Choose No, or enter an administrator's password." Password elevation always stays available (D5; delegation item 84).
`yes` says what the user's Yes does now: `submit` (send the request: the provider returns no credential and the prompt
stays open), `release` (ask for the credential), or `none` (nothing; also any value the provider does not know).
`reason_needed` shows the reason field. `auto_continue` (false when absent) says the broker accepts an automatic
`release` on this attempt now (section 11.4).

The provider (D5, D27) uses no network, files, registry writes, or logging. Before `SetSelected` it starts no timer or
thread, makes no pipe call, and updates no field (gate review H1). It offers its tile only for `CPUS_CREDUI` inside
`consent.exe`, and the shipped binary has no lab switch (H4). It trusts the pipe only if the pipe's server is
LocalSystem in session 0 running the installed broker image, and opens it at identification level (H5). Every COM
method is contained against panics, and the module stays pinned while it is loaded; the prototype's forced-failure
matrix (gate P0: each method Windows calls made to fail, the provider file missing, the broker stopped, the observer
killed) runs on every build (H7). On any error, or when the broker does not answer at once, the tile offers nothing
and the password option is untouched. Outside automatic continuation it never asks to be the default tile and never
submits by itself. It keeps its tile's selected flag on the prompt's thread from `SetSelected` and `SetDeselected`,
and reports changes with `selection`. For automatic continuation it asks Windows to enumerate again
(`CredentialsChanged`) only if the broker's status offers `auto_continue` and its tile is selected at that moment, and
never otherwise, because it makes the dialog list its credentials again (H6); the broker decides whether the attempt
may continue, from the provider's `selection` reports (H27), and the provider keeps its own latch: once the user
leaves its tile after the Yes that sent the request (`SetDeselected` after its `submit`), it never asks Windows to
enumerate again and never sends `release` with `trigger: auto` for the rest of the instance, whatever the status
offers (N12); it reports itself as the default with automatic
submission (`GetCredentialCount`) only if the tile is still selected when Windows asks (section 11.4). Its only
blocking wait on the prompt's thread is for the answer to `release`, at most 5 seconds.

No part of the product sends input to the prompt's desktop (gate review H28, from its rerun ruling): no pointer
movement, click, key, touch, or focus call reaches it. Any input works as a keep-alive (rerun R4: a pointer move
every 10 seconds kept a prompt open for 200 seconds), and D5 forbids prolonging a prompt. The one exception is the
observer's single guarded invoke of H21 (section 11.3), which is a UI Automation call, not input. The provider and
the observer import no input functions (`SendInput`, `SetCursorPos`, `mouse_event`, `keybd_event`, posted window
messages, `SetForegroundWindow`, `SetFocus`), and the build checks it. The prototype's lab hand stays in the
research crate and never ships.

Packing (measured in prototype P1): the provider packs the credential as `KERB_INTERACTIVE_UNLOCK_LOGON` with message
type 2 (`KerbInteractiveLogon`) and the Negotiate authentication package, or with `CredPackAuthenticationBufferW`
(flags 0, user name as `COMPUTER\user`). Never message type 0, which the elevation prompt rejects (`0xC0000003`).
`domain` in the answer to `release` is the computer name. The credential exists only in the answer to `release` and
in the provider's packed buffer, both cleared after use; no other message on any pipe carries a credential for the
native route. When Windows hands the provider a serialized credential (`SetSerialization`, which it does after
a rejected password or a rejected release), that credential belongs to Windows and may be what a person typed on the
password option: the provider never copies, keeps, unpacks, or changes it, and answers that it is not its own
(`E_NOTIMPL`), so the password option keeps its retry state (D5; security review round 2, N1, which replaces the gate
review's H3 wipe). The broker recognizes a rejected release without it, from a new `hello` of the same host process
with no logon session for the account (section 11.5). The new instance then offers a new request.

## 4. Server messages

### 4.1 WebSocket frames (agent protocol)

- Agent to server: `{"type": "jit_up", "payload": <broker envelope>}`.
- Server to agent: `{"type": "jit_down", "payload": <server frame>}`.
- `hello.capabilities` includes `"jit"` when the agent can relay to a running broker.
- Inventory section `jit`: `{ "installed": true, "version": "0.1.0", "broker": "running | stopped | missing",
  "supervisor": "running | stopped | missing", "credential_provider": true, "error": null }`.
- Policy key `jit`: `{ "enabled": false, "qr_login": false }`. When enabled, the agent installs the JIT module (release
  components `jit_broker`, `jit_ui`, `jit_credprov`, all of one version, each checked like other builds: SHA-256 and
  publisher, protocol section 10) and runs `itkj-jit-broker.exe install [--qr-login]`; when disabled it runs
  `itkj-jit-broker.exe uninstall` and removes the programs. Updating: the agent puts the new files in place (renaming running ones
  aside) and runs `install` again, which drains live leases for at most 30 minutes, then restarts the services; a
  UI still running the old version is replaced in each session (`replace` in the UI pipe `hello`, section 3.1).
  Repairing: when the files, version, and services are right but a registration is missing or changed (Run entry,
  context menu verbs, Credential Provider, backstop task, install state), the agent runs
  `itkj-jit-broker.exe repair [--qr-login]` instead. It rewrites only those registrations and never drains or stops the
  services. A service that stopped while the rest is current is started the same way: `repair` starts a stopped service
  (the supervisor first) and leaves a running one alone; only when that does not bring both up does the agent run
  `install`, which drains and restarts both. Starting services is not counted as a repair; three starts within an hour
  are reported as the inventory error "the JIT admin module's services keep stopping after they are started". After three successful repairs within 24 hours the agent reports
  `"error": "registrations keep being removed"` in the inventory section, which raises an alert, and from then on
  repairs at most once every 6 hours (the backstop task and Credential Provider are never left missing for long);
  reinstalling through the policy (or the next module update) starts counting again.
- The native route (agent 0.1.26 and later; `docs/agent-protocol.md` section 14.5): the policy key `jit` has
  `native_uac` (default false), separate from `enabled` and `qr_login`. The package has a fourth program, `jit_elevprov`
  (`itkj_jit_elevprov.dll`), checked like the others. `install` and `repair` take `--native-uac` and register the
  elevation provider only when the broker finds the route certified on the device. The inventory section `jit` has
  `elevation_provider` (whether it is registered). The route's state itself travels only in the broker's signed
  `register` (D26), never in the agent's inventory.

**Turning admin access off.** `uninstall` ends every lease (`end_all`), waits up to 2 minutes for them to close and up
to 1 minute for the server to acknowledge the closures. Then, only when the journal holds no open lease, no profile
folder waiting for a restart, and no unsent closure, it asks the broker to retire its key (control action `retire`,
which also ends every lease as `end_all` does, in case the broker never saw the `end_all` written a moment before)
and waits up to 30 seconds for the answer before removing the services. The broker sends a `retire` envelope (section
4.3) and writes `retired.json` (`{"seq": n, "accepted": true | false}`) in its data folder once the server acknowledges
it; `accepted` is true when the server answered `key_status` `retired` first. Nothing else changes: when the broker is
not connected, the answer never comes, or the server refuses, the uninstall goes on as before, and a later reinstall
with a new key is held as "key changed" (D3).

The server cancels what can no longer happen on a device whose effective policy turns admin access off (the RMM
policy's `jit.enabled` is false; an unknown policy counts as on): within a minute, its requests that are waiting
(`captured`, `evaluating`, `awaiting_approval`, `awaiting_confirmation`) or `authorized` with an unredeemed grant end
as `canceled` with `reason_code` `policy_denied` and the user message "Admin access was turned off for this device."
(also when the broker's own `canceled` for it arrives first, as it does while the module is removed);
those grants are revoked (and a `revoke` with scope `grant` is sent in case the broker still runs). New requests and
Technician Mode requests from such a device are answered the same way when they arrive (`request_state` `canceled`
with `request_id` null and an event, no request record, like a `cooldown` refusal), and a user confirming an
`awaiting_confirmation` request cancels it at once. A request the broker already approved from its signed policy
(`local_decision` approve) is recorded as usual and then ended as `revoked` with an urgent `revoke` of scope
`request`, so the elevation it started stops and its lease stays linked. The grant issuer refuses every grant for
such a device (`policy_denied`), and the pass also revokes any other unredeemed grant of the device (renewals, sign-ins). Approving a request, starting Technician Mode, and renewing a lease
are refused with `409` `admin_access_off` (QR sign-in is already refused while the policy does not turn it on).
Leases already running are left to the broker's `end_all`.

### 4.2 Signed statements

Everything signed uses one shape, like the publisher list (agent protocol 10.1):

```json
{ "key_id": "<first 16 hex characters of SHA-256 of the raw 32-byte public key>",
  "statement": "<base64 of the JSON bytes>", "signature": "<base64 Ed25519 signature>" }
```

The signature covers the ASCII domain string, a newline (LF), and then the statement bytes exactly as encoded.

| Domain | Signed by | Content |
| --- | --- | --- |
| `itkj-jit-up-v1` | broker key | every broker envelope (section 4.3) |
| `itkj-jit-policy-v1` | JIT policy key | policy bundle (section 6) |
| `itkj-jit-grant-v1` | none | retired with contract 1: nothing is signed under it, and a statement signed under it is never accepted as a grant |
| `itkj-jit-grant-v2` | JIT grant key | grant (`"v": 2`, section 5); the broker accepts grants under this domain only |
| `itkj-jit-rotate-v1` | the old key being replaced | `{"v": 1, "purpose": "policy | grant", "old_key_id", "new_key": "<base64>", "issued_at"}` |

Base64 is standard with padding. JSON numbers that are IDs are integers; times are RFC 3339 UTC.

Test vectors (both implementations test against them) use the Ed25519 seed of 32 bytes of `0x07`, public key
`6kpsY+KcUgq+9VB7Ey7F+ZVHdq6+vnuSQh7qaRRG0iw=`. Domain `itkj-jit-grant-v2` and statement bytes
`{"v":2,"type":"native_release"}` give
`{"key_id": "fe812c12f3ab4ce6", "statement": "eyJ2IjoyLCJ0eXBlIjoibmF0aXZlX3JlbGVhc2UifQ==", "signature": "A3UrjFzZ2VAjpOLdAfcqhZJDa6Qg9ecm1LdlYbRE1F/SwO4gp5Gyn06VJpkSq3Mw77bjmj5EndZhza8dHjfDDw=="}`.
Its signature must not verify under any other domain; both implementations test that. The older vector,
domain `itkj-jit-grant-v1` and statement bytes `{"v":1,"type":"launch"}`, still checks the signature shape and gives
`{"key_id": "fe812c12f3ab4ce6", "statement": "eyJ2IjoxLCJ0eXBlIjoibGF1bmNoIn0=", "signature": "YjNWSOuYlUiN20pZ1EH9/LvDMDlgxOiqEiBGZgVEgcct3H67iYsviApXLMWP6PI0Q9vq+K+EO3EBiXuON4WfBA=="}`.

### 4.3 Broker to server (`jit_up`)

The payload is a signed statement (domain `itkj-jit-up-v1`) whose statement is:

```json
{ "v": 1, "seq": 1047, "kind": "<kind>", "at": "2026-12-06T18:00:00Z", "boot_id": "<hex>", "body": { ... } }
```

`seq` rises by one per envelope for the life of the broker key. The server stores the highest `seq` it has accepted per
device, ignores repeats, and acknowledges with `ack`. Over the server's per-minute rate for its kind, an envelope that
records granted work waits for the broker's resend, and any other is acknowledged and dropped, a request answered
`rate_limited` (`docs/api/jit.md`, agent gateway). The first envelope from a new key is `register`, whose body
carries the public key; the server verifies the envelope with it. A body that has a sample in `docs/jit-samples/`
writes every field, as `null` when it does not apply. The envelope's `"v": 1` is the envelope's own format, not the
contract's version: it did not change with contract 2.

| `kind` | `body` | Sample |
| --- | --- | --- |
| `register` | `public_key` (base64), `broker_version`, `proto` (2, D31), `os` `{build, product_type: "workstation \| server \| domain_controller", arch}`, `capabilities` (the capability report v2, section 12), `pins` `{policy_key_id, grant_key_id}` (null before pinning) | `up-register.json` |
| `state` | `policy_revision`, `policy_status` (`ok` or the rejection reason; the server raises the major alert `jit:policy` when it is not `ok` for more than 2 minutes in a row, also when the broker goes quiet after it, and an `ok` resolves it: C7), `policy_refused_revision` (null, or the revision of an authentic bundle above the one in force that the broker refused: until it accepts a bundle of at least that revision it approves nothing on its own, and `policy_status` stays at the refusal status; delegation item 103), `online`, `halted`, `clock` `{wall, monotonic_ms, rollback_detected}`, `leases` (summaries), `supervisor` (`running \| starting \| stopped`; `starting` while the broker has seen the supervisor down for less than 15 seconds in a row, or less than 2 minutes while it is starting: its service runs in a process younger than 2 minutes, or has not started yet within 5 minutes of boot; so an install, update, boot, or resume raises no alert. The server raises the supervisor alert on `stopped`, and on `starting` reported for more than 5 minutes in a row (also when the broker goes quiet after it)) — sent on connect, on change, and every 5 minutes (every 30 seconds while a technician lease is active) | |
| `request` | `local_id`, `requester` `{sid, name, logon_id, session_id}`, `kind` (`app \| task \| techmode_launch`), `route`, `evidence` (section 5.1), `manifest_version` (2), `manifest_digest` (the v2 digest, D24), `reason`, `ticket`, `item_id`, `params`, `local_decision` (`null`, or `{action, rule_id, rule_revision}` when the broker decided from signed policy), `attempts`, `native` (native route: `attempt_id`, `prompt_id`, `evidence_class`, `class_reason`, `observation`, `host`, `requester_basis: "session_user"`, `initiator: "unknown"`, `sent_by_user`; section 11), and `handoff_attempt` (hand-off fallback only). For a native request `evidence` is the file the broker opened, whatever the class, and null when it opened none (section 5.1) | `up-request-managed.json`, `up-request-native.json` |
| `request_update` | `local_id`, `state`, `reason_code`, `message` (user cancellation, attempt counts, launch results) | |
| `attempt` | `attempt_id`, `local_id`, `request_id`, `decision_id`, `slot_id`, `route`, `manifest_version`, `manifest_digest` (must equal the decision's), `requester`, `state` (`waiting`), `created_at`, `expires_at`, `intent_id` (when it answers a `launch_intent`), `native` `{prompt_id, evidence_class, host}`: asks for one attempt-bound grant (D23, section 5.2) | `up-attempt-managed.json`, `up-attempt-native.json` |
| `attempt_update` | `attempt_id`, `local_id`, `state`, `reason_code`, `message`, `grant_id`, `lease_id`, `at` | `up-attempt-update.json` |
| `grant_state` | `grant_id`, `attempt_id` and `slot_id` (exactly the grant's own, journaled with its fate: a renewal, sign-in or Technician Mode grant names no attempt even on a lease that has one; a consumption journaled before `slot_id` names its attempt's slot when the journal still has the attempt), `state` (`consumed` or `void`), `reason_code`, `at`. Journaled before it is sent; the only thing that gives a slot back (D23). One statement per grant, resent unchanged until acknowledged; the server keeps the first and frees a slot only for the grant that holds its reservation (section 5.2) | `up-grant-state.json` |
| `native_attempt` | `attempt_id`, `prompt_id`, `local_id` (the request this prompt was matched to, or null), `requester`, `host`, `state`, `evidence_class`, `observation`, `preview` (the tile's first phase), `reason_code`, `at`. Sent for every verified prompt, also those that end without a request, so the server sees every use of the tile. A refused `hello` is an `event` instead (section 3.4) | `up-native-attempt.json` |
| `lease` | `lease_id`, `grant_id`, `local_id`, `attempt_id`, `route`, `kind`, `state` (D25: `starting \| active \| closing \| access_closed \| closure_unverified`), `started_at`, `deadline`, `account` `{sid, name, state: "created \| enabled \| disabled \| deleted \| delete_failed \| unknown"}` (`unknown`: the broker could not determine the temporary account's state, at a closure that could not confirm the account was disabled or for an account with no SID yet; the server stores any value outside this list as `unknown`, and an unverified closure whose account is `unknown` raises a critical alert, as an `enabled` one does: C16), `logon_id`, `process` `{pid, image, created_at}`, `children` (observed), `parent_lease`, `technician`, `access` `{checks[] {check, result, detail}, closed_at}`, `disposal` `{state, steps[] {step, result, attempts, detail}, updated_at}` (D25), for the native route `exchange` and `workload` `{state, reason_code?, first_process {pid, image, created_at, matches, sha256?}, untracked[]}` (section 11.5), `no_record`, and `details` | `up-lease-managed.json`, `up-lease-native.json` |
| `login_challenge` | `local_challenge_id`, `surface`, `session_id` | |
| `login_state` | `local_challenge_id`, `challenge_id`, `state` (`account_created \| credential_released \| signed_in \| failed \| expired`), `account` `{sid, name}`, `logon` `{session_id, logon_id}` | |
| `techmode_request` | `local_id`, `requester` `{sid, name, logon_id, session_id}`, `note`; the server echoes `local_id` and `requester` in the `techmode` grant | |
| `event` | `category`, `severity` (`info \| warning \| error \| critical`), `message`, `data` (child process observed, unexpected persistence, cleanup failure, journal problem, the native route's process watch stopped (`native_process_watch_stopped`, `error`, section 11.5), a policy refused (`policy_refused`, `warning`, `data` `{revision}`: the refused bundle's revision when it was authentic and above the one in force, else null; delegation item 103)...). An `error` or `critical` event raises a major or critical alert keyed `jit:event:<category>`, from a fixed set of categories; any other category shares `other` | |
| `retire` | `reason` (`uninstall`): sent at most once per uninstall, only when `uninstall` asks (section 4.1) and the journal holds no open lease, no profile folder waiting for a restart, and no closure the server has not been sent | |

`retire` releases the broker key so the next installation is trusted on first use. The server accepts it only from
the registered key (not a pending or revoked one) of a broker in state `approved` with no pending key, only while
the device's effective policy turns admin access off (an unknown policy refuses), and only when its `at` is within 10
minutes of the server's clock (a `retire` held back and delivered later is refused). Accepting it: the broker record
becomes `retired` (`retired_at` set), issued grants are revoked, waiting requests are canceled as in section 4.1,
leases the server still shows open (`starting`, `active`, `closing`) are closed as unverified with
`details` "The admin access module was removed while the server still showed this lease open." (an event each, as
for `no_record`), open Technician Mode leases end, the `jit:supervisor` and `jit:presence` alerts resolve, and the
server answers `key_status` `retired` before the `ack`. A refused `retire` is acknowledged and recorded as an event
(`broker.retire_refused` with the reason); nothing changes. A repeated `retire` from a retired broker is acknowledged
and ignored. A `retire` from a revoked key is dropped unacknowledged, like every envelope from a revoked key.

A retired broker record changes only through `register`:

- From a new key, while the device's effective policy turns admin access on, the key is not one a technician
  rejected, and no key was rejected for the device since it retired: trusted on first use. The record takes the new key (`state` `approved`, `highest_seq` from the envelope,
  `retired_at` cleared, pending fields cleared), the event is `broker.registered` with `"after_retire": true`, and
  the server acknowledges the envelope. While the policy is off or unknown, the new key is held as `changed_pending`,
  as for any other key change.
- From the retired key itself (an uninstall that kept the data folder, then a reinstall): the record returns to
  `approved` (event `broker.unretired`). A retired record does not hold back the retirement of a server key (only
  approved ones do), so when the pins in that `register` name a policy or grant key that is no longer active or
  retiring, the broker key is revoked instead, as a forced key retirement revokes brokers left behind (event
  `broker.key_revoked`).
- A new key that waited as `changed_pending` and is rejected returns the record to `retired`, and from then on every
  new key for the device waits for approval again: a technician who rejected a suspected copy is not overruled by
  the next key that arrives.

Every other envelope from a retired key is processed as from an approved one (reports keep arriving while the
uninstall finishes), but the device gets no grants: evaluation denies at the identity step ("The admin access module
was removed from this device.").

A `revoke` of a lease the broker has no record of (its journal was lost) is answered with a `lease` envelope whose body
is exactly `{lease_id, state: "closure_unverified", no_record: true, details}` (`details` a list of strings), with no
other field (C5). Before it answers, the broker runs its orphan sweep for temporary accounts. The server reads this
short form before its strict parse of a lease, accepts it only for a lease of that device that has not closed, closes
that lease as unverified, and records the event. Uninstalling never deletes a journal that still holds unreported
closures: it reports them first, or keeps the data folder as it does for unverified leases.

A `login_state` of `failed` means the tile abandoned the challenge (canceled, asked for a new code, or closed). The
server records it as `canceled` and keeps `failed` for its own failures (five wrong match codes, or the grant issuer
refusing the approval). A report never changes a challenge that has already ended. The server's challenge states are
`pending`, `approved`, `denied`, `expired`, `canceled`, `failed`, `account_created`, `credential_released`, and
`signed_in`.

Access checks: `processes_ended`, `sessions_logged_off`, `account_disabled`, `admin_membership_removed`,
`logon_rights_removed`, `desktop_access_removed`, and for the native route `credential_closed`; results `pass`,
`fail`, `not_applicable`, `unknown` (the check could not be made, which counts as not passed). Disposal steps:
`account_deleted`, `profile_deleted`, `staging_deleted`, `lease_task_deleted`; results `done`, `pending`, `failed`.
`host` is what the broker verified about the process that hosts a native prompt: `image`, `pid`, `created_at`,
`session_id`, `user_sid`, `integrity`, `signer`, `parent_image`, `parent_service`, and `verified` (every fact matched
the expected consumer).

Rates per device and minute: `attempt` 60, `attempt_update` 120, `grant_state` 120, `native_attempt` 60. On the native
route the broker also limits each session: at most 10 tile selections in 10 minutes start an observer and a
`native_attempt`, and at most 2 temporary accounts are prepared at a time (an `allowed` request prepares one with no
Yes). Beyond that the tile shows `unavailable` (`rate_limited`). The server acknowledges and ignores any kind it does
not know. The other kinds' rates, and the daily and per-device bounds past which the server acknowledges and
drops an envelope (broker events, leases nothing accounts for, open leases, Technician Mode requests), are in
`docs/api/jit.md` (Agent gateway).

### 4.4 Server to broker (`jit_down`)

Unsigned control frames `{"kind": "<kind>", "body": {...}}`. Anything that grants something is a signed statement
inside the body; a control frame can only report, acknowledge, or take access away.

At every agent connect the server sends `key_status` and `pins` again. To an approved broker it then sends, in this
order (WS1, W4T3-L1 and W1T3-N5):

1. `halt` when a halt applies.
2. What takes access away: a `revoke` for every lease revocation not yet answered (no cap); for every grant it took
   back that is still valid and that the device has not reported void (the latest valid first, at most 32); and, with
   scope `request`, for the local approvals it took back in the last day (the newest 8).
3. Any `rotate` the broker still needs, then the bundle.
4. Every `grant` whose fate it does not know, `grant_query` for grants past `redeem_by`, and its 16 newest open
   `decision`s with their `launch_intent`s.

A broker that needs an update gets `halt` and step 2 only. Its `register` is answered in the same order. What takes
access away goes first, so a queue that overflows drops what grants rather than what takes away.

The take-backs of step 2 (`revoke` of scope `lease`, `grant`, and `request`) go to a broker in any key state, at every
connect and every `register`, a held (`changed_pending`) key included; revoked and retired keys get them at connect too
(WS1, W1T3d-N4). The broker applies a `revoke` whatever its key status, and a broker whose changed key is held still
runs the leases it holds. Nothing that grants goes to a key that is not approved: no bundle, `rotate`, `grant`,
`grant_query`, `decision`, or launch intent. The server ignores a held key's lease reports, the no-record answer
included. So when the stored key status turns `approved`, the broker forgets its no-record answers before the
`register` that follows, and the take-backs sent again at that `register` get fresh answers (WS3, d53ee67; Fable,
W1T3d3-L1). A repeated answer settles nothing: the server's conditional update matches no row.

The server's own send buffer is 256 frames per agent, and a full buffer closes the connection; the reconnect then sends
the same burst. So the whole burst at a connect or a register, the bundle frame included (up to 2.67 MiB, with
everything after it queued behind it) and the lease revokes that have no cap, must stay well under 256 frames: that is
why the caps stay at 32, 16, and 8 (Fable, W1T3d-N5). They were chosen for agents before WS4's b716b99, which queue 64
frames for the broker and drop past them.

The agent's relay relies on this list when it empties its queue (section 3.3). So every new `jit_down` kind must
either be sent again at connect, or this section must say why losing it is safe:

- `ack`: the broker sends what is unacknowledged again after a minute.
- `revoke` of scope `request`: sent again only for the newest 8 of the last day, so it is an early signal only. A lease
  from such a local approval names no grant, and the guarantee is the lease's own revoke: the server answers a report of
  a lease under a request flagged `local_decision_revoked` with a `revoke` of scope `lease`, sent again at every connect
  and `register` with no cap, and opens the `jit:lease-revoked` alert ("Admin access in use after it was revoked"),
  which the lease's closure or its no-record settlement resolves (WS1's tier 3d-3, Fable, W1T3d-L1). A request revoke
  that reaches the broker while the request is starting is remembered until that start ends, with no time limit,
  including while the start closes a lease it opened. The broker refuses the start under the lock that consumes the
  approval and opens the lease, so no revoke falls between the two. Under the same lock it also stops a start whose
  request was ended some other way meanwhile: by a `grant`, `technician` or `all` revoke, or by a revoked decision. A
  start that is revoked or fails after its lease opened ends `revoked` with the revoke's reason, or `failed`, never
  `access_closed` (WS3, 9290cc5, 9177fca, d8c585d and 7c3a20d). As defense in depth, a request revoke also closes any
  lease whose local ID is the revoke's ID, a native one included. None is reachable today, because native requests are
  never approved locally: the broker sends `local_decision` null, and the server ignores a local approval on a native
  request and records `request.local_decision_ignored`.
- `revoke` of scope `technician`: safe to lose. Suspending a technician also marks their leases for revoking (sent
  again, no cap), takes back their grants (sent again), and revokes their open decisions; an attempt on a revoked
  decision, native included, is refused, and the device's copy lapses at `redeem_until` (WS1; Fable agreed).
- `revoke` of scope `all` (the module's key revoked): safe to lose. `key_status` `revoked` is the first frame at every
  connect, and a broker whose stored key status changes to `revoked` closes every lease and refuses everything (WS1;
  Fable agreed).
- `request_state`, `attempt_state`, and the sign-in challenge frames: safe to lose; they only end something that
  grants nothing by itself.

| `kind` | `body` | Sample |
| --- | --- | --- |
| `ack` | `seq` (everything up to it is stored) | |
| `pins` | `policy_key` and `grant_key` (base64), `policy_key_id`, `grant_key_id`; the broker pins them only when it holds no pins | |
| `key_status` | `state` (`approved \| changed_pending \| revoked \| retired`): grants are never sent while not `approved`. A broker that gets `retired` without having sent `retire` itself since it started (its uninstall kept the data folder and it was installed again), or after the uninstall that asked for it gave up and its control file is gone, sends `register` again, at most once per server connection, which returns the record to `approved`. A broker whose stored status goes from `changed_pending` to `approved` (a technician accepted its changed key) also sends `register` again, at once: while the key was held, the server kept only the contract version of its `register` (each `register` of the held key refreshes it, and accepting the key adopts it; review W1C-L1), so without this the record would describe the installation with the old key (capability report, version, OS, pins) until the broker's next start. No other change of status sends it, and it goes at most once per server connection, as for `retired`: `key_status` is not signed, so frames alternating `changed_pending` and `approved` must not make it repeat. The broker stores the status first, and an `approved` that changes nothing is ignored (WS3, CN1 and W3T3-N1) | |
| `rotate` | a signed statement, domain `itkj-jit-rotate-v1` | |
| `policy` | `signed` (domain `itkj-jit-policy-v1`): the bundle, version 2 (section 6) | `policy.json` |
| `request_state` | `local_id`, `request_id`, `state`, `user_message`, `reason_code`, `cooldown_until`, `expires_at`. A broker that did not register with `proto: 2` gets `state` `canceled` with `reason_code` `update_required` (D31) | |
| `grant` | `signed` (domain `itkj-jit-grant-v2`, section 5) | `grant-launch.json`, `grant-native-release.json` |
| `decision` | `local_id`, `request_id`, `decision_id`, `state` (D23), `route`, `approved_at`, `redeem_until`, `slot_id`, `actor` (`technician`, `rule`, `system`), `approver` `{id, name}`, `limits` `{execution_seconds, child_policy, child_policy_enforced, max_launches}`, `reason_code`, `user_message`. Sent when the decision is made and whenever its state changes. The broker shows the approval in the per-session UI from it and names its `slot_id` in the attempt; what the native tile says about the approval (approver, length) comes from the verified grant. When the decision ends (`expired`, `revoked`, or `spent`), the broker ends the attempts it holds for it that have not released with the frame's `reason_code`, so the device shows and reports why; `approval_expired` only when the decision expired or the frame names no reason (C17) | `down-decision.json` |
| `launch_intent` | `intent_id`, `local_id` (minted by the server), `request_id`, `decision_id`, `slot_id`, `lease_id`, `item_id`, `params`, `technician` `{id, name}`, `requested_at`, `expires_at`: a technician chose an item in the portal inside an open Technician Mode lease, and the server recorded it as a request with a decision. The broker checks the lease and item as for any portal launch (the lease is active and not paused, the item is in its list, and the requester is the lease's), measures the item, sends an `attempt` carrying `intent_id` and those IDs, and runs the item only on the grant that answers it: it runs what the grant's `operation` names, after checking that the manifest it computes from those fields equals the grant's digest. The intent's `params` are never run on the intent's word | `down-launch-intent.json` |
| `grant_query` | `grant_id`, `attempt_id`, `slot_id`: the server asks what became of a grant. The broker answers with the `grant_state` its journal holds. A grant it never received is journaled void before it answers, so a copy that arrives later is refused. A native grant it holds (prepared, not released), or released while its outcome is pending (section 11.4), is not answered until its outcome is known (security review round 2, N5); a held grant past `redeem_by` is journaled void and then reported | `down-grant-query.json` |
| `attempt_state` | `attempt_id`, `local_id`, `state` (`canceled`, `stale`, or `expired` only), `reason_code`, `message`: the server ended an attempt (the decision was revoked or expired, the request changed). It can end an attempt and never make one ready | `down-attempt-state.json` |
| `login_challenge` | `local_challenge_id`, `challenge_id`, `qr_url`, `match_code`, `expires_at` | |
| `login_challenge_state` | `local_challenge_id`, `challenge_id` (null when refused before one was made), `state` (`denied \| refused \| expired`), `reason_code` (section 3.1 codes): the broker ends the challenge at once and the tile shows it; it never creates an account after this frame | |
| `revoke` | `scope` (`lease \| grant \| request \| technician \| all`), `id`, `reason`, `urgent` (no grace period). A `revoke` of scope `grant` may arrive before or after that grant's frame. The broker journals it for any `grant_id`, seen or not, keeps the record for the boot the grant is bound to, and checks every `grant` frame against the journal, so a frame after its revoke is refused, across a restart too. A broker that cannot journal a revoke keeps it in memory where the grant checks look and writes it first when the journal recovers. After every broker `register` and at every agent connect, the server sends `revoke` again for every unexpired revoked grant of the device that it has not reported void, up to the cap above (delegation item 82, W4T3-L1) | |
| `halt` | `on` (true stops all new elevation on the device, including offline rules) | |

## 5. Grants

A grant is a signed statement (domain `itkj-jit-grant-v2`) whose `v` is 2; the broker refuses any other version as
malformed. It accepts a grant only if every check passes: the signature verifies with the pinned grant key; `aud` is
this broker's key ID; `device_id` matches; `boot_id` is the current boot; `redeem_by` has not passed on both clocks;
`grant_id` and `nonce` were never consumed (journal); the request, requester SID, logon ID, and session it names are the
pending ones; the evidence it binds still matches the file and arguments right before launch; the policy revision is at
least `policy_revision`; and nothing in the current signed policy, threat state, or halt switch denies it. Then it is
consumed atomically in the journal before any mutation.

```json
{ "v": 2, "type": "launch | task | native_release | login | unlock | techmode | renewal",
  "grant_id": "<uuid>", "nonce": "<base64 16 bytes>", "issuer": "<server instance id>",
  "aud": "<broker key_id>", "device_id": 42, "client_id": 7, "boot_id": "<hex>",
  "request_id": 123, "request_version": 3, "decision_id": 88, "local_id": "<broker uuid>",
  "attempt_id": "<uuid>", "slot_id": "<uuid>", "route": "<D22>", "adapter_rev": 1, "identity": "<D22>",
  "enforcement_rev": 1,
  "evidence": { "max_age_s": 600, "scan_max_age_s": 600, "require_scan": true, "class": null },
  "requester": { "sid": "S-1-5-21-...", "logon_id": "0x0000000000a1b2c3", "session_id": 2 },
  "technician": { "id": 5, "name": "Sam Ortiz" },
  "operation": { "manifest_version": 2, "manifest_digest": "<hex>", "sha256": "<hex>", "arguments": "/quiet",
                 "working_dir": "C:\\...", "item_id": null, "params": null },
  "privilege_mode": "elevated_app | task | technician_mode | technician_login",
  "child_policy": "none | each_needs_rule | manifest", "child_policy_enforced": false,
  "required_enforcement": "baseline | strict",
  "policy_revision": 17, "issued_at": "...", "redeem_by": "...", "execution_seconds": 1800,
  "closure_grace_seconds": 60, "max_launches": 1, "lease_id": null,
  "login": null, "techmode": null, "native": null }
```

- `launch`: one launch of one elevated application (`operation` names it). `max_launches` is always 1.
- `task`: one run of a catalog task with exact `params`: always an object, `{}` when the item takes no parameters (C1).
  Every other grant type has `params` null.
- `login`: `login` = `{challenge_id, local_challenge_id, surface: "logon", session_id, rights: ["interactive"]}`;
  no requester SID yet (the account does not exist; design 14.2). The broker binds the new SID and logon ID locally.
- `unlock`: `login` = `{challenge_id, local_challenge_id, surface: "unlock", lease_id, account_sid, session_id, takeover}`.
  The approver must be the lease's technician; `takeover: true` marks an approval by someone else holding `jit.security`
  (audited as a takeover), and the broker refuses any other mismatch.
- `techmode`: `techmode` = `{lease_id, items: [item_id...], convenience: false, pause_on_lock: true,
  inactivity_seconds: 300}`; launches inside it still need a `launch` or `task` grant unless `convenience` is true,
  in which case the broker may run the listed items itself until the lease ends.
- Technician Mode launches chosen in the portal (design 13 default) start from `launch_intent` (section 4.4): the broker
  measures the item and sends an `attempt`, and the `launch` (app item) or `task` grant that answers it carries
  `lease_id` = the active Technician Mode lease, `operation.item_id` (and `params` for tasks), the `local_id` the server
  minted (UUID), and the digest the broker measured (D23). The broker accepts it only when the lease is active and not
  paused, the item is in the lease's list, and the requester matches the lease's user, logon, and session. A launch
  proposed from the endpoint palette keeps the normal flow (`request` with kind `techmode_launch`, then a decision, an
  attempt, and a grant naming its `local_id`).
- `renewal`: `lease_id` and a new `execution_seconds` counted from `issued_at`; the cumulative lease length never
  exceeds the policy's maximum.

`requester.logon_id` is the logon session LUID as 16 hex digits with `0x`. A grant's effective deadline is the
earliest of its own, its parent lease's (Technician Mode), and the policy maximum.

**Fields of design v2** (samples `grant-launch.json` and `grant-native-release.json`):

- `attempt_id` and `slot_id`: the one attempt the grant answers and the decision's slot (D23). `redeem_by` is at most
  `attempt_grant_s` (60 seconds) after `issued_at` and never past the decision's `redeem_until`. Sign-in, unlock,
  Technician Mode, and renewal grants have no attempt and leave both null; their other rules are unchanged.
- `route`, `adapter_rev` (the route adapter revision the device reported certified), `identity`, and
  `enforcement_rev` (the enforcement profile revision the device reported).
- `evidence` `{max_age_s, scan_max_age_s, require_scan, class}`: how old the evidence may be at the last check, how old
  a scan of the exact content may be and whether one is required, and for the native route the evidence class the
  approval was made on. Every attempt-bound grant carries evidence bounds, fixed task included (`launch`, `task`, and
  `native_release`; C1); a grant with no attempt has `evidence` null. On the native route the age is counted from the
  read made at release (section 11.4, check 4). On the fixed-task route the attempt measures the item, not a file the
  broker scans: `max_age_s` bounds that measurement, `require_scan` is false, and `class` is null.
- `operation.manifest_version` (2), with the v2 digest in `operation.manifest_digest`. Technician Mode portal launches
  carry the digest the broker measured (D23). For `native_release`, `sha256` (whenever the broker measured the file) and
  `arguments` (whenever the prompt showed them) are what the manifest holds; `working_dir` is null, because the working
  directory is the caller's.
- `child_policy_enforced`: whether the route can enforce `child_policy` on this device. When false, child processes
  are observed and reported, not prevented, and the approver was told so.
- `native` (on `native_release` only): `{prompt_id, consumer {image, pid, created_at, session_id}, evidence_class,
  auth_s, quiet_s, continuation}`. `continuation` is `auto` only when the server told the approver that the work
  starts without a second Yes: the tenant turned `native_auto_continue` on, the device reports `continuation: auto`,
  and the request says `sent_by_user`, and only in a grant for the attempt that request named (its `attempt_id`, a
  re-grant included); a grant for a fresh attempt (section 11.6) says `user_yes`, so the signed grant is true by
  itself (security review round 2, N9). Otherwise `user_yes`. The request record shows that value before the decision
  (`native.continuation_if_approved`), and the approval sends back the value it showed (`continuation`); the grant
  says `auto` only when both are `auto`. The broker offers automatic continuation only under a grant that says `auto`
  (section 11.4).

Type `native_release`: one release of one temporary administrator's credential to the one verified prompt that
`native.consumer` names, for the attempt that `attempt_id` names (section 11.4). `privilege_mode` is `elevated_app`,
`max_launches` is 1, and `lease_id` is null.

On top of the checks above, the broker accepts a grant only if: the attempt, for a grant that answers one, is live and
is the grant's attempt, with the same slot, route, and manifest digest; the device reports the route certified and no
`route_overrides` entry turns it off (otherwise `unsupported_route`); `adapter_rev` and `enforcement_rev` are what it
reports; and the evidence is no older than `evidence.max_age_s`, with a scan of the exact content no older than
`scan_max_age_s` when `require_scan` is set. Consumption is journaled before any account or process exists, except on
the native route, where the grant is held from the moment the account is prepared (still disabled) and consumed in the
same journal write as the release (section 11.4).

### 5.1 Evidence

```json
{ "path_requested": "...", "path_resolved": "...", "path_final": "<GetFinalPathNameByHandle>",
  "file_id": { "volume_serial": "<hex>", "file_id": "<hex>" }, "size": 1234,
  "sha256": "<hex>", "location": { "protected": false, "staged": true, "reasons": ["user_writable_parent"] },
  "signature": { "state": "trusted | untrusted_root | unsigned | invalid | error", "subject": "CN=...",
                 "thumbprint": "<hex>", "issuer": "CN=...", "timestamp": "..." },
  "version": { "product_name": "...", "company_name": "...", "original_filename": "...", "file_version": "...",
               "description": "..." },
  "origin": { "zone_id": 3, "host_url": "https://...", "referrer_url": null },
  "scan": { "engine": "defender | none", "result": "no_detection | detected | unavailable | timeout | error",
            "threat": null, "engine_version": "...", "signatures_version": "...", "at": "..." },
  "posture": { "defender_active": true, "realtime": true, "quarantined": false },
  "arguments": { "exact": "/S /D=C:\\X", "display": "/S /D=C:\\X" }, "working_dir": "C:\\...",
  "file_type": "exe | msi", "collected_at": "..." }
```

Text fields from the file (version resource, signer names, URLs) are untrusted: the broker cuts each to 512
characters and removes control characters; the server and UI render them as plain text only. `arguments.display`
replaces values that look like secrets (`password=`, `pwd=`, `/p:` and similar) with `****`; `exact` is sent only to
the server, stored with restricted visibility, and never shown to approvers without `jit.security`.

`manifest_digest` is computed by the broker only (manifest v2, below). The server binds grants to it and never
recomputes it.

**Evidence of design v2** (D28; sample `up-request-managed.json`). `signature` also carries `revocation` (`good`,
`revoked`, `not_checked`, `offline`, read from the signer's and the timestamp's certificate chains, D28) and `source`
(`embedded`, `catalog`); `scan` carries the `sha256` and `file_id` of the content it scanned; `posture.quarantined` may
be null (unknown). A native request carries what the observer read in `native.observation` `{read_at, reader, kind,
program_name, publisher, publisher_verified, origin, path, arguments, clsid, details_opened}`. `reader` is `uia`.
`publisher_verified` is null when the prompt's verified-publisher marker was not read, which means not checked
(delegation item 88). `kind` is the prompt kind (section 11.3): `program`, `installer_package`, `com_class`,
`packaged_app`, or `unknown`. `arguments` has the shape of a file's arguments `{exact, display, redacted, truncated,
exact_length}`, or is null when the prompt showed no command line; null never equals an empty command line in a rule
match. `truncated` is also set when the prompt itself visibly shortened the command line, and a cut, redacted, or
unparsed command line makes the prompt `displayed` at best. `exact` goes only to the server and to approvers with
`jit.security`, as for a file's arguments. `clsid` is set for COM elevation only. Whenever the broker opened the
prompt's file, `evidence` holds that file (hash, signature, scan, location), whatever the class, so hard denies, the
blocklist, and the scan apply; it is null only when the broker opened no file (security review round 2, N2).
`native.evidence_class` is `displayed` or `unidentified`; a native request that carries `identified` is invalid (D28).
`native.class_reason` is never null for a native request: the kind's reason or the first step of section 11.3 that
failed (`path_not_shown`, `path_unparsed`, `file_unreadable`, `location_user_writable`, `publisher_inconsistent`,
`command_line_incomplete`, `not_a_program`, `not_a_file`, `layout_unknown`, or `details_not_read`), or
`location_from_requester` when every step passed; an unknown value makes the frame invalid (N10). An `unidentified`
prompt has `layout_unknown` when the observer did not know its layout, and `details_not_read` when the broker read no
details line from the prompt, for any reason (item 107): then `evidence` is null, `observation.kind` is `unknown`,
`details_opened` still says whether the observer opened them, and `up-request-native-details-not-read.json` shows the
frame. When a details line was read but nothing usable came of it, the prompt has `path_unparsed` if cleaning leaves
it empty (decided by WS4). `path_not_shown` means a details line was read but the configuration does not certify
using the path it holds (item 59). `evidence.location` also carries `owner_allowance`: true when `protected` holds only because D6 allows the file's own trusted owner.
`location_from_requester` needs `protected` true and `owner_allowance` false (N6); `up-request-managed.json` shows the
field. The copies of the prompt's text that are stored and shown are cut and cleaned like text from a file and shown
only as plain text; `arguments.exact` is kept exactly as read, and a reading that cleaning would change is never
`location_from_requester` (section 11.3).

**Manifest v2** (D24; vectors `manifest-v2-managed.json` and `manifest-v2-native.json`). `manifest_digest` is the
lowercase hex SHA-256 over the ASCII bytes `itkj-jit-manifest-v2`, a newline (LF), and the canonical JSON of:

```json
{ "v": 2, "kind": "app | task | techmode_launch", "route": "<D22>", "identity": "<D22>", "adapter_rev": 1,
  "closure": "job | sid | task | session", "sha256": "<hex> | null", "arguments": "<exact> | null",
  "working_dir": "<path> | null", "item_id": "<id> | null", "params": { } | null,
  "evidence_class": "displayed | unidentified | null", "path": "<observed path> | null",
  "program_name": "<as the prompt showed it> | null", "prompt_kind": "<section 11.3> | null",
  "publisher": "<as the prompt showed it> | null" }
```

Canonical JSON: all 16 keys always present (null when a key does not apply), keys sorted by their bytes at every depth
(inside `params` too), no whitespace, numbers as integers, strings in UTF-8 with only the escapes JSON requires (`\"`,
`\\`, `\b`, `\f`, `\n`, `\r`, `\t`, other control characters as `\u00XX` in lowercase hex). The managed route fills
`sha256`, `arguments`, `working_dir`, `item_id`, and `params` (an object for a task, `{}` when the item takes none; C1)
and leaves the native keys null. The native route fills `evidence_class` (`displayed` or `unidentified`, never
`identified`), `prompt_kind`, `program_name`, and `publisher`; `path` and `arguments` (`observation.arguments.exact`)
whenever the prompt showed them, whatever the class; and `sha256` whenever the broker measured the file, whatever the
class (N2). A native manifest holds nothing about one prompt (process, window, time), so a fresh attempt for the same
program has the same digest, and a fresh attempt must have the same digest to use a decision (section 11.6).

### 5.2 Run now protocol

1. A technician or the server's evaluation approves. The server records the decision (`redeemable`, `redeem_until`
   from `redeem_s`, one `slot_id`) and sends `decision`. The UI shows the approval with `approval_expires_at` and
   `next_action` `run_now`. The decision authorizes nothing by itself.
2. The user chooses Run now. The broker opens the file, verifies its identity and SHA-256 on that handle, keeps the
   handle, recomputes the manifest digest, records an attempt (`waiting`, expiring after `attempt_grant_s`), and sends
   `attempt`.
3. In one transaction the server checks that the decision is `redeemable`, its slot is free, and `redeem_until` has
   not passed; that the attempt's request, route, manifest digest, requester SID, logon ID, and session are the
   decision's; and that current policy still allows it (the grant issuer's checks, `docs/api/jit.md`). It reserves the
   slot (`reserved`) and issues a grant naming `attempt_id` and `slot_id`, with `redeem_by` at the earlier of
   `issued_at` plus `attempt_grant_s` and `redeem_until`. When a check fails it sends `attempt_state` with the reason
   and the decision stays as it was. While the slot is reserved, another `attempt` for the decision gets
   `attempt_state` `stale` (`stale_attempt`).
4. The broker verifies the grant (section 5), journals its consumption, launches, and sends `grant_state` `consumed`,
   `attempt_update`, and the lease. When it cannot use the grant (the attempt ended, the evidence changed, `redeem_by`
   passed, a check failed before consumption), it journals the grant void, sends `grant_state` `void` with the reason,
   and the attempt ends `stale` or `canceled`.
5. On `consumed` the decision is `spent`. On `void` the slot is free again and the decision is `redeemable` until
   `redeem_until`; choosing Run now again makes a new attempt. The first `grant_state` for a grant is final: a later
   one for the same grant, in either order, is recorded and changes nothing. A `grant_state` changes a slot only if
   its `grant_id` is the grant holding that slot's reservation now; a stale `void` resent from the outbox after a new
   grant took the slot changes nothing. Evidence of use is the exception: it spends the decision whichever grant holds
   the slot. A `consumed` after a recorded `void`, or a lease from a grant that no longer holds the slot, ends the
   decision `spent` with `grant_reused`, invalidates and revokes the grant that holds the slot, and raises the major
   alert `jit:grant-reuse:<grant>` (delegation item 81). The server issues a second grant for an attempt only after
   it recorded the first as void (a native re-grant, section 11.4).
6. With no `grant_state` once `redeem_by` has passed, the server sends `grant_query`, again whenever the agent connects
   and whenever the approved broker registers, which it does at every start (C4). Unredeemed grants, unanswered lease
   revocations, and open decisions with their launch intents are sent again at the same moments; a pending or changed
   key gets none of them. If no `grant_state` arrives by `redeem_until`, the decision ends `spent` with
   `execution_unconfirmed`, and the request page says the work may have run. A late `grant_state` is recorded; a
   decision that ended stays ended.

A local automatic approval (D13) sends no `attempt`, since there is no server decision to redeem: the broker reports
the request with `local_decision`, its own attempt through `attempt_update` (`grant_id` null), and the lease. A
Technician Mode portal launch starts at step 2 from `launch_intent`; the server takes the manifest digest from that
attempt, and a digest pinned in the item must equal it. The native route replaces steps 2 and 4 with section 11.

## 6. Policy bundle

Signed statement (domain `itkj-jit-policy-v1`), one per device, rebuilt when anything that applies to the device
changes. `revision` is per device and only goes up (at least the issue time in Unix seconds, so it keeps rising after
a database restore); the broker refuses a lower or equal revision with different content and keeps its current bundle.

**Device moves.** Rules, guardrails, and settings are scoped by client and folder, so moving a device to another folder
or client marks its bundle for rebuilding in the move's own transaction, and no grant is issued until the device
holds the rebuilt bundle. A move to another client also ends, in that same transaction, everything the device holds
under the client it leaves: approvals, rules, and sessions of one client never carry over to another.

- Every open request is canceled, and every approval not yet used (a redeemable or reserved decision) is revoked with
  its live attempts, both with `reason_code: device_client_changed` (section 7.3) and a `user_message` saying the
  device moved.
- Every grant not yet redeemed is invalidated and revoked.
- Every open Technician Mode lease ends.
- Every open lease is asked to end (`revoke`, `urgent: false`). A lease already asked to end keeps when and why it was
  first asked, and its closure grace.
- A lease the server first hears of after the move, from an approval of the old client the device had already used, is
  asked to end the same way at its first report (review W1P3-N1).
- A request stored while the move committed (its evaluation read the device just before) stays under the old client
  only until the next worker pass, within a minute: the pass cancels it and revokes its approval, as the move would
  have (review W1P3-N2). The grant issuer refuses anything of another client than the device's current one in the
  meantime. A lease stored under the old client while the move committed (its report read just before), which the
  move did not ask to end, is asked by the same pass, as the move asks, even if it never reports again (review
  W1M-N1). The pass goes through the devices in order, at most 100 a pass, each pass continuing after the last device
  the previous one reached (review W1M-N2).

Every `revoke` the move sends carries the reason "this device was moved to another organization", never the code: the
device shows it to the user, as in "Administrator access ends in 60 seconds (this device was moved to another
organization)." An open lease stores that phrase as its revoke reason, since that is what its agent is sent again when
it reconnects (review W1P3-N3). Everywhere else the server records `device_client_changed` as the reason: in events,
on the ended Technician Mode leases, and as a flag on each request it ended. It also records the event
`device.client_changed`. The revocations are stored, so a device that is offline gets them when its agent reconnects.
What the device reports afterward is recorded under its new client, even on a connection opened before the move. A
move to another folder of the same client ends nothing. The folder a device is put in is checked against its client
under the device's row lock, so a folder change at the same moment as a move cannot leave the device in a folder of the
client it left (review W1P3-N4). A folder change holds that lock no more strongly than the update needs, so it never
holds up the server storing admin access records for the device. A client change needs the strong lock, and when the
database ends a deadlock between it and such a store by failing the client change, the change is retried once
(review W1M-L1). Deleting a device is retried the same way (review W1M2-N2). When the database fails the store instead,
a device's report is sent again; putting Windows prompts on hold and counting a prompt whose program was not seen are
retried once, so the alert that the server could not hold Windows prompts means it really could not (review W1M2-N1).

```json
{ "v": 2, "revision": 1765040000, "device_id": 42, "client_id": 7, "aud": "<broker key_id>", "issued_at": "...",
  "halt": false,
  "settings": { "pending_lifetime_s": 1800, "redeem_s": 300, "qr_challenge_s": 60, "qr_logon_s": 60,
                "app_max_s": 1800, "techmode_default_s": 900, "techmode_max_s": 3600, "login_default_s": 1800,
                "login_max_s": 3600, "inactivity_s": 300, "denial_cooldown_s": 300, "closure_grace_s": 60,
                "warn_before_s": [300, 60], "qr_login": true, "techmode": true,
                "techmode_hotkey": "Ctrl+Alt+Shift+F12", "request_rate_per_hour": 10 },
  "guardrails": { "require_scan": true, "deny_on_scan_unavailable": false, "deny_unsigned_auto": true,
                  "require_strict_descendants": false, "offline_allow_vm": false },
  "offline": { "max_policy_age_s": 86400, "max_lease_s": 1800 },
  "hard_denies": [ { "id": "bl-12", "revision": 3, "match": { ... }, "category": "script_host", "user_message": "..." } ],
  "auto_rules": [ { "id": "r-40", "revision": 2, "kind": "app | task", "match": { ... }, "offline": true,
                    "max_s": 900, "child_policy": "none", "user_confirm": false } ],
  "catalog": [ { "item_id": "c-3", "kind": "task | app", "title": "Restart the print spooler",
                 "adapter": "print.restart_spooler", "allowed": { ... }, "auto": true, "techmode_only": false } ],
  "branding": { "company_name": "...", "support_phone": "...", "support_email": "...",
                "request_text": "...", "denied_text": "...", "approved_text": "..." } }
```

Catalog `allowed` shapes (the broker's `agent/crates/jit-broker/src/adapters/mod.rs` is the reference; the server and
web validate the same rules):

| Item | `allowed` | `params` |
| --- | --- | --- |
| app (`kind: app`) | `{"path": "C:\...\tool.exe", "sha256": "<64 hex>", "arguments": "<exact>", "display_name": "..."}`; `path` required; without `sha256` the item runs only with a technician's confirmation (portal or palette), never in convenience mode or through an automatic rule | none |
| `service.restart` | `{"services": ["Spooler", ...]}` (1-64 names, `[A-Za-z0-9_.-]`, never a protected service: the broker's `PROTECTED_SERVICES` list) | `{"service": "<one of them>"}` |
| `print.clear_queue` | `{"printers": ["<local printer name>", ...]}` (1-64) | `{"printer": "<one of them>"}` |
| `print.restart_spooler`, `network.flush_dns`, `diagnostics.collect` | `{}` | none |
| `network.renew_dhcp` | `{}` or `{"adapters": ["Ethernet", "*", ...]}` | `{"adapter": "<one of them>"}` or none for all |
| `network.set_dns` | `{"adapters": ["Ethernet", "*", ...], "server_sets": [{"name": "Office DNS", "servers": ["10.0.0.10", "10.0.0.11"]}, {"name": "Automatic (DHCP)", "servers": []}]}` (1-16 sets, names 1-64 characters, at most 4 IPv4 or IPv6 literals per set; an empty list means "obtain automatically") | `{"adapter": "<one of them>", "server_set": "<a set name>"}` |
| `software.install` | `{"path": "C:\Packages\x.msi", "sha256": "<64 hex>", "type": "msi \| exe", "properties": ["ALLUSERS=1"], "switches": ["/S"], "timeout_s": 1800}` | none |

Every catalog item has a category, fixed by its kind and adapter (never typed by hand), used to group and filter
items in the portal, the per-session UI, and the rule editor:

| `category` | Shown as | Items |
| --- | --- | --- |
| `applications` | Applications (by hash) | `kind: app` items |
| `software` | Software installs | `software.install` |
| `settings` | Settings changes | `network.set_dns` (more setting adapters belong here as they are added) |
| `tasks` | Tasks | `service.restart`, `print.restart_spooler`, `print.clear_queue`, `network.flush_dns`, `network.renew_dhcp` |
| `diagnostics` | Diagnostics | `diagnostics.collect` |

The server returns `category` on every catalog item and accepts `category=` as a list filter; the broker puts it on
`CatalogItemView.category` (optional field) so the per-session UI can group the catalog and the Technician Mode palette.

`software.install` installs a package that is already on the device at `path` (placed there by IT, for example with an
RMM script); the broker never downloads anything (D1). Automatic rules may carry `until` (RFC 3339): past it the rule never approves, on either clock, offline too. They may
also name `working_dir` (it must pass the same location test as the program); without it they run in
the program's own folder. A rule allows a request that names no folder or the rule's own (ASCII case ignored, as the
broker compares them), so a rule without `working_dir` allows only the program's own folder. The folder never takes a
rule out of the evaluation (WS1, W1T3d2-L1): an `auto_approve` or `user_confirm` rule that does not allow the requested
folder counts as `support_approval` and stays matched, so its limits still apply. `deny` and `security_review` rules
are not narrowed by folder. So the server's combined online evaluation approves a request that names a folder without
a technician only when every matched rule that can approve allows that folder, and a local approval stands only when
the rule it names allows the folder. The bundle does not carry that guarantee whole (Fable, W1T3d3-N2): two automatic
rules with the same outcome, one naming the folder, both go into it, so the device can approve such a request by
itself under the rule that names the folder, and the server lets that approval stand. No limit is lost, because the
two rules have the same action, time limit, child policy, scan requirement, and descendant enforcement. Task automatic
rules name `match.item_id`; a task rule matching
only by digest is not put into bundles.

`match` objects: `{ "sha256": ["<hex>", ...] }` (exact digests), or for hard denies also `{ "original_filename":
["mshta.exe"], "signer_subject_sha256": ["<hex>"] }` (identity, never the on-disk name alone), plus optional
`"arguments_exact": "..."` (automatic rules require it; an empty string means "no arguments") and `"path"` (below).
Automatic rules in a bundle always name exact digests: a publisher-only or path-only match never becomes local automatic
approval (design 5).

**Design v2 keys** (sample `policy.json`). Beyond the example above, the bundle carries:

- `settings`: `attempt_grant_s`, `native_wait_s`, `native_auth_s`, `native_quiet_s`, `native_unidentified`,
  `native_displayed`, `native_auto_continue`, `native_other_providers`, and `presence_loss_close_s` `{techmode, login}`
  (section 7.2). `native_other_providers` came with server 0.1.28; a bundle without it reads as `false`.
- `route_overrides`: `[{route, min_build, max_build, reason}]`, bounds inclusive and null for open. The route is off on
  those Windows builds whatever the device reports (D26). A build and a bound compare by their numeric parts, only
  as many as both have, as the broker does: a bound covers every build it begins (`10.0.26200` covers every
  `10.0.26200.x`), and a build reported without its update revision (`10.0.26200`) is within every bound whose first
  three parts it equals (security review F13). A bound has at least three parts (the server refuses `26200` at save).
  A bound or build the broker cannot read never keeps the route on: the override fails closed. Required: an empty
  list when no override applies (delegation item 95).
- `auto_rules[]` (the bundle's list of automatic rules; not the capability flag `routes.native_uac.auto_rules` of
  section 12.1): `routes` (D29: an empty list covers none), and `start_by`, `finish_by`, and `max_launches` (D30;
  offline rules always carry all three).
- `match.path` in `auto_rules[]` (D29): the file's exact full path as the server normalized it when the rule was saved
  (a drive-letter path with backslashes, no `\\?\` prefix, no trailing separator, no `.` or `..` component). The
  broker compares it with the evidence's `path_final` one character at a time, ignoring case as NTFS does; it is never
  a pattern, and null does not constrain. It narrows a rule and never matches alone. An automatic rule that covers
  `native_uac` carries it (H24). Hard denies leave it null and a broker ignores it there, so a deny never narrows to
  one location.
- `catalog[]`: `route` (D22).

Every `match` is written with all its keys (`sha256`, `original_filename`, `signer_subject_sha256`, `arguments_exact`,
`item_id`, and `path`), empty or null when unused. The broker accepts `"v": 2` only and refuses any other version as
`malformed`, as it does a bundle that leaves out any field this section shows, `route_overrides` included; a field may
be null only where its value is optional (the list is in delegation item 102). A hard deny whose `match` names no
evidence list (`sha256`, `original_filename`, `signer_subject_sha256`, and `item_id` all empty or null) is malformed
too. When the broker refuses a bundle that is authentic (its signature verifies) and whose `revision` is above the one
in force, it stops its own automatic approvals, online and offline, until it accepts a bundle, and reports that in its
`state` frame (delegation item 103). A `policy.json` of another version, left from an upgrade, is refused at start, and
the broker then runs with no policy, accepting no grant, until the server's next bundle. The server builds version 2
bundles only (delegation item 95).

The signed statement is at most 2 MiB: 2.67 MiB in base64, inside the 4 MiB that every hop after the server allows
(a frame on the agent pipe, the broker's policy file). A change may leave a client's bundle at most 1.80 MiB (90% of
the limit), so what only a build adds still fits. The server refuses, with `400` and a message naming the client and
the size, a change that would leave it larger: saving an enabled catalog item or blocklist entry, enabling a blocklist
profile, and publishing a rule. A change that makes a bundle already over 1.80 MiB smaller is accepted, so the fix
stays possible. The check runs in the change's own transaction, before and after the change, on the bundle of the
client's widest device, an upper bound of every device's (Fable, W1T3-L2): every rule of the client whatever folder or
device it names, rules whose `effective_from` is still ahead, rules a conflict keeps out of the bundle, rules that need
a scan counted as if scans were required, digests VirusTotal flags kept in, and each deny rule's message counted with
the client's `denied_text`. A configuration that does not load is not refused there, because a refusal would also block
the change that fixes it.

The save check is still not a guarantee. What no checked save can catch reaches a build: a digest VirusTotal flags as
malicious, which joins every bundle's hard denies; an emergency digest block, never refused (its answer warns when it
may leave a client over the limit); a settings change; two saves at once that each fit alone. A bundle over the limit
is never sent. The device gets a fail-safe bundle instead: its current policy without automatic or offline rules,
signed as a new revision (`policy.issued` with `data.fail_safe: true`), or, when even that is too large, the last bundle
it held without them, with `halt` set from the halts that apply now, so a fail-safe revision never lifts a halt
(W1T3-L1). It keeps its hard denies and settings and approves nothing by itself, and the server issues no grant until
the device holds a current bundle. When neither can be built (the device was never sent a bundle), it gets none and
refuses every request, and the bundle stays marked for rebuilding. The major alert `jit:policy_size` (with `bytes` and
`limit`) opens, and resolves once a bundle within the limit is sent. While a bundle is too large, `state` reports
rebuild it at most every 5 minutes; a change, a connect, or a register rebuilds it at once.

## 7. States and defaults

### 7.1 States

Request states follow design 14.3 as design v2 split them (D23, D25, D27): the request stops at `approved`, and what
happens next is on the decision, attempt, grant, and lease (table below). `agent/crates/jit-common/src/states.rs`,
`server/internal/jit/wire/enums.go`, and `web/src/pages/jit/contract.ts` hold the same lists. A retry is a new request
linked to the old one.

The server's request record has a `version`; every decision names the version it was made on, the first valid decision
commits atomically, and a stale decision gets `409`. Equivalent pending requests (same client, device, requester SID,
logon ID, kind, route (D24), and manifest digest) join one request: the attempt count and last-seen time rise, the
expiry does not move, and no new notification is sent. After a manual denial, the same fingerprint is refused with
`cooldown` for `denial_cooldown_s`.

| Record | States |
| --- | --- |
| Request | `captured`, `evaluating`, `awaiting_approval`, `awaiting_confirmation`, `approved`, `denied`, `canceled`, `superseded`, `expired` |
| Decision | `redeemable`, `reserved`, `spent` (also when a grant's outcome was never reported: `execution_unconfirmed`), `expired` (`approval_expired`), `revoked` |
| Attempt | `observed`, `verified`, `waiting`, `ready` (on the native route: a grant is held), `released` (native), `canceled`, `stale`, `expired`. The server's `attempt_state` frame can set only the last three |
| Grant | Server: `issued`, `consumed`, `invalidated`, `expired`. Broker's answer (`grant_state`, one per grant, the first is final): `consumed`, `void` |
| Lease | `starting`, `active`, `closing`, `access_closed`, `closure_unverified` |
| Disposal | `not_required`, `pending`, `retrying`, `complete`, `intervention` |
| Credential exchange (native lease) | `prepared`, `released`, `authenticated`, `started`, `failed`, `unused`, `dropped`, `unconfirmed` (section 11.5) |
| Workload (native lease) | `not_started`, `running`, `ended`, `no_process` (signed in, no process seen: completion unknown), `terminated` |
| Next action (UI) | `none`, `wait`, `confirm`, `run_now`, `restart_program`, `end_access`, `contact_it` |

### 7.2 Settings

Defaults are those of design 17 (the `settings` block above). Tenants may tighten them; extending a maximum is an
administrator change. Design v2 adds:

| Setting | Default | Where | Meaning |
| --- | --- | --- | --- |
| `attempt_grant_s` | 60 | bundle | Lifetime of an attempt-bound grant, at most 60 (D23) |
| `native_wait_s` | 100 | bundle | Seconds from the tile's request (the `submit` that sent it; under `allowed`, the `hello`), counted by the broker on a monotonic clock, until the tile says the request is still with IT and that the user may choose No without losing it (`still_waiting`, `native_wait_expired`). The tile does not end. 30 to 105; the server refuses more, because Windows closes the prompt about 122 seconds after it opens or after the last input in it (pointer movement included), and never earlier than 122 seconds after the Yes that sent the request. The broker uses the smaller of this and the matrix row's wait bound. Advice to the user and the technician, never a safety control: release still needs the live host (section 11.6) |
| `native_auth_s` | 30 | bundle | The latest a released credential is closed. It is closed at the earliest of the account's sign-in, its first process, and this limit. Reaching the limit with no sign that Windows took it makes the result `credential_unused`; a release Windows took whose sign-in was not seen is `sign_in_unobserved`. Either way the decision is spent |
| `native_quiet_s` | 15 | bundle | A native lease ends early once its account has had no process this long |
| `native_unidentified` | `deny` | bundle | `deny`, or `technician` to let a technician with `jit.security` review an `unidentified` prompt (D28), including a prompt whose details were not read (`details_not_read`, item 107). An unknown value reads as `deny` |
| `native_displayed` | `technician` | bundle | `technician` lets a technician approve any `displayed` prompt, told what was checked and what was not. `deny` refuses a `displayed` prompt unless the file its location line names passed every check (`class_reason` `location_from_requester`; otherwise `program_unexamined`). `deny` makes sure the blocklist and the scan ran on the named file. It does not stop a program that names one file and starts another (D28). An unknown value reads as `deny` |
| `native_auto_continue` | `off` | bundle | `on` lets a native prompt continue without a second Yes after approval, where the device reports `continuation: auto`, the user's Yes sent the request, and the grant says `continuation: auto` (U2, section 11.4). An unknown value reads as `off` |
| `native_other_providers` | `false` | bundle | `true` allows the native route on devices with other products' credential providers, where every one is validly signed and only administrators can change it (section 11.8). Per client or for all clients; only an administrator can turn it on. Absent reads as `false` |
| `presence_loss_close_s` | `{"techmode": 120, "login": 0}` | bundle | Seconds without contact with the server before a technician's lease begins closure; 0 is off (D30) |
| `pilot_rule_days` | 14 | server | A rule drafted from a request expires after this many days unless someone reviews it (D29) |

The server-only `conflict_result` setting is retired (D29): the settings document no longer has it, stored values
are dropped, and a `PUT` that sends it is refused as an unknown key.

### 7.3 Reason codes

`reason_code` and `error.code` everywhere (UI pipe, elevation pipe, relay, API) use one list. The same names, in the
same order, are in `agent/crates/jit-common/src/ui.rs` (`REASON_CODES`), `server/internal/jit/wire/enums.go`
(`ReasonCodes`), and `web/src/pages/jit/contract.ts` (`REASON_CODES`), and a server test checks all three agree. An
unknown code reads as `internal`.

In order: the codes of design 18.2 and the module's first ones, `policy_denied`, `malware_detected`, `stale_evidence`,
`scan_unavailable`, `authentication_required`, `outside_technician_scope`, `changed_artifact`, `changed_session`,
`expired_grant`, `already_consumed`, `enforcement_unavailable`, `connectivity_required`, `launch_failed`,
`cleanup_pending`, `rate_limited`, `cooldown`, `unsupported_artifact`, `halted`, `journal_unavailable`, and
`bad_request`; then the codes in the table below; then `internal`, last. `cleanup_pending` is retired with contract 1:
no side sends it, and it keeps its place in the three lists until they drop it together.

The codes after `bad_request`, in order:

| Code | Meaning |
| --- | --- |
| `stale_attempt` | The attempt no longer matches its decision, slot, evidence, or session |
| `unsupported_route` | The device does not report the route certified, or a bundle override turned it off |
| `execution_unconfirmed` | A grant was issued and the broker never said whether it was consumed or void; the decision is spent |
| `access_closure_unverified` | A lease's access checks did not all pass: an access incident |
| `disposal_pending` | Access is closed; removing the account, profile, or files is not finished (maintenance) |
| `scan_pending` | A scan of the exact content is still running |
| `approval_expired` | The decision's redemption window passed before an attempt used it |
| `update_required` | The module speaks an older contract; the server issues it nothing until it is updated |
| `consumer_unverified` | Native route: the host of the prompt is not a verified consent process |
| `program_unidentified` | Native route: the broker could not tell which program the prompt is for |
| `evidence_changed` | Native route: what the prompt shows, or the file it named, changed between approval and release |
| `prompt_closed` | Native route: the prompt closed, so its attempt ended |
| `native_wait_expired` | Native route: no decision within `native_wait_s`; the request stays with IT |
| `credential_unused` | Native route: the credential was released and nobody signed in with it within `native_auth_s`, and Windows showed no sign of taking it, judged in the round at `native_auth_s`, which described every logon session (delegation item 93) |
| `sign_in_failed` | Native route: Windows rejected the released credential: a 4625 for the account other than the type 11 `0xC000010B` a good release also logs, or a new provider instance in the same prompt with no sign-in (section 11.5) |
| `native_mismatch` | Native route: for a program prompt whose file the broker held, the account's first process is not that file, compared by path and file identity; it was ended at once (detection, not prevention), the decision is spent, and the device's native route is held (`native_route_held`). Critical alert |
| `credential_dropped` | Native route: the provider got the credential and did not return it to Windows; the credential was closed and then the grant reported void |
| `sign_in_unobserved` | Native route: Windows took the credential and the prompt closed, but no sign-in was seen within `native_auth_s`, or a logon session the LSA could not describe may have been the account's (delegation item 93); the work may have run, so the decision is spent |
| `program_unexamined` | Native route: the broker could not examine the file the prompt names, or that file did not pass a check (`class_reason` says which), and the tenant requires it (`native_displayed: deny`) |
| `native_route_held` | Native route: a `native_mismatch` on this device holds its native route; the server refuses native requests and grants from it until a technician with `jit.security` clears the hold (section 11.5) |
| `grant_reused` | Evidence of use came from a grant that does not hold the decision's slot (a `consumed` after a recorded `void`, or a lease from a grant that no longer holds the slot): the decision is spent, the grant holding the slot is invalidated and revoked, and the major alert `jit:grant-reuse:<grant>` is raised (section 5.2, delegation item 81) |
| `techmode_ended` | The Technician Mode lease ended: its decisions that were not used are revoked, and their attempts end with this code (C18). The session UI says "Technician Mode ended, so this request was closed."; the request page says "Technician Mode ended, so the unused approval was withdrawn" |
| `device_client_changed` | The device moved to another client: its open requests are canceled, and its approvals not yet used are revoked with their live attempts, with this code (section 6, "Device moves"). The session UI says "This device moved to another organization, so its admin access requests and approvals ended."; the request page says "The device moved to another client" |

## 8. Server REST API (`/api/v1/jit`)

JSON, `snake_case`, lists return `{ "items": [...], "total": n }` and take `q`, `limit`, `offset`, `sort`,
`client_id`. Every route also exists filtered by `client_id`. Permissions in brackets.

| Method and path | Purpose |
| --- | --- |
| `GET /jit/summary` [view] | Counts for the queue header: awaiting approval, active leases, closure unverified, disposal open, key changes, devices not acknowledging policy |
| `GET /jit/requests` [view] | Queue. Filters `state`, `device_id`, `kind`, `evidence` (`problem`). Rows: `id, client_id, client_name, device_id, device_name, requester_name, requester_sid, kind, display_name, state, version, attempts, created_at, last_seen_at, expires_at, claimed_by, flags[]` |
| `GET /jit/requests/{id}` [view] | Full record: evidence (with `arguments.exact` only for `jit.security`), `trace` (every rule considered and why), decisions, grants (no signatures), leases, events, linked ticket |
| `POST /jit/requests/{id}/claim` [approve] | `{version}`; coordination only |
| `POST /jit/requests/{id}/decide` [approve] | `{version, action: "approve \| deny \| needs_info", user_note, internal_note, minutes, ticket_id, idempotency_key}` |
| `GET /jit/leases`, `GET /jit/leases/{id}` [view] | Active and recent leases with closure state |
| `POST /jit/leases/{id}/revoke` [approve] | `{reason, urgent}` |
| `POST /jit/leases/{id}/renew` [approve] | `{minutes}` (within the cumulative maximum) |
| `GET /jit/rules`, `GET /jit/rules/{id}` [view] | Rules with revisions and state `draft \| in_review \| published \| archived` |
| `POST /jit/rules`, `PUT /jit/rules/{id}` [policy] | Create or change a draft |
| `POST /jit/rules/{id}/submit`, `/approve`, `/publish`, `/archive` [policy / publish] | Review flow (D17) |
| `POST /jit/rules/simulate` [policy] | `{rule}` → affected devices and the last 90 days of matching requests, with the effective result for each |
| `POST /jit/requests/{id}/rule-draft` [policy] | A draft prefilled from the request's exact evidence (device scope, exact digest) |
| `GET/PUT /jit/guardrails` [view / security] | Guardrails per scope (`scope_type`, `scope_id`) |
| `GET/PUT /jit/settings` [view / admin or security] | Defaults and branding texts, global and per client |
| `GET/POST/PUT/DELETE /jit/catalog...` [view / policy] | Catalog items (tasks and approved apps) |
| `GET /jit/blocklist`, `PUT /jit/blocklist/...` [view / security] | Deny-elevation profiles and entries |
| `GET /jit/devices/{id}` [view] | Module state, broker key state, capabilities, policy revision sent and acknowledged, active leases |
| `POST /jit/devices/{id}/approve-key` [security] | Accept a changed broker key |
| `POST /jit/devices/{id}/techmode` [technician] | `{minutes, request_id, items[], convenience}` starts a Technician Mode lease |
| `POST /jit/techmode/{lease_id}/launch` [technician] | `{item_id}` or `{request_id}`: technician-confirmed launch |
| `GET /jit/qr/{challenge_id}` [technician] | Challenge details for the approval page: client, device, asset, surface, match code, expires |
| `POST /jit/qr/{challenge_id}/approve` [technician] | `{match_code, minutes}` (the technician types the code the screen shows) |
| `POST /jit/qr/{challenge_id}/deny` [technician] | |
| `POST /jit/emergency` [security] | `{action: "halt \| resume \| suspend_technician \| resume_technician \| block_digest", client_id, device_id, technician_id, sha256, reason}` |
| `GET /jit/audit` [view] | JIT events with `chain_ok` per device |
| `POST /jit/mobile/enroll`, `POST /jit/mobile/push-test` | `501` with `{"error": "the mobile app is not available yet"}` |
| `GET /jit/capabilities` [view] | Devices by route state (D26) with filters `route`, `state`, `reason`, and the rules that are inactive on some devices and why. Answers `501` until the server's capability work lands |

Design v2 changes to these routes (details in `docs/api/jit.md`): request rows and records gain `route`, the decision
(`state`, `redeem_until`), attempts, and for the native route the observation, host facts, and evidence class; `decide`
returns the decision instead of a grant, because the grant now answers an attempt; lease rows use the D25 states and
carry access checks, disposal, and for the native route the credential exchange and workload; rules gain `routes` and
the pilot expiry (`pilot_until`, D29); settings gain the keys in section 7.2. Rows' count of the user's asks is renamed
`ask_count`, so `attempts` names only the record's list of attempts (D23). A native request's record carries
`native.continuation_if_approved` (`auto` or `user_yes`), so the approval dialog says before the decision whether the
work would start without a second Yes (section 5). Each route in `GET /jit/capabilities` and on the device tab carries
`automatic` `{available, reason}`, derived by the server from the route's state; for `native_uac` it is always false
(reason `native_auto_rules_off`), whatever the device reports for `auto_rules` (D28). A device whose native route is
held after a `native_mismatch` shows the hold on its tab, and a technician with `jit.security` clears it with a note
(`POST /jit/devices/{id}/native-hold/clear`, section 11.5). A native request's `source` is `elevation_provider`; a
hand-off request is `session_ui`. `GET /jit/leases` filters `access=unverified` and `disposal=open` (`cleanup=1` stays
as an alias of `access=unverified`), and `GET /jit/summary` counts `closure_unverified` and `disposal_open`. A native
lease can be renewed (section 11.5).

Web pages (each at `/x` and `/c/:clientId/x`): `/jit` (queue), `/jit/requests/:id`, `/jit/leases`, `/jit/rules`,
`/jit/rules/:id`, `/jit/catalog`, `/jit/blocklist`, `/jit/audit`, `/jit/settings`, the phone-friendly
`/jit/qr/:challengeId` (outside the client scope), and an "Admin access" tab on the device page (module and key state,
active leases, "Start Technician Mode"). Design v2 adds `/jit/capabilities` (fleet view by route state), the routes and
surface table on the device tab, and on the request page the route, the approval's validity, the user's next step, the
promised closure, and for the native route the evidence by source and the credential exchange as separate lines
(released, signed in, started, credential closed, work ended, disposal). The approval dialog says what is approved. For
a native prompt it groups the evidence by source (gate review's rerun ruling). Every native dialog of a `displayed`
prompt opens with these three lines, each labeled by its source:

1. "Windows will start the program in the user's prompt as a temporary administrator."
2. "Windows shows, for the program it will start: {name}, {verified publisher, or 'no verified publisher'}."
3. "The program that asked for elevation supplied this location and command line: {line}. Windows may start a
   different file." When no location was read: "The prompt showed no location."

Then, by `class_reason`:

- `location_from_requester`: "Admin Access checked the file at that location: {hash, signature, blocklist, scan}. If
  Windows starts a different file, Admin Access finds out only after that file has started. It then ends it and
  raises an alert."
- `publisher_inconsistent`: "The file at that location is not the program Windows will start: its signature does not
  agree with the publisher Windows showed."
- Every other reason keeps its present sentence (security review round 2, N2). When the request carries no evidence
  (the broker opened no file): "Admin Access could not examine its file, so the blocklist and the scan did not run."
  with the reason. When it carries evidence, the dialog shows the file's checks (hash, signature, blocklist, scan)
  and the reason's sentence: for `command_line_incomplete` "The broker checked this file, but not all of its command
  line was read, so only what the prompt showed counts."; for `location_user_writable` "The broker checked this file,
  but the user can change it or a folder above it, so only what the prompt showed counts."; for `file_unreadable`
  "The broker checked a file at this path, but could not confirm that the path names the same file for the user, so
  Windows may start a different file."; for `path_not_shown` "The broker checked the file at the path the prompt
  showed, but this configuration is not certified to read the path, so only what the prompt showed counts."; for an
  installer package (`not_a_program`) "The broker checked this package. Windows Installer runs it in its own service;
  the options on its command line are not covered."

An `unidentified` prompt (only where `native_unidentified` is `technician`) shows line 1 and then "Nothing usable was
read from the prompt, so nothing identifies the program.", without the name, publisher, and location lines: nothing
read from such a prompt is used (H22). In place of the sentence on any prompt that shows this name, it shows: "Any
other Windows prompt on this device that Admin Access cannot read either, for this user in the same sign-in, can use
this approval until it expires: nothing was read from this prompt to tell them apart." (section 11.6).

With `class_reason` `details_not_read` (item 107) the name and publisher were read from a known layout, so the
prompt shows lines 1 and 2 and then "Admin Access could not open or read this prompt's details, so nothing identifies
the program.", without line 3. In place of the sentence on any prompt that shows this name, it shows: "Any other
Windows prompt on this device that shows this name and publisher, and whose details Admin Access does not read either,
for this user in the same sign-in, can use this approval until it expires." (section 11.6).

Every `unidentified` prompt, whatever its `class_reason`, then says what is unknown (item 107): "Admin Access does not
know what kind of prompt this is (it may elevate a COM object or run an installer), which file Windows will start, or
its command line. No blocklist or scan ran, and the program Windows starts cannot be compared with anything read from
this prompt." The server sends these sentences among the evaluation's `notices`.

Where the file's signature is trusted and its revocation is not `good`, the dialog shows beside the signature: "The
device could not confirm that the publisher's certificate is not revoked." (D28, N6.) Then: "Any prompt that shows
this name, publisher, location, and command line can use this approval until it expires."

The technician must acknowledge before approving in three cases, and the server enforces each (`decide` refuses an
approval without it): an `unidentified` prompt, whatever its `class_reason`, that nothing identifies the program,
that any other prompt that cannot be read either can use the approval until it expires, and what is unknown (the
sentences above; the second warns of a little more than the match in section 11.6 allows, which is the careful
side), and only a technician with `jit.security` may approve it (item 107; `approve_needs_security` is true for it); a
`displayed` prompt for which Windows showed
no verified publisher (`publisher_verified` false), "Windows shows no verified publisher, so the name is only a file
name. Nothing on this prompt proves which file Windows will start.", or whose publisher marker was not read
(`publisher_verified` null), "Admin Access could not read whether Windows showed a verified publisher, so the name is
only a file name. Nothing on this prompt proves which file Windows will start." (delegation item 88); and
`class_reason` `publisher_inconsistent`, "The location on this prompt does not name the program Windows will start."
Every other native approval needs no extra step.

When the server will issue the grant with `continuation: auto` (section 5), the dialog adds: "The user already chose
Yes, so the work starts as soon as you approve." The settings page says the same of `native_auto_continue`. When
someone adds `native_uac` to a rule's routes, the rule editor says: "Automatic rules do not approve prompts on this
route; each one goes to a technician."

## 9. What the product claims, and what it does not

Taken from the design and binding on UI text and docs: an approval is not evidence that a program is harmless; a
timer reaching zero is not proof that access was removed (only a `closed` lease with `verified: true` is); job objects
do not capture work delegated to services, scheduled tasks, WMI, or COM; a full administrator (technician login or
elevated application) can act outside the product; QR scanning is not proof of physical presence; revocation is not
perfect against code that already has administrator rights.

On the native route, also binding: approval releases a credential to Windows; it does not sandbox
anything and does not guarantee which program runs. The evidence is what Windows displayed plus what the broker could
verify from it, labeled by source. The location and command line on the prompt are supplied by the program that
asked for elevation. The product never says which file Windows will start: it says what Windows showed, what the
requesting program supplied, and what the broker found in the file at that location. A mismatch found after the
start is detection, not prevention. The work runs as a
temporary administrator, not as the user: anything saved in that account's profile is deleted afterward. The user's
session waits at the prompt while IT decides. Closing the credential does not end tokens or processes that already
exist; ending them is the lease's closure. Work handed to the Windows Installer service, services, or scheduled tasks
is outside the lease's closure and is reported so; when the account signs in and no process of it is seen, completion
is unknown (`no_process`), and the UI says so rather than "finished". The approval covers the program, not what it
opens: the working directory and any file named in its command line are the caller's choice and are not checked.
Where the observer opens the prompt's "Show more details", keyboard focus in the prompt moves to that link
(section 11.3). For the native route only, these lines replace design 12.3's rule
that no credential is returned to an elevation prompt (plan decision U19).

## 10. VirusTotal hash reputation (optional)

When an administrator enters a VirusTotal API key under Administration > Settings > VirusTotal, the server looks up
the SHA-256 of each requested artifact and shows the result as the evidence's `reputation` field. Without a key the
field is `not_configured` and nothing is sent anywhere. This is the only reputation source in this build (D7).

**What leaves the server.** Only the hex SHA-256, in `GET https://www.virustotal.com/api/v3/files/{sha256}` with the
key in the `x-apikey` header. Never a file, file name, path, signer, device, user, or customer name. The server never
uploads files to VirusTotal. The settings tab says plainly that a lookup tells VirusTotal someone has that file
(design 19).

**Key handling.** Stored with `app.SetSecret` (sealed), write-only: the API returns `has_api_key` and never the key,
and the key is never logged or put in an error text. Only administrators can view or change the settings.

**Lookups.** The digest is validated as 64 lowercase hex characters before any request. Requests time out after
10 seconds and read at most 1 MiB; only `data.attributes.last_analysis_stats` (`malicious`, `suspicious`, `harmless`,
`undetected`, `timeout`) and `last_analysis_date` are used. Results are cached per digest in the database: 24 hours for
a found file, 6 hours for `not_found`, 5 minutes after an error. A token bucket keeps within the configured quota
(public API defaults: 4 lookups per minute, 500 per day); a lookup that would exceed it is `unavailable` with reason
`rate_limited` and is retried by a background worker in order of request age. `401`/`403` mark the key invalid
(`unavailable`, reason `invalid_key`) and raise an administrator alert once; `429` backs off until the next minute.

**Result** (evidence field `reputation`, beside `scan` and `signature`, never merged into them):

```json
{ "source": "virustotal", "state": "not_configured | pending | found | not_found | unavailable",
  "reason": null, "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 62,
  "last_analysis_at": "...", "fetched_at": "...", "link": "https://www.virustotal.com/gui/file/<sha256>" }
```

`not_found` means VirusTotal has never seen the file. It is not "clean" and is shown as "Unknown to VirusTotal";
`found` with zero detections is shown as "No engines flagged it (n engines)", never as safe (design 6.3).

**How it affects decisions** (settings, defaults in brackets):

- `deny_at_malicious` [3]: at or above this many `malicious` verdicts the digest is a hard deny with reason
  `malware_detected` and user message "This program was flagged as malicious and cannot be run with administrator
  rights." Approvers cannot override it; only a `jit.security` exception for that exact digest (justification and
  expiry, design 8.5) can. The server adds the digest to `hard_denies` in every device's policy bundle, so automatic
  local rules (D13) stop matching it too, and refuses to issue grants for it.
- `review_at_malicious` [1] and `review_at_suspicious` [1]: below the deny threshold but at or above these, the
  request is never approved automatically: it goes to support approval with the flag `reputation_flagged`. A request
  already waiting for user confirmation moves there too, and technicians are notified of it.
- `revoke_on_detection` [true]: when a digest crosses the deny threshold while a lease is running it, the server
  revokes that lease with `urgent: true` and raises an alert.
- `pending` and `unavailable` never block on their own; they are shown as missing evidence and follow the guardrail
  `deny_on_scan_unavailable`-style setting `deny_on_reputation_unavailable` [false].

**When lookups happen:** on each new request (the decision waits at most 5 seconds for a result, then proceeds and
updates the evidence when the answer arrives), when a rule or catalog item naming a digest is saved or published (a
digest at the deny threshold cannot be published in an automatic rule), daily for digests in published automatic rules
and catalog items (within the quota), and on demand from the request page.

**API** (administrator unless noted):

| Method and path | Purpose |
| --- | --- |
| `GET /jit/virustotal` | `{enabled, has_api_key, tier: "public \| premium", per_minute, per_day, deny_at_malicious, review_at_malicious, review_at_suspicious, revoke_on_detection, deny_on_reputation_unavailable, usage: {today, minute, last_error, last_error_at, key_invalid}}` |
| `PUT /jit/virustotal` | The same fields plus `api_key` (replaces it) or `clear_api_key: true`; validation: thresholds 1-100, quotas positive |
| `POST /jit/virustotal/test` | Looks up a fixed test digest (the EICAR test file) and answers `{ok, message}`; counts against the quota |
| `GET /jit/reputation/{sha256}` [view] | The cached result |
| `POST /jit/requests/{id}/reputation/refresh` [approve] | Looks the request's digest up again now |

## 11. The native route

D27 summarizes this section; this is the whole contract. Plan sections S2.4 to S2.6 give the reasons and the lab
gates. Until the lab gates pass and the native work lands, nothing here runs: the provider is not built into the
module and the broker creates no elevation pipe.

### 11.1 Parts and boundaries

| Part | What it is | Boundary |
| --- | --- | --- |
| Elevation provider | `itkj_jit_elevprov.dll` with its own CLSID. Credential-dialog scenario (`CPUS_CREDUI`) only, and a tile ("Request access from IT") only when its own host is `%SystemRoot%\System32\consent.exe`. That in-process check decides presentation only and gives no authority | Does nothing until the user selects its tile. Section 3.4 lists its rules |
| Observer | `itkj-jit-broker.exe observe`, a separate short-lived process started by the broker as LocalSystem in the user's session, on the prompt's desktop | Reads the one window the provider reported, after checking that the window belongs to the verified process. Where the matrix certifies it, it may open the prompt's own "Show more details" once, at once after the tile's selection, after checking in the prompt itself that our tile is selected and has keyboard focus (section 11.3). It never types; the only focus change it causes is the one Windows makes when the link is opened. It operates no other control. Its output is untrusted text |
| Broker native module (`agent/crates/jit-broker/src/broker/native/`) | The elevation pipe, consumer verification, attempts, evidence, the request, the release, and sign-in correlation | Sends a credential on no pipe except to a verified `consent.exe` instance whose live attempt holds a verified grant |
| Lease, supervisor, boot sweep | As for managed launches, with lease kind `native`: no job object; work is found by the account's SID, never by parent (`broker/sidlease.rs`) and its LSA logon sessions (`sys/lsa.rs`) | Armed before the account is enabled |

Consumer checks. Each must hold, and a refusal names the first that does not: the image, read from the process handle,
is `%SystemRoot%\System32\consent.exe`; the token user is SYSTEM; the integrity level is system; the token's session
is the pipe client's session, the requester's, and not 0; the parent is the process of the Application Information
service (`Appinfo`), whose process ID is read at each check and never cached, and the parent is older than the client;
the image is signed "Microsoft Windows", and an image that cannot be read is a refusal; the pipe client's process,
found from the connection, is that process. Image path and parent are both required: the secure credential dialog
(`LogonUI.exe`) matches on everything else (gate review H9). Before release the process must still run with the same
process ID and creation time. A refusal is `consumer_unverified`, the tile offers nothing more, and it is reported as
an `event` (section 3.4).

Scope checks, for each prompt at `hello` and again at release: the prompt's session is the console session and not a
remote one, its user is not a member of Administrators, and the reported window is on the secure desktop. These are
the certified configuration's limits (section 11.8), enforced per prompt and not only when the device reports the
route. A prompt outside them gets `unavailable` (`unsupported_route`).

### 11.2 Sequence

1. A standard user starts something that needs elevation. Windows shows its prompt with the password option
   selected, as always. `consent.exe` loads the provider, which offers its tile and does nothing else.
2. The user opens "More choices" and selects "Request access from IT". The provider sends `hello`. The broker verifies
   the consumer and keeps its process handle; the attempt is `verified`, and the tile shows `checking`.
3. The broker starts the observer for that prompt, which reads it and, where the matrix certifies the opening and the
   program's location is not shown, opens "Show more details" once, at once after the selection, if the prompt itself
   shows our tile selected with keyboard focus on it (section 11.3). Where the prompt showed a file path, the broker
   opens that file itself, runs the managed launch's checks (SHA-256, signature, scan), and keeps a handle that denies
   writing and deleting until the first process is compared or the lease closes. The result is an evidence class
   (D28). The broker sends `native_attempt`.
4. The broker evaluates its signed policy. The tile shows one of: "Allowed by IT policy. The answer is coming."
   (`allowed`, `yes: none`, only where automatic rules apply to the route, D28; the broker sends the request at once),
   "Tell IT why you need this, then choose Yes to send." (`ask_reason`; where automatic continuation can apply,
   section 11.4, it adds "The work starts as soon as IT approves."), or "IT does not allow this here." (`denied`) with
   the reason and the alternative where there is one.
5. Technician path: Yes sends `submit`, and the broker sends `request` (route `native_uac`, the attempt, the
   observation, the evidence). The provider returns no credential, the prompt stays open, and the tile shows "Sent to
   IT. Waiting." (`sent`), following the broker's status from a worker thread. The server creates the request and
   notifies as today, telling technicians that a user is waiting at a prompt.
6. On approval the server sends `decision`. The broker sends `attempt` for the prompt, and the server answers with a
   `native_release` grant (section 5.2, step 3). The broker verifies the grant and holds it in its journal, creates
   the account disabled, journals that it owns it, confirms that the supervisor and the lease task are armed, and
   only then shows "Approved by <name>. Choose Yes to continue." (`approved`, `yes: release`), with the approver's
   name and the lease length taken from the verified grant. An automatic rule reaches this point without a
   technician.
7. The user chooses Yes, and the provider sends `release`. With automatic continuation (section 11.4) the provider
   sends it without a second Yes. The broker checks again (section 11.4), journals the release, enables the account,
   and sends the credential. The provider packs it (section 3.4), returns it to Windows, and answers `ack`. Windows
   does not tell the provider whether the sign-in worked.
8. Windows signs the account in and starts the original operation. The broker closes the credential as soon as it
   sees the account's logon session, watches for the first process, and for a program prompt whose file it held
   compares that process's image with that file (section 11.5).
9. The lease runs to its deadline plus the closure grace, or ends early once the account has had no process for
   `native_quiet_s`. Access closure follows D25; disposal follows separately.

### 11.3 Observer and evidence

The observer gets the prompt's window handle from the provider's `hello` and checks that the window belongs to the
verified consent process before it reads anything. It reads through UI Automation, by stable identifiers rather than
English text where the prompt offers them, and returns the program name, the publisher, whether Windows showed the
publisher as verified, the origin, the path, and the arguments, each null when the prompt did not show it. It reads
first without operating any control.

"Show more details" (plan decision U4, the maintainer's answer to Q1, with the guard of delegation item 18 and gate review
H21). In its first reading only, at once after the user selects our tile and never later, when the path is not shown,
the observer may open the prompt's own "Show more details" once per prompt and read again; `details_opened` records
that it did. It finds the element by automation ID (`ShowHideDetails`) and control type, never by its text, and
invokes it; it uses no other control pattern. Right before that one action it checks the prompt itself: our tile is
the chosen credential, and keyboard focus is on our tile's item of the credentials list (`CredentialsList`). Our tile
is chosen when its item reports itself selected (the user picked it under "More choices"), or when no item of the list
reports itself selected and our tile is the one the prompt shows in its main area, before "More choices". The second
form is a prompt that opens with our tile: Windows chose the tile, and the list marks nothing (the first readings on a
device, Windows 11 build 26300, domain-joined, broker 0.1.53: nine of nine readings within the 1.5 seconds, with
keyboard focus on our item). Another item marked selected, our item's selection unreadable, or focus anywhere but on
our item opens nothing. The
provider's last `selection` report must also say the tile is selected (section 3.4). The prompt can settle after the
observer starts: in the lab (broker 0.1.29) the one reading found our tile not selected on every prompt, so the
observer reads the guard again, from fresh readings and reads only, every 150 ms until it passes or 1.5 seconds after
the observer started. It then acts at most once, and reads our tile's item once more directly before the invoke. If the
guard never passes in that window, it does not open details, then or later on that prompt, and the prompt is
`unidentified` with `details_not_read` (item 107). Either way the broker's log says what became of the details for each
prompt: opened after how many readings and how long, or why not, with what the guard saw (states, positions, control
types and automation IDs, never a name or a text). It never
types; the only focus change it causes is the one Windows makes when the link is opened (focus moves to the link,
prototype P3, 20 of 20), and it does not restore focus, which would be a second action. Because it acts only at once
after the selection, the opening cannot serve to keep the prompt open (U8). It never opens details at release. That
one invoke is the only thing the product sends to the prompt: no pointer movement, click, key, touch, or focus call
reaches the prompt's desktop (gate review H28, section 3.4). The
opening stays off, so the observer only reads and a prompt that hides its path is `unidentified` with
`details_not_read` (item 107), until the matrix row records three certification conditions
(`docs/jit-capability-matrix.md`): a keyboard user can reach Yes,
No, and the password option from the link (rerun R6); a password typed while the observer opens details arrives
intact (10 of 10); and the prompt's close time measured with and without the opening. Rerun R6 met the first on the
prototype (gate review C4, keyboard part); the H21 guard and the other two stay open. On the lab row (VM 165, broker
0.1.29) the guard's checks failed on every prompt, and on the first device (broker 0.1.53) they failed because the list
marked no item selected, which the guard accepts from agent 0.1.54 as described above. No run of the product has
opened the details yet; whether the checks pass depends on what the user does in the prompt, which is why a prompt
whose details were not read is `unidentified` rather than `displayed` (item 107).

The observer's output is untrusted, and the broker examines it exactly as read (security review of WS4, F1). It takes
the details line apart strictly and, when the path parses, opens that path as read, never a cleaned copy. Cleaning
(removing direction marks and other characters that do not show, trimming, cutting at 512 characters, like text from a
file) applies only to the copies that are stored and shown; the server and UI show those as plain text, labeled as
shown by Windows. A reading that cleaning would change, or that holds any invisible character (control characters,
direction marks and overrides, zero-width and other format characters, the soft hyphen, fillers, variation selectors,
tags), is never `location_from_requester`: in the path it is `path_unparsed`, and the broker does not open that path;
in the
command line, or anywhere in the line after the path, it is `command_line_incomplete`; in the publisher it is
`publisher_inconsistent`. `arguments.exact` is the command line exactly as read, in the observation and in the
evidence (H24 binds it); `display` is the cleaned copy. Wherever `exact` is shown, a character that does not show
appears as its code point (for example `U+202E`), as the portal's plain-text display already does. One broker function
reads a prompt (`evidence::observed::read_native_prompt`): it splits, examines, and classifies, so no caller builds
`observation.path` or `observation.arguments` from a cleaned copy.

When the path parses strictly and is the same once cleaned, the broker opens that file itself, runs the managed
launch's checks on its own handle, and keeps the handle, denying writing and deleting, until it has compared the first
process with it or the lease closes, whichever comes first; an exchange that ends without a sign-in (`failed`,
`unused`, `dropped`) releases it at once. Whenever it opened the file, the request carries that file's evidence
(section 5.1), whatever the class, so hard denies, the blocklist, and the scan apply; the class and `class_reason`
decide only who may approve (security review round 2, N2). These steps are gate review H23, which after its rerun
ruling defines `location_from_requester` instead of `identified`. A prompt from which the broker read no details
line, for any reason (the opening not certified, the guard's checks failed, or the opening or the reading after it
failed), is `unidentified` with `details_not_read` before these steps, with no evidence and kind `unknown` (item 107).
Otherwise the prompt is `displayed` with the first reason that applies, or with `location_from_requester` when all of
these hold.

1. The configuration's matrix row certifies reading the path (observation level `path`), and the path was read the way
   the row certifies it (through "Show more details" only where the row certifies the opening). Otherwise
   `path_not_shown` (security review of WS4, F4): a details line was read, but the row does not certify using it.
2. The path was parsed strictly (a quoted first token, or a line that is one path; no heuristic) and is the same once
   cleaned. Otherwise `path_unparsed`.
3. The broker examined the file, and the same path, opened again while impersonating the user signed in to the
   prompt's session (attributes only, following no link), names the same file (volume serial number and file ID) as
   the broker's handle. The token is the session's user token (`WTSQueryUserToken`), with that token's logon ID.
   Otherwise `file_unreadable` (F5). Without that token this step fails (`file_unreadable`). The token of the process
   that asked for elevation is not available to the observer, so the step does not use it (delegation item 87,
   revising N1 of the verification of WS4's fixes and item 63). A user can open a second logon session of their own
   with other drive letters, but rerun R2's N1 case showed that the elevated launch resolves the path in the global
   namespace, and the check after the start, by handle and path (section 11.5), catches a file that differs.
4. The final path after links are resolved is in a place the requesting user cannot write, for the file and every
   folder above it (`location.protected` true and `owner_allowance` false). Otherwise `location_user_writable`.
5. The command line is complete (below). Otherwise `command_line_incomplete`.
6. The publisher is consistent: Windows showed a verified publisher (read from the prompt's structure, never from its
   English wording) that matches the signer the broker verified, or Windows showed no verified publisher and the
   broker found no valid signature (`unsigned`, `invalid`, or `untrusted_root`; a signature it could not check,
   `error`, is not consistent). Otherwise `publisher_inconsistent`. When the observer did not read the prompt's
   verified-publisher marker (`publisher_verified` null), the marker is not checked and never gives
   `publisher_inconsistent` on its own (delegation item 88). What can still be compared is: where the broker found a
   `trusted` signature with a common name and the prompt showed a publisher name, the two must be the same, so
   another name, or the prompt's word for "unknown", shown for a signed file is `publisher_inconsistent`; and a
   signature the broker could not judge (`error`) stays inconsistent. Without the marker, a file the broker finds
   unsigned while the prompt shows a publisher passes this step; the first-process comparison (section 11.5) is what
   catches a program that names such a file and starts another.

At release the broker compares only the fields read at approval (section 11.4).

The program name, publisher, and origin have no automation IDs; the observer finds them by position, as the text
blocks before the details link, and only among elements owned by the verified host process. If the number or shape
of those blocks is not a layout it knows, the prompt is `unidentified` (`layout_unknown`, gate review H22).

Prompt kinds (`observation.kind`, and `prompt_kind` in the manifest). All of these arrive as `consent.exe`, so the
consumer checks cannot tell them apart; the observer reads the kind only from the prompt's details line (a class ID,
an installer package, or a program's location). Where it read no details line, the kind is `unknown` and the prompt
is `unidentified` with `details_not_read` (item 107): it may be COM elevation or an installer, so neither the refusal
of `com_class` nor `not_a_program` can apply, and the technician's acknowledgment says so (section 8).

- `program`: an executable file. The only kind for which a later contract could allow automatic rules (D28).
- `installer_package`: a Windows Installer package. The name and path shown are the package's; its work runs in the
  Windows Installer service, outside the lease's closure. A technician at most, with `class_reason`
  `not_a_program`: its hash does not cover transforms or properties on the command line (gate review H25). The same
  holds when the file the broker opened is a Windows Installer package, whatever kind the prompt showed.
- `com_class`: COM elevation. The prompt shows a class ID (`observation.clsid`) and no program that receives the
  elevated object. Refused on the native route (`unsupported_route`), and no rule approves it (H25); the alternative
  is a technician session or a fixed task.
- `packaged_app`: a packaged app. A technician at most.
- `unknown`: anything the observer did not positively read as one of the kinds above, including every prompt whose
  details were not read. A prompt is `program` only on a positive reading, never by elimination (security review
  round 2, N10). A technician at most, as the class allows.

The command line (`observation.arguments`) has the shape of a file's arguments `{exact, display, redacted, truncated,
exact_length}`, or is null when the prompt showed none; null never equals an empty command line. A command line the
prompt shortened, or that the broker cut, redacted, or could not parse, gives `class_reason` `command_line_incomplete`,
so the prompt is never `location_from_requester`. Nothing has yet measured that UI Automation returns all of a long
command line, so until the matrix row certifies it (the reading equals the real command line at several lengths up to
Windows' maximum of 32,767 characters), a reading longer than 256 characters counts as cut (security review round 2,
N7). The length is that of the whole line as read, path and spaces included, measured before it is split (security
review of WS4, F3). That certification is a matrix row column, `long_command_lines`, which the capability report does
not carry: only the broker applies it, and the server keeps its own 256-character limit for automatic approval whatever
a device reports, so a row that certifies longer readings can only make the server stricter than the broker. Before any
row sets it, the report gains a field for it and the server lifts its limit only for a device that reports it.

What the observer can read on a configuration (`path`, `name_publisher`, `none`) is certified in the matrix (section
12); where it reads nothing, prompts are `unidentified`. Where it is certified for `name_publisher`, a prompt that
hides its details is `unidentified` with `details_not_read` (item 107), and a path the observer happens to read (for
example after the user opened the details themself) does not make a prompt `location_from_requester`
(`path_not_shown`), though a strictly parsed path is still opened for its evidence.
The contract has no other source of facts about a prompt; if the conditional workstream WS9 is built, it adds one here.
Until such a source exists, no native prompt is `identified`.

### 11.4 Release

At the user's Yes (`release`) the broker checks, in this order and immediately before the credential leaves it:

1. The host process is alive and is the process the attempt verified (process ID and creation time), and the
   connection is the attempt's.
2. The attempt is live and `ready`, and no newer provider instance replaced it (section 11.6). A `release` on an
   attempt that is not ready is refused and changes nothing.
3. The grant held for the attempt verifies (section 5), is a `native_release` grant naming this attempt, prompt, and
   consumer, and its `redeem_by` has not passed on either clock.
4. The evidence is unchanged: the observer reads the prompt again, without opening "Show more details", and every field
   it read at approval and reads again is the same. A field read at approval and not shown at release counts as
   unchanged, because the process is the same verified one and the broker still holds the file: after the opening,
   keyboard focus is on the details link, and Enter or Space collapses the details again (security review round 2, N8).
   Fields not read at approval are not compared. Whenever the broker opened the file at approval, that handle was never
   closed, so the file identity and SHA-256 it measured still stand for the manifest digest; the class is not weaker
   than the grant's `evidence.class`. The grant's `evidence.max_age_s` (120 seconds on the native route) is counted from
   this read (Fable C3), so it bounds only the seconds inside one release call. It is not a bound on how old the
   technician's view of the prompt may be: that is bounded by the prompt's life, the pending lifetime
   (`pending_lifetime_s`), `redeem_s`, and the grant's `redeem_by`, and this check compares everything again at release
   (Fable W5V2-N1). A `displayed` approval needs a reading at release: a read that fails, or no longer matches a known
   layout, is a change. An `unidentified` approval (only with `native_unidentified: technician`) had nothing usable read
   at approval, so it releases without a reading, as before C3 (delegation item 101). The exception is
   `details_not_read` (item 107): its name and publisher were read and are in the digest, so it needs a reading at
   release like a `displayed` approval, and a reading that now shows a details line is a change too.
5. The policy revision is current, no halt or route override applies, the session is active (not disconnected) with
   the same user, and the prompt is still in the certified scope (section 11.1).

Then, in one synced journal write, the exchange becomes `released` and the grant consumed. Only after that write does
the broker enable the account and send the credential in the answer to `release`. A failed check is answered
`ok: false` with the reason (`consumer_unverified`, `stale_attempt`, `expired_grant`, `evidence_changed`,
`changed_session`, `unsupported_route`). If the attempt still holds its grant, the prepared account is closed and the
grant is journaled void and reported (`grant_state` `void`); a grant already consumed or void is not touched. The
tile says why.

A halt, or a policy that halts, turns the native route off, or overrides it, withdraws every prepared native lease at
once, without waiting for a release: its account is closed and its grant journaled void and reported (`policy_denied`,
"The approval was withdrawn."; delegation item 79).

**Automatic continuation** (plan decision U2, the maintainer's answer to Q2; setting `native_auto_continue`, default `off`).
Built only where gate P1 measured it working, and offered only where the device reports `continuation: auto` for the
native route (section 12.1). The broker sets `auto_continue` in the tile's status only while all of these hold: the
phase is `approved`; the setting is `on`; the route reports `auto`; the held grant says `native.continuation: auto`
(section 5); this attempt's request was sent by the user's Yes (`submit`); and the provider has not reported the tile
left (`selection` `false`) since that Yes; and the wait budget (section 11.6) has not run out. The provider then asks
Windows to submit its tile, still selected, and sends `release` with `trigger: auto`; it does so only while its own
tile is selected. The broker refuses an automatic `release` that its last status did not offer (`ok: false`,
`stale_attempt`) without voiding the grant, and the tile goes on offering Yes. A request sent without the user's Yes
(`allowed`, or a fresh attempt on a redeemable decision, section 11.6) never continues automatically, and neither does
an attempt whose tile the user left after the Yes: there the user's own Yes on the "Approved" tile releases. Once
withheld, automatic continuation stays withheld for the rest of the attempt: a user who leaves our tile after the Yes
and comes back confirms with their own Yes, and the tile shows "Choose Yes to continue" and raises no event (gate
review H27). The broker decides, and the provider also latches: after leaving its tile following that Yes it never
raises the enumeration or sends `release` `auto` again on that instance (section 3.4), so the outcome never rests on
the order in which `selection` reports arrive (security review round 3, N12). Every check above applies as for a Yes.
The approved text says that the work starts without a second Yes.

A grant held without a Yes until its `redeem_by` passes is journaled void and reported. While the decision is
redeemable and the prompt is open, the broker then sends `attempt` again for the same prompt with the same
`attempt_id`, so that a fresh grant is held when the user chooses Yes; the server issues it only after it recorded the
first grant void (section 5.2). The prepared account stays disabled throughout.

The provider's `ack`:

- `returned`: Windows has the credential.
- `dropped`: the provider got the credential and did not return it (the prompt was closing). The broker honors it only
  while the exchange is still `released`. It closes the credential (a new random password, the account disabled) and
  confirms that both took effect and that, after the close, no logon session or process of the account exists and no
  logon session was skipped because the LSA could not describe it (it may be the account's; delegation item 93); only
  then does it journal the exchange `dropped` and the grant void, and report it (`credential_dropped`). This is the one
  case in which a consumed grant is reported void. Otherwise (the exchange has moved on, the close cannot be confirmed,
  a logon session was skipped, or the account signed in) the `dropped` changes nothing, the grant stays consumed, and
  the exchange is handled as a release without an `ack` (security review round 2, N3). While the decision is redeemable
  and the prompt is open, the broker may ask for another grant.
- No `ack` (the connection ended, or the provider stopped answering): the credential counts as released, and its
  outcome is found as section 11.5 says.

The `grant_state` of a native release is sent once its outcome is known, and only then, also in answer to a
`grant_query` (N5): `consumed` when the provider answered `returned`, when the account signed in, or when
`native_auth_s` ended; `void` only for a confirmed `dropped`. At startup the broker closes the credential of every
exchange journaled `released` and reports its grant `consumed`; a grant journaled held (account prepared, never
released) is journaled void, its account removed, and then reported.

One decision, one release (plan decision U7): a decision yields at most one credential that Windows accepted. A second
prompt is a second request on the same ticket; automatic rules answer each prompt by themselves.

### 11.5 After release

The credential exchange of a native lease (`lease.exchange`), each state journaled before the next: `prepared` (the
account exists, disabled, its ownership journaled, the supervisor and the lease task armed), `released` (journaled and
synced before the credential left the broker), `authenticated` (an LSA logon session for the account's SID appeared),
`started` (the account's first process was seen), `failed`, `unused`, `dropped`, and `unconfirmed`. Each carries its
time, the second it was journaled. The broker reports the lease at its prepare, at its release, at each change the
server shows while the lease runs (the sign-in, the credential's close, the first process, an exchange that ends, the
work running), and at its closure, so a live elevated lease shows as live on the server within seconds.

- `failed`: Windows rejected the credential. Either a new `hello` from the same host process after the release with no
  logon session for the account (`consent.exe` makes a new provider instance after rejecting a credential), or a 4625
  (failed sign-in) for the account whose caller process is the verified host, other than the logon type 11 with status
  `0xC000010B` that a good release also logs. A 4625 for the account from any other caller (a `runas` or a network
  sign-in with a wrong password; local users can see the account from `prepared` on) changes nothing and is reported as
  an event (category `native_foreign_sign_in_failure`, severity `warning`; security review round 2, N4). Which fields
  the 4625 carries is a lab check (section 12). A third signal touches nothing: the released instance says `bye` or its
  connection ends, and 5 seconds later the host process still lives and no logon session for the account has appeared; a
  good release ends the prompt, while a rejected one keeps it open for another try (security review round 3, N16;
  provisional until matrix check 5). The credential is closed at once (`sign_in_failed`; its warning says "Windows
  rejected the released credential."). A logon session for the account seen after `failed` wins: the exchange becomes
  `authenticated`, the lease's closure runs as after any sign-in, and an event records the contradiction (category
  `native_sign_in_after_failure`, severity `warning`). The type 11 `0xC000010B` 4625 appeared on every good release in
  prototype P6; it is normal and raises nothing (no typed-password control was measured yet, rerun R3). The logon
  session decides: security-log events can tell sooner but are never the only signal, because audit policy can turn them
  off (gate review H15).
- `unused`: no sign-in within `native_auth_s` and no sign that Windows took the credential (`credential_unused`; its
  warning says "The released credential was not used to sign in."), in a round that described every logon session: a
  session the LSA could not describe never lets the broker conclude the account is unused (delegation item 93).
- `dropped`: the provider did not return the credential to Windows (section 11.4, `credential_dropped`).
- `unconfirmed`: the provider returned it, the host process then ended without a new provider instance, and no logon
  session was seen within `native_auth_s`, or the round at `native_auth_s` skipped a logon session the LSA could not
  describe (`sign_in_unobserved`; its warning says "The released credential may have been used to sign in, but no
  sign-in was seen."; delegation item 93). Windows most likely used it, so the decision is spent and the lease's closure
  runs as after a sign-in.

The credential is closed (`credential_closed_at`: a new random password, the account disabled) at the earliest of the
account's sign-in (its logon session appears), its first process, and the end of `native_auth_s`. Closing at sign-in
left the started work running in every prototype run (P6, 64 of 64). Closing the credential ends no token or process
that already exists.

For a program prompt whose file the broker held (any class, section 11.3), the first process's image is compared with
that file, by path and file identity (volume serial number and file ID; the handle held since approval stands for the
hash) (`workload.first_process.matches`, gate review H26; security review round 3, N13). The comparison is exact: the
opened image's normalized final path must equal the held file's, case included, and the name the kernel recorded when
the process started must equal one of the two names the hold had, its final path or the path it was opened by (8.3 short
names kept), so a renamed folder with the approved file linked back in, or a junction in its place, is a mismatch
(delegation item 89). The account's first process is the first process created by a thread acting as the account, and
running as it: a process is tied to the account by the SID its start notice names, which is the creating thread's
effective token (delegation item 99), never by parent, since Windows makes the elevated program a child of the original
caller (H20). The broker watches process creation for the account rather than sweeping, so a program that ends within
milliseconds is still seen (H26). A stated limit (delegation item 100): a process running as the account that SYSTEM
starts with the account's primary token and no impersonation is named SYSTEM in its notice, so it is never tied to the
account and never opened. Starting one needs the account's password or token, which a standard user never gets. The
native route needs that watch to be live: without a live process-creation watch, `prepare` and `release` refuse with
`unsupported_route` (delegation item 83). If a canary's thread cannot stop impersonating LocalService, the watch stops
for the rest of the broker's run, so the route refuses until the broker service restarts, and the broker sends an
`event` of category `native_process_watch_stopped`, severity `error`, which raises a major alert
(`jit:event:native_process_watch_stopped`; WS5b, W5V1-N2). The watch counts as live only while it renews its proof
before a deadline, at most 30 seconds ahead. A canary's notice renews it only when it arrives within 4 seconds of the
canary's creation, and for 8 seconds. That is a security trade: an account's first process may run up to 4 seconds
before its notice is judged, and a watch that stops delivering is seen within 8 seconds. The proof is a canary: every 2
seconds, and once for each release, the broker starts its own program as LocalService, suspended, and ends it at once.
Windows opens that program as LocalService, so its file gives LocalService read and execute (section 2's table); where
it does not, no canary can be created, the watch never counts as live, and the broker's log says so once a minute.
Only the canary's notice, tied to it by process ID and creation time and naming LocalService (`S-1-5-19`), renews the
deadline; a notice that names anyone else clears the watch. A release's canary goes out at once, even while another is
awaited, and the release waits only for it; the other stays awaited and judged (coordinator decision 86). Every canary
the broker creates is either judged or, not seen within 10 seconds, closes the watch's query, which clears the watch.
Each canary's process is held until the creation-notice window below has passed, so its ID is not reused. The broker
creates the canary while impersonating LocalService, as AppInfo creates an elevated process while impersonating the
account, because a notice's `Sid` is the creating thread's effective token (delegation item 99). A creation notice names
a process only if that process was created at most 100 ms after the notice's `TIME_CREATED` and at most 10 seconds
before it (starting values until the lab sets them): a process created outside that window, or a notice time of 0, means
the noticed process is gone and its ID reused (delegation item 91). A lease released in one life of the watch (an epoch,
ended by every lapse or stop and by a broker start) is never judged by a notice from a later one. A change of the
device's wall clock never yields a match (delegation item 94). The broker reads the wall clock against the interrupt
clock, which cannot be set, at every watcher round and creation notice. Each reading reads the interrupt clock on both
sides of the wall clock, and one whose two interrupt-clock reads do not agree judges nothing. A move of more than 50 ms
plus 2 % of the time between two readings is a change, measured against the reading before and against one at least 1
second old, so a change made in small steps is seen too (delegation item 97). Within `CLOCK_WINDOW` (120 seconds) of a
change, the times cannot be trusted: notices judged more than the window apart are ordered by when the broker judged
them, and a notice within the window of the recorded judgment is ambiguous (a mismatch or an unseen first process reads
untold, a match leaves the record as it is); a process is tied to its notice by time first, as always, and a tie that
holds is taken as it stands; only when the tie fails is the process opened again without the time check, and only to
recognize the held file, not renamed, which is untold, while anything else stays gone (delegation item 96); and after a
change since the release, a match stands only while no other process of the account runs. An untold first process is
recorded with `matches` null and `clock_changed: true`, replaces any record but a mismatch, and raises
`native_first_process_unseen` with `clock_changed: true` in its details. A mismatch stays final. For a lease with a held
file, a lapse of the watch after the release, before any first process is on record, closes the lease at the watcher's
next round: the workload is `terminated` with `enforcement_unavailable`, the account's processes are ended, and
`native_first_process_unseen` is raised when the account signed in or that could not be ruled out (delegation items 80
and 90). A gap closure right after the release counts toward item 86's escalation like an unseen first process (a major
alert; a second within 7 days holds the route), because a standard user may be able to make the watch lapse and so turn
a would-be mismatch into a gap closure (delegation item 86, Y4). A lease with no held file compares nothing, so a lapse
does not close it. The broker opens an image only on a local disk volume: `prepare` refuses a held file elsewhere (a
network share, for example) with `unsupported_route` ("The program is not on a local disk."), since it could never
match, and a first process whose image is elsewhere is a mismatch, never opened (WS3, Fable W3V2-L1). `prepare` also
refuses a `program` prompt whose file was measured through the hold but which arrives without the held file
(`unsupported_route`), and one whose held file's path cannot be read (`enforcement_unavailable`, "The program's location
could not be read."), so the comparison is never skipped unseen (delegation items 90 and 92).

The broker identifies the first process's image from a handle to the process, also after the process ended, and checks
its creation time so that a reused process ID is never taken for it; a short (8.3) form of the held path matches through
the opened file's final path. A first process that ended before the broker could open it, while nothing of the account
still runs, leaves `matches` null; it is never guessed, and it raises a warning event (category
`native_first_process_unseen`) instead of silence (N11). If something of the account still runs, or the creation notice
names an image that is not the held file, it is a mismatch: something ran that nobody can vouch for. So is a first
process whose image cannot be identified. On the native route the process-start notice names only the image's file name,
which cannot be opened, so no image name is compared from the notice: a first process gone before it is opened, with
nothing of the account running, is always `native_first_process_unseen`, and item 86 escalates repeats (delegation item
92). That is a stated limit: when a first process is gone before it is held, nothing of the account runs, and the notice
names another image, the result is unseen, not a mismatch. It is acceptable for release only if the lab shows honest
programs gone before the hold in fewer than 1 in 1,000 program elevations; above that, the route needs a better source,
such as a real-time kernel process trace. The warning for such a process carries the notice's process name in its
details (`process_name`), for the technician only: it is never compared and decides nothing. A first process that
matches is still a mismatch while a process of the account created before it is running: the oldest such process is
recorded as the first, and a process list that cannot be read is a mismatch too (delegation item 90). A process that
ended before it could be opened is not counted (delegation item 91). At lease close the broker also raises
`native_first_process_unseen` (warning, once per lease) for a program prompt whose file it held, when no process of the
account was ever seen and the account's sign-in was seen or could not be ruled out (a lease a watch gap closed, with no
sign-in on record, in a round that could not read the account's sessions or saw a session or process of the account: a
round rules out a sign-in only when it read them, described every logon session, and found nothing of the account, and
never after the provider answered `returned`, delegation items 80 and 93); the workload stays `no_process`, or is
`terminated` when a watch gap closed the lease (delegation items 80 and 90). The warning's details say which: `sign_in`
is `seen` or `not_ruled_out`. The broker journals a sign-in it could not rule out before it closes the lease, so the
warning is raised after a restart too. Its text says which: "The administrator account signed in, but the broker saw no
program run with it, so what ran was not checked." when the sign-in was seen, and "The administrator account may have
signed in, and the broker did not check any program that ran with it." when it was not ruled out. For a first process
gone before it was checked the text is "A program ran as administrator without being checked: it ended before the broker
could look at it.", and for one the broker could not judge because the device's clock changed "A program ran as
administrator without being checked: the device's clock changed as it started, so the broker could not be sure which
program ran first." (delegation item 94). Each of these warnings is owed until the broker has stored it and marked it
raised, under one lock: a broker that stops in between, or after recording a first process it never checked, raises it
at the lease's close or its next start, so a stop does not lose it (WS3's decision 73); a mark that cannot be journaled
may let it arrive twice, and the server counts each lease once. It never raises it for an installer package, a COM
class, or any other prompt kind, where `no_process` is normal. The server raises a major alert
(`jit:native-unseen:<device>`) for each `native_first_process_unseen` on a program prompt, and a second one on the same
device within 7 days holds the device's native route (reason `first_process_unseen_repeated`) and raises the critical
alert `jit:native-unseen-repeated:<device>`; the hold is cleared like any hold (delegation item 86). The server counts
each lease once, and counts a warning it cannot place (a lease it does not know, or a prompt of kind `unknown`) as one
on a program prompt.

A mismatch is acted on at once, with no grace period (gate review's rerun ruling). On the creation notice the broker
confirms the credential is closed, ends every process running as the account's SID and repeats until a pass finds none,
ends the lease, and raises the critical alert (`native_mismatch`); it does not wait for `native_quiet_s` or the
deadline. It stops after at most 20 passes (delegation item 78). If a process survives them, the closure's
`processes_ended` check fails and the lease is `closure_unverified`; the mismatch alert and the native route hold stand
as before. The lease's workload is `terminated` with `reason_code: native_mismatch`, so the lease never reads as a clean
close, and the lease and the alert say: "A different program ran as administrator on this device before it was ended.
Check the device." The alert carries the path and hash of what ran: `workload.first_process` is `{pid, image,
created_at, matches, sha256?}`, where `sha256` is the SHA-256 of the image that ran and `created_at` is the process's
own creation time where the broker read it from the process, else the creation notice's time, which lags the creation by
up to about a second (WS3's decision 67). The broker reports it on every mismatch whose image it can read; when the
image cannot be read it is absent, and the server accepts the report and shows the hash as not reported. The decision is
spent: no later prompt can use that approval. The server then holds the device's native route: it refuses native
requests from that device (`native_route_held`), issues no `native_release` grant to it, refuses to approve its native
requests already waiting, and refuses to renew any native lease on it (`409 native_route_held`; delegation item 85),
until a technician with `jit.security` clears the hold with a note, which is audited (`POST
/jit/devices/{id}/native-hold/clear`; decided by the coordinating session, delegation item 68). This is detection, not
prevention: a prepared program needs only milliseconds as administrator to add an account, install a service, or
schedule a task, and ending its processes undoes none of that. Where the broker held no file (no path read, the file not
opened, or not a program prompt), `matches` is null and nothing is raised, because a name alone proves nothing.

The workload (`lease.workload`) is `not_started`, `running`, `ended` (no process for `native_quiet_s`, so the lease
ends early), `no_process` (the account signed in and no process of it was seen: completion is unknown, which is
normal for Windows Installer, whose work runs in its service, and for programs that end within milliseconds; the UI
never calls it finished), or `terminated` (the broker or a restart ended it: deadline, revocation, mismatch, halt).
Every closure records the end of work still on record as `running`, once `processes_ended` passes. This applies
whoever closes: the broker, the next broker after a restart, the supervisor, or the sweep. The end is `ended` only
when the lease's first closure pass found nothing left to end and the machine did not restart (the work finished on
its own just before). Otherwise it is `terminated`: this pass ended a process or session of the account, an earlier
pass did (a retry after a pass whose `processes_ended` failed, or a closure an earlier broker began), or the restart
did. `workload.reason_code`
(optional, absent unless set) is a section 7.3 reason code that says why the workload reached its state, for example
`native_mismatch` with `terminated`. `untracked` lists processes under the account that the broker could not tie to
the first one. Work handed to the Windows Installer service, services the
program installs, and tasks it schedules runs as other identities; `details` reports it as outside the closure, never
as closed.

Renewal (a `renewal` grant, section 5): a native lease can be renewed under the same rules as a managed launch (who
may renew, the cumulative maximum, current policy, presence). A renewal extends only the deadline of the work already
running. It never re-enables the account, sets or releases a credential, or needs a prompt, and it is refused once the
lease is closing or its workload has ended.

Closure: at the deadline or the early end, the broker ends the account's processes by SID (their logon sessions end
with them, checked through LSA), disables the account, removes it from Administrators, and reports the access checks
of D25, `credential_closed` included. After a broker crash or a restart, startup closes every native lease that is
still open, disabling its account first.

Windows can hold the release's own logon session after everything in it ended: in the lab it kept the interactive
logon, with the account's loaded profile, until the next restart. `sessions_logged_off` then passes, with a detail
that names each such session (logon ID, type, start), only when every one of these holds in the same closure pass:
the account is gone (its SID no longer resolves, it is not in Administrators, and `credential_closed` passed); no
process runs as it, read again after the LSA read by `processes_ended`'s rule; every session left is interactive
(type 2) and started no earlier than the release and no later than the earlier of the credential's close and the
release plus `native_auth_s` (journaled with the release; either alone when only one is known), each with 5 seconds'
tolerance for the clocks' whole seconds; and the LSA described every session left. A read with a session the LSA
could not describe is judged as delegation items 98 and 104 have it, not left to the next retry: the pass is never
given while such a session is still listed undescribed at the next read (decision 82), or, first skipped at the last
read, is the account's or still unread when asked about alone (decision 85). One that is gone or another user's when
asked alone does not stop the pass: every native release leaves a held session, and a session that ends just as it is
listed must not turn an honest closure into `closure_unverified`. Any other session still fails the check: another
logon type, one from before the release, one that started after the close (it needs a password someone else set),
one with a process, or one of an account that still exists. More than one such session passes the same way, logged
as a warning. Delegation item 106 records this decision. This is safe because
nothing runs in the session, its credentials are dead with the deleted account, and only a holder with
`SeAssignPrimaryTokenPrivilege` or `SeImpersonatePrivilege` could use its token.

### 11.6 Prompts that close, late approvals, and fresh attempts

- A prompt that closes (the user chose No, Windows ended it, the provider said `bye`) ends its attempt: `canceled`
  with `prompt_closed`. A late approval can never reach an abandoned or replacement provider instance.
- The decision stays redeemable until `redeem_until`. The per-session UI gets `native_retry` ("Approved. Start the
  program again, choose More choices, then Request access from IT."), and the request's `next_action` is
  `restart_program`. The notice goes once per decision while no prompt is on it, and once more each time a prompt
  that used it closes without a release. While the broker is halted or offline it waits, and goes out once neither
  holds (a prompt started on it would be refused). Local IDs the server joined to one request count as one request:
  one notice, one entry in the list.
- A fresh attempt may use the decision once, after fresh checks: the same session and user (SID and logon ID), the
  consumer verified again, and the same manifest digest (D24). That means the same evidence class and prompt kind, the
  same name and publisher, the same path and command line whenever the prompt showed them, and the same SHA-256
  whenever the broker measured the file. A `displayed` approval can therefore be used by any prompt that shows the
  same name, publisher, path, and command line (and, where the broker measured the file, has the same SHA-256) until
  `redeem_until`, and the approver is told so (section 8). When a native request is `unidentified` (only with
  `native_unidentified: technician`), nothing that names the program is in its digest: no name, publisher, path,
  origin, or arguments were read. Its approval can therefore be used by any other prompt on the device, for the same
  user and sign-in, that is unreadable in the same way, until `redeem_until`; the approver is told so and
  acknowledges it (section 8). The exception is `details_not_read` (item 107): its digest holds the name and
  publisher the prompt showed, with kind `unknown` and no path or command line, so its approval can be used by any
  prompt that shows the same name and publisher and whose details were not read either, for the same user and
  sign-in, until `redeem_until`. The broker matches the new prompt to the request by that digest, and by the class
  reason and the publisher marker the server joins requests on, and sends `attempt` naming the decision. It never
  matches a decision without `redeem_until`, or one a prompt is already on.
- The broker watches the host by its process handle. A session that disconnects, or whose user changes, ends the
  attempt `canceled` (`changed_session`), and Windows closes the prompt itself (gate review H12).
- `consent.exe` creates a new provider instance after a failed sign-in. Its `hello` supersedes the older attempt of
  the same host process: that attempt ends `stale`, a grant it holds is journaled void once its prepared account is
  closed, and its connection is refused from then on. The new instance is a new attempt: a release belongs to a
  provider instance, not to the process. After a release, a new instance with no sign-in seen also makes the
  exchange `failed` (section 11.5).
- Wait budget (plan decision U8, changed after the prototype's gate review): after `native_wait_s` without a decision,
  counted by the broker on a monotonic clock from the tile's request (the `submit` that sent it; under `allowed`, the
  `hello`), the tile says the request is still with IT and that the user may choose No without losing it
  (`still_waiting`, `native_wait_expired`), and the request stays open. The broker uses the smaller of `native_wait_s`
  and its matrix row's prompt limit, so the notice comes while the prompt is still open: Windows closes the prompt a
  fixed time (about 122 seconds on the configuration the prototype measured, P1t) after it opens or after the last
  input in it, pointer movement included, and so never earlier than that after the Yes that sent the request. Each
  row records that limit (`prompt_limit_s`), and the broker reads it from its own compiled-in row (122 seconds where
  no certified row applies). It is not in the capability report, and the server needs none: its bound on
  `native_wait_s` is fixed (at most 105 seconds, gate review C3), under every limit measured so far. A row whose limit
  is 105 seconds or less must also record a wait bound under it, and the broker then uses that bound instead. The
  budget is advice to the user and the technician, never a safety control: release still needs the live host, and no
  rule depends on the budget or on Windows' limit (gate review H13). Reruns R3 to R5 and R7 met gate condition C3: the
  limit is Windows' own, a keyboard Yes restarts its count like a click, and approvals at 110 and 118 seconds still
  continued. The module never closes the prompt and never sends input to keep it open (H28).

### 11.7 Policy

- Rules that can approve opt in: only such a rule that lists `native_uac` in `routes` covers the route. `deny` and
  `security_review` rules of kind `app` cover it whatever they list (D29).
- The evidence class, `class_reason`, and the prompt kind decide who may approve (D28). Automatic rules do not apply
  to the route (gate review C1 and its rerun ruling): a rule that would approve a native prompt is downgraded to a
  technician, and the trace says why (`native_auto_rules_off`). A `displayed` prompt goes to a technician, or is
  denied (`program_unexamined`) where `native_displayed` is `deny` and its `class_reason` is not
  `location_from_requester`. `unidentified` is denied unless `native_unidentified` is `technician`, and only a
  technician with `jit.security` may approve it (item 107). `com_class` is refused. A device whose native route is
  held after a `native_mismatch` gets no native approval (section 11.5).
- Hard denies, the blocklist, and the scan apply to every native request that carries evidence, whatever its class,
  as they apply to files; a match denies the prompt (security review round 2, N2). Where the broker opened no file
  they cannot run; the technician is told so, and that the approval covers any prompt showing the same name,
  publisher, path, and command line until it expires (section 8).
- Halts, guardrails, and the blocklist apply as on every route.
- The RMM policy `jit.native_uac` (default off) installs and registers the provider (`docs/agent-protocol.md`
  section 14.5); `route_overrides` in the bundle turn the route off by Windows build without a new module; the server
  refuses the route where the device does not report it certified.
- Settings: `native_wait_s`, `native_auth_s`, `native_quiet_s`, `native_unidentified`, `native_displayed`,
  `native_auto_continue`, `native_other_providers`, and `attempt_grant_s` (section 7.2). Reason codes: section 7.3.

### 11.8 Where it is offered

Windows 11 21H2, 22H2, 23H2, 24H2, 25H2, and 26H2, and Windows 10 21H2 and 22H2, on workgroup, domain-joined, and
hybrid-joined PCs, for a standard user's prompt on the secure desktop in the console session. **None of these is
acceptance tested yet** (matrix section 1): the device reports `acceptance_tested` `false`, and the portal shows "Not
acceptance tested yet" beside the route. The temporary administrator is a local account on every one of them, so
nothing is created in or asked of the domain. If the observer does not recognize the prompt on a release, the prompt is
`unidentified`, which `native_unidentified` denies by default; it is never approved as something it is not.

Unsupported, with the provider not registered: standard-user requests denied by policy, UAC off, prompts not on the
secure desktop, an administrator's own prompt under Administrator protection, other Windows releases, Windows Server,
devices joined only to Entra ID, remote desktop sessions, interactive sign-in limited to smart cards, and local
accounts denied local sign-in. The broker also enforces the scope on each prompt
(section 11.1): a remote session, a user who is a member of Administrators, or a prompt off the secure desktop gets
`unavailable` (`unsupported_route`), whatever the device reports.

**Other products' credential providers.** By default one turns the route off for the whole device, even one that shows
no tile: its DLL still loads into the prompt beside the released password. Remote-support tools often install one, also
when that feature is not in use. The setting `native_other_providers` allows the route beside them, for a client or for
all clients (the maintainer's decision of 2026-12-30). What that accepts: such a DLL already runs as SYSTEM in every
elevation prompt, and could read a released credential, which belongs to a temporary account that ends with the admin
session. With the setting on, every other provider must still pass two checks, because a DLL that a standard user could
replace would hand that user the credential:

- its signature is `trusted`, checked as for any program (D28);
- only administrators, SYSTEM, and TrustedInstaller can change the file or any folder above it.

One that fails, or whose file is missing or unreadable, keeps the route off (`credential_providers_unverified`); the
broker's log names it and says why. A revoked certificate fails the first check, but only once the device has the
revocation in its cache, as the broker never asks over the network: the same add-on can pass on one device and fail on
another, and can start to fail later. A provider whose `Disabled` value is 1 does not count, as Windows does not load
it. From broker 0.1.53 neither does one for which Windows has nothing to load: no DLL, handler, `TreatAs`, or app
package is registered for its class, as with providers that Windows itself no longer has. It counts again once one is
registered.

A credential provider filter always keeps the route off (`credential_provider_filters`), because it can hide the
password option or change what other providers send. The broker checks every 60 seconds, for every attempt, and again
for every release, so an add-on that was added or replaced meanwhile counts at once.

The elevation provider is registered by the module's installer, which has no policy, so the running broker leaves it
two values beside the install state (`HKLM\SOFTWARE\ITKJ\JIT`, writable by administrators only): `NativeOtherProviders`,
the setting as last received, and `NativeUacReady`, 1 while the route could be used if the provider were registered.
The agent runs a repair when `NativeUacReady` is 1 and the provider is not registered (`docs/agent-protocol.md` section
14.5). The installer runs every check itself, so neither value registers anything on its own.

**TODO: per-prompt check.** Let a technician approve a provider for a client, matched by CLSID, Authenticode signer,
and a path only administrators can write. The broker re-checks the match at every release and refuses a release only
when a provider that is not approved shows a tile on that prompt. Filters stay refused. This needs a contract change,
a client setting gated on admin access security, and a lab pass on a device with a remote-support tool installed.

The route accepts five limits, which the UI and the docs state rather than hide (plan S2.1): one extra click under
"More choices", always; the user's session waits at the prompt while IT decides; the work runs as a temporary
administrator, not as the user; the evidence is what Windows displayed plus what the broker could verify from it; and,
where the observer opens "Show more details", keyboard focus in the prompt moves to that link, the one focus change
Windows makes when the link is opened (flagged for the maintainer, delegation item 18). The route runs without automatic
rules: every prompt goes to a technician (delegation items 27 and 65).

### 11.9 Fallback: the credential-free hand-off

**Fallback only.** This variant replaces sections 11.2 to 11.6 if the lab gates fail (plan S2.6), and the matrix
then reports `native_uac` as `handoff`. Nothing in it returns a credential: the broker answers `release` with an
error and has no code path that sends one on the elevation pipe.

- The tile says "Choose No to close this prompt. Admin Access will open on your desktop." (`handoff`). The module
  does not close the prompt (D5).
- The attempt (`observed`, then `verified`) records the session, the session's user, the host facts, and the time. It
  expires after 60 seconds or when `consent.exe` exits, whichever comes first, and authorizes nothing.
- When `consent.exe` exits, the broker sends the per-session UI a `native_handoff` event naming the attempt
  (`attempt_id`) and the UI opens the request form. The user names the program (or picks a catalog item), and
  `request_app` carries `handoff_attempt`. From there it is a managed launch: the broker opens and checks the file,
  the technician reviews that evidence, and the user chooses Run now.
- The broker rate-limits attempts per session. A hand-off creates no request and no notification until the user
  files one.

## 12. Capability matrix

D26 is the rule. `docs/jit-capability-matrix.md` holds the certification table and the lab evidence behind each row.

### 12.1 The report

`register.capabilities` (sample `up-register.json`):

- `v` (2) and `matrix_rev`, the certification table revision the broker matched against.
- `os` `{build, feature_release, product_type, arch}`.
- `security` `{admin_protection, uac {enabled, user_prompt, secure_desktop, enumerate_admins}, app_control, applocker,
  credential_guard, lsa_protection, hvci, join, credential_providers {third_party, unverified, filters}, logon_rights
  {temp_account_interactive, smartcard_required}}`. `user_prompt` is `credential`, `credential_secure`, `deny`, or
  `unknown`; `app_control` and `applocker` are `off`, `audit`, `enforced`, or `unknown`; `join` is `workgroup`,
  `domain`, `entra`, `hybrid`, or `unknown`; `unverified` counts the `third_party` providers that fail a check of
  section 11.8 (absent from brokers before 0.1.52); `temp_account_interactive` is `allowed`, `denied`, or `unknown`; a
  null boolean means the broker could not tell.
- `providers` `{scan {engine, on_demand}, enforcement {profile, rev, strict}}`.
- `routes`: one entry for each of the four routes, `{state, adapter_rev, reason, identity, observation, continuation,
  auto_rules, acceptance_tested}`. `acceptance_tested` is set for the native route only, where it is `certified`:
  `false` until the lab passed on that Windows release. Null or absent is not "tested". `state` is `certified`,
  `handoff` (native route only, the fallback), `unsupported`, or `off`. `observation` (`path`, `name_publisher`, `none`)
  and `continuation` (`user_yes`, or `auto` where gate P1 measured automatic continuation working on the configuration;
  `auto` also allows `user_yes`) are set for the native route only. `observation` is `path` only where the observer
  reads the program's location; where that takes "Show more details", only where the matrix row turns that opening on
  (section 11.3; matrix section 2). `auto_rules` (native route only; not the bundle's `auto_rules[]` list of section 6)
  is `off`. The server reads any other value as `off` (D28), as it reads an unknown, null, or absent value (N14).
- `surfaces[]` (section 12.2), `is_vm`, and `offline`.

The report goes with the broker's `register` at every start. From broker 0.1.53 the broker also compares it every 60
seconds, while it is connected, with the last one it sent, and sends `register` again when it differs, at most 8 times
an hour for this reason. Earlier brokers send a changed report only at their next start, so on them a setting that
allows a route takes effect on the device while the server still refuses the route. A broker whose key is retired or
revoked, or that asked to retire it, does not send one: a `register` returns a retired record to `approved`.

Two native row columns stay off the report: `prompt_limit_s` (section 11.6), which only the broker uses, and
`long_command_lines` (section 11.3), for which the report gains a field before any row sets it.

Route `reason`, set whenever `state` is not `certified`: `not_installed` (a module file the route needs is missing, or
the elevation provider is not registered, as while the RMM policy has the native route off), `os_build` (the Windows
build or feature release is not certified), `product_type` (server or domain controller), `admin_protection`, `join`
(joined only to Entra ID, or the broker could not tell), `uac_setting` (UAC off, requests denied, or prompts not on the
secure desktop), `credential_providers` (other providers present and `native_other_providers` off),
`credential_providers_unverified` (one of them fails a check of section 11.8), `credential_provider_filters` (a filter
is present), `logon_rights` (temporary accounts cannot sign in locally, or smart cards are required), `enforcement` (the
enforcement the route needs is unavailable), `policy` (`off`: the RMM policy turns the route off), `override` (`off`: a
`route_overrides` entry), and `handoff` (the fallback is built instead).

### 12.2 Surfaces

Each row says how one way of asking for administrator rights is handled on the device: `surface`, `route` (or null),
`detected` (`explicit`: the user asked through the module; `prompt_only`: a Windows prompt was seen; `no`),
`evidence` (`file`: the broker opened and checked the file; `observed`: what the prompt showed; `none`),
`exact_binding`, `broker_launch`, `native_continuation`, `execution_prevention`, `closure_verified`, and
`alternative` (what the user is offered where the surface is unsupported: a route name, `fixed_task` meaning a catalog
task, or `technician`). `exact_binding` and `execution_prevention` are false for every native surface. Surface names
and the initial rows are in `docs/jit-capability-matrix.md`.

### 12.3 What the server does with it

It stores the report (`jit_brokers.capabilities`, with a history of changes), shows the routes and the surface table
on the device tab and in `GET /jit/capabilities`, refuses work whose route or enforcement the device does not report
as certified, and raises an alert when a route stops being certified on a device that rules rely on. Grants carry the
`adapter_rev` and `enforcement_rev` the device reported, and the broker refuses a grant for a route it does not report
as `certified`.

### 12.4 Samples

The JSON samples in `docs/jit-samples/` (indexed in its `README.md`) are part of this contract. Every body has one, the
broker's tests (`agent/crates/jit-broker/src/wire.rs`) and the server's (`server/internal/jit/wire/wire_test.go`) read
the same files, and a change to a body changes its sample in the same commit.
