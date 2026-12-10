# JIT admin: review of design v2 and plan for the code changes

Date: 2026-12-07. Status: sections 1 to 9 were approved by the maintainer on 2026-12-07 with decisions J1 to J7 as recommended
(section 6). Later the same day the maintainer issued architecture revision S2 ("Native UAC as the Primary Workflow") and
delegated its decisions. **The S2 revision directly below replaces the native UAC parts of sections 1, 4, 6, 7 and 9
and keeps everything else** (S2.10 lists what is replaced). The maintainer answered the revision's five open questions the same
day (S2.8). No product code has been written.

Reviewed: `Windows_JIT_Administrative_Privilege_System_Design v2.md` (v2.0, 2026-12-07) against v1.0, against the
code on `main` at 60a8eea (agent 0.1.25), and against the native UAC proof of concept
(`docs/research/uac-credential-tile.md` on branch `claude/confident-newton-fea514`, commit de16769). "v2 3.2" means
section 3.2 of the v2 design. "D5" means decision D5 in `docs/jit-admin.md`. File references carry line numbers from
60a8eea and will drift.

## S2 revision: native UAC as the primary route

Reviewed: `Windows_JIT_Native_UAC_Architecture_Revision.md` (supplement S2 to design v2) against the proof of concept
and the module code on `main` at 60a8eea. "S2 10" means section 10 of S2. S2 deliberately replaces the rule this plan
was built on ("never return a credential to an elevation prompt", design 12.3). This revision treats that rule as
superseded and holds S2 to its own contract. Decisions marked U1 to U19 (S2.8) were taken under the maintainer's delegation.
The maintainer then answered the five open questions; U2, U4 and U13 carry those answers.

### S2.1 Verdict

**Go, on conditions. Build the native route S2 describes once the hard lab gates (P0 to P3 in S2.5) pass. Start the
prototype gates and all route-independent work now.**

- **S2's contract can be met on supported interfaces.** It asks for what a credential provider, a SYSTEM service and
  documented Windows APIs can do: verify who receives the credential, decide before releasing it, wait inside the
  prompt, say honestly what was and was not checked, and close access by account. The two things v2 3.2 required
  that Windows does not offer (an authoritative statement of the program, and a veto after the credential) are the
  two things S2 drops and names as limits.
- **Proven so far:** the tile appears in a standard user's prompt, the prompt's "Yes" submits it, and the broker can
  tell `consent.exe` from every other host (proof of concept, sections 1 and 3).
- **Never tried:** returning a real credential from the tile, updating the tile while the prompt waits, how long the
  prompt waits, reading the prompt's own text from a SYSTEM process, and seeing the resulting sign-in. These are the
  prototype gates in S2.5. I expect the hard ones to pass, for the reasons in S2.3. Those are expectations, not
  measurements.
- **If a hard gate fails,** the approved credential-free hand-off (section 4.3) is built instead by the same
  workstream, and nothing returns a credential (S2.6).

Four limits S2 accepts, which the product must state and not hide:

1. **One extra click, always.** The tile sits under "More choices" and cannot be pre-selected (proof of concept,
   section 2). Nothing supported changes that without hiding the password option, which D5 forbids.
2. **The user's session is blocked while IT decides.** The prompt is on the secure desktop. An automatic rule answers
   in a second or two. A technician's approval means the user waits at a dimmed screen, so the wait gets a budget
   (U8) and a late approval is used on the user's next attempt.
3. **The work runs as the temporary administrator, not as the user.** That is the same as when an administrator
   types their own credentials at the prompt: another profile, none of the user's mapped drives. One difference: our
   account's profile is deleted afterward, so anything the elevated program saved per user is lost.
4. **The evidence is what Windows displayed plus what the broker could verify from it.** It is labeled by source. It
   does not guarantee which program runs. Approval releases a credential to Windows; it does not sandbox anything.

### S2.2 S2's six-point contract against the evidence

| S2 10 point | Can it be met? | Basis | Proved by |
| --- | --- | --- | --- |
| 1. Verify the consumer | Yes, likely | Proof of concept section 3: image path, LocalSystem token, system integrity, session, Microsoft Windows signature; every other host refused. To add: the process handle kept for the whole exchange, the parent checked against the Application Information service's process. | P2 |
| 2. Bind the exchange, report evidence honestly | Yes, by construction | An attempt is one provider instance in one verified host process, with a broker nonce. Each evidence field carries its source. The initiating process is reported as unknown; the requester is "the user signed in to that session". How good the evidence is depends on gate 3. | P3 |
| 3. Preserve the native workflow and protections | Yes | A provider, a read-only observer and the broker. No hooks, no driver, no change to UAC settings, secure desktop stays on, the password option is untouched. | P0 |
| 4. Gate the release | Yes | The broker rechecks host, attempt, decision, grant, evidence and policy immediately before the credential leaves it. Every text calls this a release gate, never an execution guarantee. | Product tests, review |
| 5. Wait safely in the prompt | Likely | The prompt stayed open more than 3 minutes and "Yes" submits the tile (proof of concept). The QR provider already updates a tile and re-enumerates from a background thread in the sign-in screen (`agent/crates/jit-credprov/src/credential.rs:140-173`, `provider.rs:285-305`). Unknown: the longest wait. | P1 |
| 6. Distinct lifecycle outcomes | Yes, likely | Released, signed in, started, credential closed, work ended and disposal are separate facts. The broker already ends work by account SID (`sys/procs.rs:94`) and already separates release from sign-in for QR sign-in (`broker/login.rs:644-690`). | P6, product lab |

### S2.3 The eight gates of S2 11

| S2 11 gate | Rating | Reasons | Hard gate | Proved where |
| --- | --- | --- | --- | --- |
| 1. The tile shows, waits, and the original action continues after approval with no relaunch | **Likely** for "Approved, choose Yes to continue". **Uncertain** for continuing without a click and for waits beyond 3 minutes. | "Yes" already submits our tile. Other credential tiles (smart card) have long elevated at this prompt, and from memory the SDK's sample provider packs a credential for this scenario; neither was tried here. Continuing without a click relies on automatic submission of the default tile, and the tile could never be made the default in `consent.exe`; the maintainer approved it as a tenant option if P1 shows it works (Q2). S2 4 cites a two-minute inactivity rule; the proof of concept saw more than 3 minutes. | Yes | P1 |
| 2. Fake hosts, generic credential dialogs, recycled process IDs, session changes and stale instances get nothing | **Likely** | Mostly demonstrated: ten of ten prompts verified, five kinds of other host refused, including two Microsoft-signed ones. Left to do is product hardening: one attempt per provider instance and pipe connection, the process handle kept until the exchange ends. | Yes | P2, product review |
| 3. Observation gives enough evidence for automatic profiles; unknown stays visibly unknown | **Uncertain** | Nothing measured. Program name and verified publisher are on the prompt, and screen readers read them there, so a SYSTEM reader on that desktop should get them (expected, untested). From memory the full path and command line appear only under "Show more details"; the maintainer allowed the observer to open it once the user has selected our tile (Q1), which is untested. The antimalware interface (R1) could give path, arguments and requesting process; the maintainer approved its product use (Q5), but it is undocumented and untested. | Minimum only | P3, R1 |
| 4. Approval, denial, repeated callbacks, cancel, timeout and late delivery keep exactly the intended release allowance | **Likely** | It is our own state machine on top of single-use grants and the consume-before-act journal (`broker/lease.rs:456-473`). One thing to respect: `consent.exe` makes a new provider instance after a failed sign-in, so a release belongs to an instance, not to the process. | No | P4, product tests |
| 5. Activation and cleanup survive broker, provider, supervisor, network and machine failures | **Likely** | Journal, supervisor, boot sweep and "arm before enable" exist and passed lab tests for sign-in leases (`broker/login.rs:83-99, 609-624`). New here: no job object, so work is found and ended by SID. Needs failure injection on the new path. | No | Product lab (WS8) |
| 6. Real authentication is told apart from serialization; closing the credential is not reported as closing existing tokens | **Likely** | An elevation makes no new Windows session, so today's sign-in signal does not apply. The documented replacement is listing LSA logon sessions and processes for the account's SID. Untested: how fast it shows, and how early the credential can be closed without breaking the start. | No | P6 |
| 7. Real workflows behave as expected and report truthful completion | **Uncertain** | Anything that works when an administrator types their own credentials should work, except where it depends on the profile surviving. Work passed to the Windows Installer service or to an installed service runs as SYSTEM and is outside tracking by SID. The lab uses stand-ins; real products such as QuickBooks are tested in the field later (Q4). | No | P7, field use |
| 8. Predeployed workflow policies are effective before authentication | **Unlikely this round, and not needed** | S2 7 calls them optional. Default AppLocker rules let administrators run everything, so confining a temporary administrator means changing the device-wide baseline, and an administrator process can switch enforcement off. Deferred (U10). | No | Not run |

### S2.4 The native route on this module

**Parts.**

| Part | What it is | Boundary |
| --- | --- | --- |
| Elevation provider | `itkj_jit_elevprov.dll`, its own class ID, credential-dialog scenario only, a tile only when its host is `%SystemRoot%\System32\consent.exe` (J6 stands). | Does nothing until the user selects its tile (U3). No network, files, registry or logging. Every COM method contained against panics. No blocking call on the prompt's UI thread except one bounded wait at release. |
| Observer | A mode of the broker binary (`itkj-jit-broker.exe observe`), run as a separate short-lived process as LocalSystem in the user's session on the prompt's desktop (U5). | Reads the one window the provider reported, after checking that the window belongs to the verified process. Once the user has selected our tile it may open "Show more details" to read the program's location. It operates no other control and never types or moves focus (U4). Its output is untrusted text. |
| Broker native module | Elevation pipe, consumer verification, attempts, evidence, request, release, sign-in correlation. | Never sends a credential on any pipe except to a verified `consent.exe` instance holding a live approved attempt. |
| Lease, supervisor, boot sweep | As today, with a lease kind that has no job object and is tracked by account SID. | Armed before the account is enabled. |

**Sequence.**

1. A standard user starts something that needs elevation. Windows shows its prompt with the password option
   selected, as always. `consent.exe` loads the provider, which offers its tile and does nothing else.
2. The user opens "More choices" and selects "Request access from IT". The provider connects to the broker. The
   broker verifies the consumer and keeps its process handle. The attempt is `verified`.
3. The broker starts the observer for that prompt. The observer returns what Windows shows, opening "Show more
   details" when the program's location is not visible. Where a file path was
   shown, the broker opens that file itself and runs the existing checks (SHA-256, signature, scan), and keeps a
   handle that denies writing and deleting. The result is an evidence class: `identified`, `displayed` or
   `unidentified`.
4. The broker evaluates local policy. The tile shows one of: "Allowed by IT policy. Choose Yes to continue.", "Tell
   IT why you need this, then choose Yes to send.", or "IT does not allow this here." with the reason and the
   alternative where one exists.
5. Technician path: "Yes" sends the request (route `native_uac`, the attempt, the observation, the evidence). The
   provider returns at once with no credential and shows "Sent to IT. Waiting." The server creates the case and
   notifies as today. The tile follows the broker's status from a worker thread.
6. On approval the server sends `decision`. The broker obtains the attempt-bound grant (section 5 item 3), creates
   the account disabled, journals ownership, confirms the supervisor and the lease task are armed, and only then
   shows "Approved by <name>. Choose Yes to continue." An automatic rule reaches this point without a technician.
7. The user chooses "Yes". The broker rechecks: the host process is alive and the same, the attempt is live, the
   grant is valid, the evidence is unchanged (the observer reads again; the file handle is still held), the policy
   revision is current. It journals the release, enables the account and sends the credential over the pipe. The
   provider packs and returns it.
8. Windows signs the account in and starts the original operation. The broker watches for the account's logon
   session and first process, compares that process's image with what was approved, and closes the credential (new
   random password, account disabled) when the first process is seen or after `native_auth_s`, whichever is first.
9. The lease runs to its deadline, or ends early once the account has had no process for `native_quiet_s`. Access
   closure checks: no process, no logon session, account disabled and out of Administrators. Disposal follows
   separately (section 5 item 7).

**Rules.**

- **Evidence class decides what may approve (U6).** `identified`: Windows showed a path, the broker opened and
  hashed that file, and the publisher Windows showed matches the signature the broker verified. Automatic rules may
  match it. `displayed`: only what the prompt showed (name, publisher). Never automatic; a technician may approve
  and sees "The file was not examined." `unidentified`: denied by default with the alternative ("use Admin Access on
  your desktop"); a tenant setting can allow technician review with an acknowledgement.
- **Rules opt in to the native route (U18).** No existing rule applies to it. A rule lists the routes it covers.
- **One decision, one release (U7).** A second prompt is a second request on the same ticket. Automatic rules answer
  each prompt by themselves.
- **A prompt that closes ends its attempt.** A late approval cannot reach an abandoned or replacement instance. The
  decision stays redeemable for the approval window. The session app tells the user: "Approved. Start the program
  again, choose More choices, then Request access from IT." A fresh attempt may use the decision once, after fresh
  checks: same session and user, consumer verified again, evidence not weaker, and the same SHA-256 and arguments
  for `identified` or the same name and publisher for `displayed`.
- **Wait budget (U8).** After `native_wait_s` the tile says the request is still with IT and that the user may choose
  No without losing it. The module never closes the prompt and never sends input to keep it open.
- **Continuing without a second "Yes" is a tenant option (U2).** Off by default, and offered only where the matrix
  reports that it works. It only ever follows a "Yes" the user pressed on that attempt to send the request, with our
  tile still selected. It never fires on a prompt where the user moved to another choice or never pressed "Yes".
- **Release is acknowledged.** The provider answers `returned` or `dropped`. `dropped` voids the grant and lets the
  broker ask for another while the decision is redeemable. Silence counts as released; with no sign-in inside
  `native_auth_s` the account is closed, the decision is spent and the result is `credential_unused`.
- **A mismatch after start is detection, not prevention.** If the first process is not the approved image, the broker
  ends the account's processes, closes the credential and raises a critical alert (`native_mismatch`).
- **Deadline.** At the lease deadline the account's processes are ended, as for managed launches today. The approver
  sees the length before approving and the tile tells the user.
- **Not tracked.** Work handed to the Windows Installer service, services the program installs and tasks it
  schedules run as other identities. The lease reports them as outside its closure, not as closed.
- **Unsupported until tested, and reported so in the matrix** (the provider is not registered there): standard-user
  requests denied by policy, UAC off, prompts not on the secure desktop, an administrator's own prompt under
  Administrator protection, Windows 10, Windows Server, domain-joined and Entra-joined devices, remote desktop
  sessions, other third-party credential providers or filters present, interactive sign-in limited to smart cards,
  local accounts denied local sign-in (U14).

**Contract additions for WS0**, replacing the hand-off items in section 7:

- Elevation pipe `\\.\pipe\itkj-jit-elevate`, SYSTEM only. Messages: `hello` (instance nonce, window), `status`
  (long poll), `submit` (reason), `release`, `ack` (`returned` or `dropped`), `result` (what Windows reports back, if
  it does), `bye`. The credential exists only in the reply to `release`.
- Records: native prompt (one `consent.exe` process and its observation); attempt states gain `released`; the
  credential exchange on a native lease is `prepared`, `released`, `authenticated`, `started`, `failed` or `unused`;
  the lease gains `credential_closed_at` and a workload state apart from access closure.
- Frames: `request` with `route: native_uac`, `evidence_class`, `observation`, `host`, `session_user` and
  `initiator: unknown`; `native_attempt`; `grant` type `native_release`; `lease` with the exchange states.
- Settings: `native_wait_s` 120, `native_auth_s` 30, `native_quiet_s` 15, `native_unidentified` `deny`,
  `native_auto_continue` `off`.
- Reason codes: `consumer_unverified`, `program_unidentified`, `evidence_changed`, `prompt_closed`,
  `native_wait_expired`, `credential_unused`, `sign_in_failed`, `native_mismatch`.
- Policy key `jit.native_uac` (default off) replaces `jit.uac_handoff`; `features.native_uac` replaces
  `features.uac_handoff`.
- Capability matrix: `native_uac.state` is `certified`, `handoff`, `unsupported` or `off`, with `observation`
  (`path`, `name_publisher`, `none`) and `continuation` (`user_yes`, `auto`). Surface rows gain `evidence`.
  `exact_binding` and `execution_prevention` stay `false` for native surfaces.

### S2.5 Prototype gates (P-phase)

One research session (P), before any product code depends on the results. Research code only, in
`agent/research/native-uac-proto/**` on a research branch cut from the proof-of-concept branch
(`claude/confident-newton-fea514`), with the report in `docs/research/native-uac-prototype.md` and raw evidence in
the shared notes folder. It extends the proof of concept with: a stub broker that creates real temporary
administrator accounts, credential packing, live status, an observer, and sign-in correlation.

**Lab.** A throwaway full clone of VM 161's `clean-install` snapshot, destroyed afterward. Never VM 161 itself, VM
162, VM 163 or the maintainer's PC. Test accounts (a standard user, a second local administrator for password tests) are
created on the clone with passwords generated there and never printed. Clicks on the secure desktop come from a
lab-only helper that stands in for the user's hand; it is never part of the product.

| Gate | What is tested | Pass | Fail means |
| --- | --- | --- | --- |
| **P0. D5 regression (hard)** | A standard user elevates by typing a real administrator's password with the prototype installed: broker running; broker stopped; observer killed mid-prompt; the provider forced to fail in each COM method; the provider's file missing with its registration left. Time from request to usable prompt, with and without the provider. | 10 of 10 elevations succeed in every condition; the password option is selected first every time; the median time to a usable prompt grows by no more than 100 ms. | **Stop. This is the critical case: The maintainer decides.** No tile of any kind is built meanwhile. |
| **P1. Continuation (hard)** | The stub approves; the tile shows "Approved"; "Yes" returns a temporary administrator's credential. Targets: a program with an elevation manifest started from Explorer; a program started with the `runas` verb by a caller that waits for its exit code; a per-machine `.msi`; `services.msc`. Also: status text changed by the broker at least three times while the prompt waits, with no input. Measured for the tenant option (Q2), not required for the gate: continuing without a second click after the request was sent (re-enumeration with automatic submission), 10 runs, and that it never fires when the user has moved to the password option or never pressed "Yes". | 10 of 10 per target: the original operation starts elevated as the temporary account in the user's session, and the waiting caller gets its process and exit code. No relaunch by the prototype. Status changes appear without input. | Fallback: hand-off (S2.6). |
| **P1t. Wait length (hard)** | Approval delivered 5 s, 60 s, 110 s, 130 s, 5 min and 15 min after the request. Then idle prompts left for 30 minutes: password option selected; our tile selected with no updates; our tile with status updates. What the caller receives when a prompt ends by itself. | Continuation works at 110 s or later. Whenever a prompt ends, the broker sees the host exit within 2 s and the caller gets Windows' normal cancel result. The measured limit, if any, is recorded and `native_wait_s` is set under it. | Limit between 30 s and 110 s: pass, with technician approvals arriving mostly as "late approval, try again". Under 30 s: fallback. |
| **P2. Consumer verification (hard)** | Credential deliveries to: an ordinary credential dialog; a secure credential dialog; a pipe client claiming to be `consent.exe`; a program that loads the provider itself (as a user, and elevated); a copy of `consent.exe` run from another path and as the user; the old instance after `consent.exe` re-creates the provider; a host that exits between approval and "Yes"; an attempt whose session disconnects or switches user; two prompts sharing one approval. Which kinds of request (program, Windows Installer, COM elevation, packaged app) arrive as `consent.exe`, and whether the parent is the Application Information service every time. | Zero deliveries in every negative case. 20 of 20 genuine prompts verified. One approval never yields two deliveries. For every request kind the credential is consumed by Windows and the work runs as the temporary account. | Any delivery to a host that is not a verified `consent.exe`: fallback, and the finding goes to the maintainer. |
| **P3. Observation (minimum is hard)** | The observer, as LocalSystem on the prompt's desktop, reads the reported window, first without operating any control, then after opening "Show more details" through UI Automation (allowed once our tile is selected, Q1). For each request kind: which of name, publisher, origin, path and command line it gets in each case; whether opening it moves focus, changes the selected choice or the layout; whether the fields are found by stable identifiers and not by English text. The broker opens the observed path and compares its own signature result with the publisher shown. | Minimum: name and publisher read in 19 of 20 prompts for program elevation, matching what was launched (`displayed`). Full: path read, with at most "Show more details" opened by the observer, the file opened and hashed, publisher consistent (`identified`). Opening it leaves our tile selected and the password option working (P0's conditions again with it open). Fields not obtained are reported unknown. P0's timing still holds with the observer running. | Below minimum: fallback. Minimum only: build, with every approval by a technician and no automatic rules, until WS9 supplies the path. |
| **P4. Release allowance (host behavior)** | How often `consent.exe` calls for serialization per "Yes"; double "Yes"; what Windows reports back after a good and a failed sign-in; the prompt after a failed sign-in. | The behavior is recorded well enough to write the product's tests; one approval never produced two sign-ins. | Findings feed WS0; not a stop. |
| **P6. Authentication and closure** | Detect the account's logon session and first process after release. Negative cases: account still disabled, wrong password. Close the credential at sign-in and at first process, and check the started program keeps working. | Sign-in detected within 2 s in 20 of 20; no false positive in the negative cases; closing the credential at first process breaks 0 of 10 runs. | Closure moves later (to the lease end) and the report says so; not a stop. |
| **P7. Workflows** | Against a control run with a real administrator's credentials: a per-machine `.msi`; an installer that starts a second elevated process; `services.msc` restarting the print spooler; a driver package install; an updater that elevates itself from the user's profile; two prompts ten seconds apart; a program that writes per-user settings. | Same result as the control run, or the difference is recorded and becomes an "unsupported, use this instead" row in the matrix. Completion is detected truthfully or reported as unknown. | Rows in the matrix; not a stop. |
| P5. Failure survival | Not in the prototype: it tests the product's journal and supervisor. | In WS8: stop the broker, the supervisor and `consent.exe`, cut the network and power off, at each of: account created, enabled, released, signed in, credential closed. Within 60 s of services or the machine returning, no enabled temporary account exists that the journal does not show as a live lease, every lease ends `access_closed` or alerts as `closure_unverified`, and no second release happened. | Fixed before certification. |
| P8. Workflow policies | Not run (U10). | Nothing ships that needs it: the matrix reports no execution prevention and a rule that requires it stays refused (`server/internal/jit/issuer.go:502-504`). | |

P reports an interim result as soon as P0 to P3 are measured, so that WS5b can start or switch to the fallback
without waiting for P4 to P7. A Fable review of the report against this table gives the go or no-go.

Starting points for P, from memory and to be verified there, not relied on:

- Packing: the Windows SDK's sample provider handles the credential-dialog scenario with the same
  `KERB_INTERACTIVE_UNLOCK_LOGON` packing as sign-in, the message type left at zero, the Negotiate package, and the
  password not wrapped with `CredProtect`. `CredPackAuthenticationBufferW` is the alternative to try.
- "Sent, waiting": `CPGSR_NO_CREDENTIAL_NOT_FINISHED` leaves the prompt open; the proof of concept showed which
  answers do not.
- Observer: a copy of the SYSTEM token with the session ID set, a process started on `WinSta0\Winlogon`, UI
  Automation from the window handle the provider received in `OnCreatingWindow`.
- Sign-in: `LsaEnumerateLogonSessions` with `LsaGetLogonSessionData`, and processes by token user.
- Temporary accounts already keep local sign-in and are denied network, remote desktop, batch and service sign-in
  (`agent/crates/jit-broker/src/sys/accounts.rs:36-42`); S2 6 asks that nothing the prompt needs is blocked.

### S2.6 If a gate fails

- **P0 fails:** stop and wait for the maintainer. Users who type an administrator's password must never be worse off.
- **P1, P1t, P2 or the P3 minimum fails:** WS5b builds the approved hand-off (section 4.3) and never a credential
  message. The matrix reports `native_uac: handoff`. The native-release parts already written in WS1, WS2, WS3, WS6
  and WS7 stay switched off behind the capability check, and WS8 lists them for the maintainer to keep or remove.
- **P3 passes only at the minimum:** the route ships with technician approval only, until WS9 supplies the path.
- **P6 or P7 findings** change settings and matrix rows, not the decision to build.

### S2.7 Revised workstreams

All coding sessions are Opus 5.5 at the effort shown. Reviews marked Fable are security reviews. File ownership
stays exclusive, on integration branch `jit-v2`. Section 7 still describes WS0 to WS4 and WS6 to WS8; the table and
notes below say what changes.

| WS | Goal | Effort | Starts | Review |
| --- | --- | --- | --- | --- |
| P | Prototype gates (S2.5) | xhigh | Now | Fable gate review of the report |
| 0 | Contract and shared types, now with the native route contract (S2.4) and reworded D5 (S2.9) | xhigh | Now, alone | Fable, before WS1 to WS7 start |
| 1 | Server lifecycle, plus native requests, `native_release` grants, decision reuse by a fresh attempt | xhigh | After WS0, parallel with P | Fable |
| 2 | Server policy and capabilities, plus evidence classes in evaluation and route opt-in on rules | high | After WS0, parallel with P | Fable (evaluation diff) |
| 3 | Broker core, plus the lease kind tracked by SID, the credential exchange journal and LSA logon sessions | xhigh | After WS0, parallel with P | Fable, full |
| 4 | Broker evidence and capability report, plus native route facts and reasons | high | After WS0, parallel with P | Fable, focused |
| 5a | Native route, common part: provider tile and status, elevation pipe, consumer verification, attempts, request from the tile, fourth module file and its packaging | xhigh | After WS0, parallel with P | Fable, full |
| 5b | Native route, release: observer, credential packing and release, sign-in correlation, post-start check. Or the hand-off, if the gate review says no-go | xhigh | **After the P gate review** and 5a (same session continues) | Fable, full, before any machine other than a throwaway clone |
| 6 | Per-session UI, plus "still with IT", "approved, start it again" and native lease status | medium | After WS0, parallel with P | Opus code review |
| 7 | Web, plus the native request page with evidence by source, approval wording, exchange timeline, route state | high | After WS0, parallel with P | Opus code review |
| 8 | Integration, lab end to end, contract reconciliation | xhigh | Last | Fable, final cross-component |
| R1 | Research spike on the antimalware interface (J3); product use of its findings approved (Q5) | xhigh | Alongside P on its own clone if the host has room, otherwise after P; nothing waits for it | Fable, of its conclusions |
| 9 | Target evidence from the antimalware interface: exact path, arguments, request kind, requesting process. Only if R1 reports that it works | xhigh | After R1's review; scope written from R1's report; does not hold WS8 | Fable, full, with its own stop-gate |

Order: P and WS0 start now. WS0's Fable review, then WS1 to WS4, 5a, 6 and 7 in parallel. WS5b when the gate review
is in. Each workstream's review findings are fixed by its own session before its branch merges. WS8 merges in the
order WS2, WS1, WS4, WS3, WS5, WS6, WS7.

**What only waits for P:** WS5b, and through it WS8. Everything else, including the request, attempt, decision,
grant and lease split, the closure split and the capability matrix, is needed under either outcome.

Changes to ownership and work, on top of section 7:

- **WS0.** Adds everything under "Contract additions" in S2.4, the stubs `broker/native/` (in place of
  `broker/elevate.rs`), `observer/`, `sys/uia.rs`, `sys/lsa.rs`, the `observe` command in `main.rs`, and the
  SID-tracked lease API. D5 as in S2.9. The scope row "Native UAC interception" becomes "Native route: credential
  release to the verified Windows prompt, certified per configuration".
- **WS1.** Stores observation, evidence class and host facts on native attempts. Issues `native_release` grants,
  one per decision. Lets a fresh attempt use a redeemable decision after the checks in S2.4. Attaches repeat prompts
  to the same ticket. Alerts: `native_mismatch` critical; `sign_in_failed` and `credential_unused` as events.
  Migration `0160` carries the native columns.
- **WS2.** Automatic outcomes need `identified`; `displayed` reaches a technician at most; `unidentified` follows
  the tenant setting. Rules list their routes; none covers the native route until someone adds it. The native route
  is refused where the device does not report it certified.
- **WS3.** Also owns `sys/lsa.rs`. The native lease: no job object; exchange states journaled, with `released`
  written and synced before the credential leaves the broker; the sign-in window; early end after the quiet period;
  closure by SID; startup closes any native lease, disabling its account first. Tests: journal replay with a crash at
  every step of the exchange.
- **WS4.** Evidence for an observed path through the existing pipeline. The capability report gains the UAC policy
  values, logon-right checks, other credential providers and filters, join state, and the native route's state with
  reasons.
- **WS5** (a, then b). Owns `agent/crates/jit-elevprov/**`, `agent/Cargo.toml`, and in the broker `callers.rs`,
  `broker/pipes.rs`, `sys/pipe.rs`, `broker/native/**`, `observer/**`, `sys/uia.rs`, `install.rs`, `sys/reg.rs`,
  `paths.rs`; the agent and server packaging files listed in section 7. Unit tests: the host verdict from fact sets,
  the attempt and release state machine (every case in S2 11 gate 4), the provider through a test seam, observation
  parsing with hostile text. Lab on a throwaway clone: the P0 and P2 lists again on the product, plus update and
  uninstall while a prompt is open. 5b also builds automatic continuation behind `native_auto_continue`, only if P1
  measured it working, and the observer's opening of "Show more details", only if P3 measured it harmless.
- **WS6.** The hand-off window is built only under the fallback.
- **WS7.** The approval dialog says what is being approved. For `identified`: "Windows will start this file as a
  temporary administrator. The broker checked it; Windows starts it, not Admin Access." Otherwise: "Windows will
  start the program in the user's prompt as a temporary administrator. Admin Access could not examine it." The lease
  shows released, signed in, started, credential closed, work ended and disposal as separate lines. The
  `native_auto_continue` setting says plainly that the work then starts without a second "Yes".
- **WS8.** The end-to-end lab runs on a fresh throwaway clone against a fresh lab server instance and database on
  the dev VM (not the :8080 server, and not one that VM 161 or VM 162 is enrolled with), with a module built from
  `jit-v2`. It reruns every S2 11 gate on the product, P5 in full and P0 again,
  and writes the first certification entries in `docs/jit-capability-matrix.md`. Nothing merges to `main`, nothing
  is published to the :8080 dev server, and VM 161 and VM 162 are not touched, until the maintainer has seen the results
  (U16).
- **WS9 (conditional).** Built only if R1 shows that Windows calls a third-party provider, that the fields are
  complete, and that a slow or failing provider cannot hold up an elevation. It gives the broker the exact path,
  arguments, request kind and requesting process, cross-checked against what the prompt shows; a disagreement lowers
  the evidence class. Its provider runs inside the service that performs every elevation and is called for every
  request, so it has its own stop-gate, the same as P0: elevation by password succeeds 10 of 10 and no slower with
  the provider running, failing and missing. It always answers that nothing was detected and never blocks a request.
  Files, tests and lab steps are written from R1's report.

### S2.8 Decisions taken under delegation

Each is the choice I would have recommended. None denies, delays or changes a native prompt for someone who types an
administrator's credentials, none touches a production device, and none is irreversible.

| # | Decided under delegation | Reason |
| --- | --- | --- |
| U1 | Go, on conditions: P first; route-independent work in parallel. | S2's contract fits supported interfaces; the unknowns are lab questions. |
| U2 | Continuation is "Approved. Choose Yes to continue." Continuing without a second click is a tenant option, off by default, built only if P1 shows it works (changed by the maintainer's answer to Q2). | The default needs nothing unproven, keeps v2's rule that approval never starts work without the user, and shows someone is present. |
| U3 | The provider does nothing until the user selects its tile. | No broker contact and no observer on prompts where the user types a password. |
| U4 | The observer reads, and may open "Show more details" once the user has selected our tile. It operates no other control (changed by the maintainer's answer to Q1). | The path is what turns `displayed` into `identified`. Nothing happens on a prompt where the tile was not selected. |
| U5 | The observer is a mode of the broker binary in its own short-lived process. No fifth module file. | Process separation meets S2 3 without new packaging. |
| U6 | Automatic approval only for `identified`; `displayed` goes to a technician; `unidentified` is denied unless the tenant allows review. | S2 5 allows unknown context only where policy permits it; fail closed by default. The maintainer confirmed the default (Q3). |
| U7 | One release per decision. No multi-prompt allowance this round. | Exactly-once is simple to prove; automatic rules cover repeat prompts. |
| U8 | Wait budget 120 s (a setting), then "still with IT"; a late approval is used on the next attempt. | The secure desktop blocks the session; S2 4 forbids pretending the prompt waits forever. |
| U9 | The credential closes at the first process or after 30 s. The lease ends early after 15 s with no process. At the deadline work is ended, as today. | Shortest reusable-password window the workflow allows; P6 may move it. |
| U10 | No AppLocker or App Control workflow policies this round. | S2 7 calls them optional; they change a device-wide baseline. Strict tenants keep failing closed. |
| U11 | No LSA authentication package and no driver. | S2 9 and S2 11: only when a measured need justifies them. |
| U12 | Policy switch `jit.native_uac`, default off, replaces `jit.uac_handoff`. J6 stands: a fourth module file, agent 0.1.26. | The route stays opt-in per policy. |
| U13 | R1 runs as research first and nothing waits for it. Its findings may be used in the product (the maintainer's answer to Q5): if it reports that the interface works, WS9 is built. | It is the only candidate source for the exact path, arguments and requesting process. Code inside the service that performs elevation gets its own stop-gate. |
| U14 | First certification: Windows 11 25H2, workgroup, local accounts, a standard user's prompt on the secure desktop, console session. Everything else reports unsupported. | Only what the lab can test. |
| U15 | A failed hard gate means the hand-off; a failed P0 means stop. | Section 4.3 is already approved; D5 is the maintainer's rule. |
| U16 | Throwaway clones and a fresh lab server instance only. No merge to `main`, no publish to :8080, no VM 161 or 162, before the maintainer reviews. | Nothing shared or hard to undo changes while the maintainer is away. |
| U17 | D5 reworded as in S2.9. | Asked for; the tile now answers a prompt the user chose it for. |
| U18 | Rules must opt in to the native route. | Its binding is weaker than a managed launch's; no existing rule should widen silently. |
| U19 | Design 12.3's gate and section 9's "nothing returns a credential to an elevation prompt" are superseded by S2. | The maintainer's change, held to S2 10. |

**Questions answered by the maintainer on 2026-12-07.** These are the maintainer's decisions, not delegated ones.

- **Q1.** If the program's path shows only after "Show more details" is opened, may the observer open it once the
  user has selected our tile? **Yes.** U4 and D5 changed; P3 tests it.
- **Q2.** If P1 shows continuing without a click works, offer it as a tenant option? **Yes.** U2 and D5 changed; the
  setting is `native_auto_continue`, off by default.
- **Q3.** Keep `native_unidentified` at `deny` by default? **Yes.** U6 confirmed.
- **Q4.** QuickBooks was only an example. Real products are tested in the field later; no pilot device is needed
  before the build, and P7 uses stand-ins.
- **Q5.** May R1's findings be used in the product? **Yes.** This also settles J3's open point. U13 changed; WS9
  added, conditional on R1's report.

### S2.9 D5, reworded

> **D5.** The module never changes UAC settings and never denies, delays, hides, reorders or pre-empts any part of a
> native elevation prompt. Typing an administrator's user name and password works exactly as it does without the
> module, on every prompt, whether or not the module, its broker or the server is running. When policy turns the
> native route on, the module adds one optional choice under "More choices" and does nothing to a prompt until the
> user selects that choice. After that it may open the prompt's own "Show more details" so the program's location
> can be read, and it operates no other control. Only when an approval covers that prompt does the module answer
> it, by giving Windows the credentials of a temporary administrator account through the credential provider
> interface: at the user's own "Yes", or, where the tenant has turned on automatic continuation, after the "Yes"
> with which the user sent the request. The module never selects its own choice on a prompt where the user has
> not, never submits on a prompt where the user has not pressed "Yes", never closes or prolongs a prompt, never
> filters or wraps another provider, and never signals or ends the consent process.

If WS9 is built, D5 gains one sentence: "Where the antimalware interface is used, the module's provider sees each
elevation request before its prompt, keeps the request's facts in memory for a short time, always answers that
nothing was detected, and never blocks or delays a request."

### S2.10 What this revision replaces in sections 1 to 9

| Section | Status |
| --- | --- |
| 1, points 3 to 5 | Replaced by S2.1. Continuation is not certifiable under v2 3.2; S2 defines a different contract that is. |
| 2, 3 | Stand. Gap 43 (capability matrix) gains the native fields in S2.4. Gap 47 (observation mode) stays deferred. |
| 4.1, 4.2 | Stand as the record of why v2 3.2 cannot be met. S2 1 agrees. |
| 4.3 | Now the fallback (S2.6), not the plan. |
| 4.4 | G1 is R1. G2 and G3 are limits S2 accepts, not gates. G4 is gates 5 and 6. G5 is U14. |
| 4.5 | Stands, with the changes under "Contract additions" in S2.4. |
| 5 | Stands. Item 3 (Run now) is steps 6 and 7 of S2.4 for the native route. |
| 6 | J1 and J2 are superseded by S2 and U17. J3 to J7 stand; J3's open point is settled by Q5. |
| 7 | WS0 to WS4 and WS6 to WS8 stand with S2.7's additions. WS5 becomes 5a and 5b. |
| 8 | Stands; S2.11 adds to it. Risk 2 (the hand-off may be little used) applies only to the fallback. |
| 9 | The first bullet is replaced by U10 and U11: no workflow policies, no LSA package, no driver. The rest stands. |

### S2.11 Risks added by S2

1. **Approving a program nobody examined.** Any program can raise a prompt for itself and ask the user to request
   access. Controls: evidence classes with fail-closed defaults (U6), rules that must opt in (U18), approval wording
   that says what was not checked, and the check after start. None of these is prevention.
2. **Code in `consent.exe` now handles a credential.** A fault there breaks that prompt. Controls: P0 on every
   build, a provider that is idle until selected, no credential anywhere but the reply to `release`, a full review
   before any real machine, off by default, a bundle override to switch the route off.
3. **A reusable password exists for a few seconds.** It lives only in SYSTEM processes (broker, pipe,
   `consent.exe`, the Windows sign-in) and is replaced at the first process. Anyone already running as SYSTEM is
   outside this model.
4. **A Windows update changes the prompt.** Observation then drops to `displayed` or `unidentified`, which moves
   requests toward a technician or denial, never toward release. The matrix records it and the override switches the
   route off.
5. **The blocked session.** A slow approval costs the user their screen. Controls: the wait budget, automatic rules
   for known work, and telling technicians that a user is waiting at a prompt.
6. **Differences from the user's own account.** Per-user installs and settings made under the temporary account are
   lost. P7 finds the affected workflows; the matrix offers the alternative.
7. **Acting on the prompt after the tile is selected.** Opening "Show more details" and continuing without a
   second "Yes" are the only two things the module does to a prompt beyond its own tile. P3 and P1 check that
   neither changes the selected choice or the password option, and each is built only if its measurement is clean.
8. **WS9 would run inside the service that performs every elevation.** A fault there is worse than one in
   `consent.exe`, and it is called on every request, including those answered with a password. It is built only
   behind its own stop-gate, and R1 must first show what Windows does when a provider is slow or fails.
9. **Size.** Eleven coding and research sessions and ten Fable reviews; WS9, if built, adds one of each. The critical path is P, WS0, WS3, WS5, WS8. WS2's rule
   combination, WS4's evidence changes and R1 can slip without holding the native route.

## 1. Summary

1. **Most of v2 is a sharper statement of what the module already does.** Isolated identity, signed single-use
   grants, the journal, local deadlines, the supervisor and backstop, separate evidence fields and deny-first policy
   are in place. Section 3 lists each v2 change with its status.
2. **Three v2 changes need real work everywhere.** They are: the split of one "request" into case, attempt,
   decision, grant and lease; the split of "cleanup" into access closure (a security matter) and account and profile
   disposal (maintenance); and a per-route capability matrix that the endpoint reports and the server enforces.
3. *(Points 3 to 5 are replaced by the S2 revision, S2.1.)* **Native UAC continuation cannot be certified today for
   any kind of operation.** The proof of concept showed
   that the code behind a tile in the elevation prompt can prove its host is Windows' own consent process, but
   nothing supported tells it which program is being elevated, and after a credential is returned Windows starts the
   program itself with no point where the broker can recheck. That fails requirements 2 and 4 of v2's own six-point
   contract. v2 already says what to do in that case: offer a managed launch instead, or show the operation as
   unsupported. Section 4 has the reasoning.
4. **What can be built and certified now is a hand-off, not a continuation.** An optional tile "Request access from
   IT" in the standard user's elevation prompt, which never returns a credential. The broker authenticates the
   prompt's host, and when the user closes the prompt the request window opens on their own desktop. The work then
   runs as a fresh managed launch with the full evidence the module collects today.
5. **One lead is worth a short lab spike before the hand-off is built.** The Windows SDK declares an interface that
   hands a registered antimalware provider each elevation request (program, command line, requesting process) before
   the prompt. The proof of concept did not look at it. It is declared in the SDK headers but its reference pages do
   not exist, and using it would put code inside the Application Information service. It could let the hand-off
   name the program. It does not make continuation certifiable. Decision J3.
6. **Nine workstreams.** The first (contract and shared types) lands alone, seven then run in parallel without
   editing the same files, and the last integrates and verifies in the lab. Section 7.

## 2. What v2 changes

| v2 change | Where | What it means for the code |
| --- | --- | --- |
| Four execution routes, each with its own authorization and closure contract | 3.1 | Every case, grant and lease names its route. A route that cannot prove its contract is reported unsupported, never quietly replaced by a weaker one. |
| Native UAC is a certified route with a six-point adapter contract and a capability matrix | 3.2, 12.3 | New: a second, separate credential provider and a matrix. Section 4. |
| Case, attempt, decision, grant and lease are separate records with separate deadlines | 5.1, 5.2, 14.3 | Approval no longer hands the endpoint a grant. The grant is issued when the user starts a fresh attempt, lasts at most 60 seconds, and one decision holds one execution slot. |
| A complete work manifest; SHA-256 everywhere | 6.1 | The manifest digest gains route, identity class and closure contract. No older digest may authorize anything. |
| Signature, scan, reputation and posture evidence stay separate and say what was really checked | 6.3 | Revocation "not checked" must be visible. A scan result must name the content it scanned. Unknown posture is reported as unknown. |
| Guardrails stay on in every mode | 2.3, 13 | Technician Mode launches get the same binding and checks as any other launch. Broad sign-in is refused when a tenant requires enforcement that is not available. |
| Access closure is verified separately from account and profile disposal | 7.3, 12.5, 16.3 | A profile that will not delete is a maintenance item. A session that will not log off is an urgent incident. Today both are "cleanup pending". |
| Deterministic rule combination | 8.3 | Several matching rules combine by fixed precedence and by intersecting limits, not by "conflict". |
| Pilot rules expire after 14 days | 8.5, 17 | A rule drafted from a request ends by itself unless someone reviews it. |
| A grant waits for the endpoint to acknowledge the policy and capabilities it needs | 8.6 | Stricter than today's "has acknowledged any policy". |
| Offline rules name a latest start, a latest finish and a launch count | 16.1 | Today only the start is bounded. |
| A broad session closes after two minutes without contact | 17 | Today the server only stops issuing grants and raises an alert. |

## 3. Gap analysis

Status: **Satisfied** (nothing to do), **Change** (existing code must change), **New** (does not exist), **Deferred**
(deliberately left for later; reasons in section 9).

### 3.1 Routes and lifecycle records

| # | v2 requirement | Today | Status |
| --- | --- | --- | --- |
| 1 | Route chosen before approval and bound into manifest and grant (3.1) | No route field anywhere. `privilege_mode` and `kind` imply it (`agent/crates/jit-broker/src/wire.rs:249-296`). | Change |
| 2 | A support case is separate from a live attempt (5.1) | One record. Server `jit_requests` (`server/internal/db/migrations/0150_jit.sql:218-268`) carries case states and execution states in one column. The broker keeps requests in memory only (`agent/crates/jit-broker/src/broker/mod.rs:75`). | New (`jit_attempts`), Change (states) |
| 3 | A decision is redeemable for 5 minutes and is separate from the grant (5.1, 14.3) | The grant is signed in the same call as the approval (`server/internal/jit/api_requests.go:523-525`) with `redeem_by` = now + `redeem_s` (`issuer.go:453`). The broker holds it until Run now (`broker/ui.rs:1167-1175`). | Change |
| 4 | An execution grant is bound to one attempt, lasts at most 60 seconds, and one slot allows one redeemable grant (5.2 step 7, 14.3, 17) | One grant per decision, enforced by a unique index (`0150_jit.sql:324`); no reissue path. Single use holds. There is no attempt to bind to, and a failure before consumption ends the request instead of leaving the decision usable. | Change |
| 5 | An unused grant is provably invalidated before another takes the slot (5.2 step 7, 14.4) | An unredeemed grant simply expires on the server (`workers.go:107-153`); the broker is not asked. Safe today only because nothing is reissued. | New |
| 6 | Consumption and launch intent are journaled before the OS boundary; a crash cannot launch twice (5.2 step 8, 14.4) | `Consume` is written and synced before `LeaseOpen` and before any account or process exists (`broker/lease.rs:456-473`, `journal.rs:809-831`). Startup closes every unfinished lease and relaunches nothing (`lease.rs:1552-1616`). | Satisfied |
| 7 | During the redemption window, the same request again attaches to the existing decision without a new queue item (10.4) | A repeat joins only while the request is pending (`requests.go:169-179`). After approval it becomes a second request with a second notification. | Change |
| 8 | Approval never starts work by itself; the user chooses Run now (5.1, 5.3) | Holds for ordinary requests ("Nothing starts until you choose Run now", `agent/crates/jit-ui/src/model.rs:318-326`). Technician-confirmed launches start at once, which v2 13 allows. | Satisfied |
| 9 | The user sees "approval expires" separately from "request expires" (11, 14.3) | One `expires_at`, shown as "Valid until" for every waiting state (`jit-ui/src/model.rs:287-294`). | Change |
| 10 | Grant fields: attempt, route and adapter revision, identity class, enforcement revision, evidence freshness, slot (14.2) | Missing: attempt, route, adapter revision, identity class, slot, evidence constraints. Present: everything else (`wire.rs:249-296`). The broker never reads `child_policy`, `request_version` or `decision_id`. | Change |
| 11 | Distinct grant shapes for launch, sign-in, unlock, renewal (14.2) | Six types with their own bodies (`docs/jit-admin.md` section 5). Installer continuation after a restart does not exist. | Satisfied; continuation Deferred |
| 12 | Credential exchange: pending, serialized, authenticated, failed, expired; serialization is not proof of sign-in (14.3, 3.2 point 6) | `credential_released` and `signed_in` are separate, and `signed_in` comes from Windows' session logon event matched to the account SID (`broker/login.rs:644-690`). | Satisfied (names differ) |
| 13 | A denied case can be reopened as a new linked revision (10.4) | Cooldown only. `linked_from` exists and is never written (`api_requests.go:299`). | Deferred |

### 3.2 Manifest, evidence and launch integrity

| # | v2 requirement | Today | Status |
| --- | --- | --- | --- |
| 14 | Versioned manifest recording route, identity mode, child policy, enforcement, closure contract (6.1) | `itkj-jit-manifest-v1` covers kind, SHA-256, exact arguments, working folder, item and parameters (`agent/crates/jit-broker/src/manifest.rs:10-32`). | Change (manifest v2) |
| 15 | SHA-256 is the only artifact identity; no older digest authorizes (6.1, test 48) | Artifacts are SHA-256 only. Rules may match a signer by a 40-character (SHA-1) certificate thumbprint (`server/internal/jit/rules.go:193`). | Change (small: 64-character thumbprints for any rule that can approve) |
| 16 | No hash-then-reopen-by-name; final check at the last point (6.2) | The file is reopened with no write or delete sharing, checked for identity, size, path and SHA-256, and that handle is held through process creation (`evidence/mod.rs:532-574`, `broker/lease.rs:400-401, 622-646`). Files outside protected locations are staged. | Satisfied |
| 17 | Whole-object signature check, embedded and catalog, with explicit timestamp and revocation handling (6.3, test 46) | `WinVerifyTrust` on the open handle, embedded then catalog (`evidence/authenticode.rs:98-227`). Revocation is never checked (`WTD_REVOKE_NONE`), and the result still reads `trusted`. | Change |
| 18 | A scan result names the exact content scanned and its completion state (6.3, test 47) | Defender scans by path after the hashing handle is released at request time (`evidence/mod.rs:280-282`); the scan record has no digest (`wire.rs:535-548`). At launch a scan older than 600 seconds is redone while the handle is held (`lease.rs:404-411`). | Change |
| 19 | Posture is not a verdict and unknown is shown as unknown (6.3) | `quarantined` is hard-coded `false` (`evidence/defender.rs:76-97`). | Change (small) |
| 20 | Reputation separate, never "clean" (6.3) | VirusTotal states `not_configured`, `pending`, `found`, `not_found`, `unavailable` (`docs/jit-admin.md` section 10). | Satisfied |
| 21 | The launch token is validated: SID, logon ID, session, elevation and integrity, rights (3.3) | SID, elevation flag and session are checked (`sys/token.rs:147-155`). The logon ID is read and not recorded; elevation type, integrity level and Administrators membership in the token are not checked. | Change (small) |
| 22 | A fresh SID per lease; never the user's account; never SYSTEM for a requested program (2.2, 3.3) | D4. | Satisfied |
| 23 | Evidence parsing runs outside the privileged broker (4.1) | Parsing runs inside the broker (`evidence/parse.rs`, pure Rust with unit tests). | Deferred |

### 3.3 Process control, closure and failure behavior

| # | v2 requirement | Today | Status |
| --- | --- | --- | --- |
| 24 | Suspended start, job with no breakaway, declared handle owners; a broker failure ends the work (7.1) | The broker holds the only job handle with kill-on-close; the supervisor holds none (`sys/launch.rs:152-259`, `supervisor.rs:26-28`). A broker crash ends the job. | Satisfied |
| 25 | Supervisor and scheduled backstop armed before a sign-in account is enabled (7.1) | Sign-in requires a live supervisor and a registered lease task before the account exists (`broker/login.rs:83-99, 609-624`). | Satisfied |
| 26 | Revocation order: stop new use, disable, remove membership, end work, log off, reconcile, dispose (7.3) | `cleanup::close` follows that order (`cleanup.rs:234-312`). | Satisfied |
| 27 | Report "access closed", "closure in progress", or "closure unverified or failed"; track disposal separately (7.3 step 8, 14.3, 16.3) | One sequence and one boolean. `verified` needs the account and profile gone as well as sessions and processes ended (`broker/lease.rs:1081-1138`). Any failure is `cleanup_pending`. The server raises one alert for all of it (`server/internal/jit/leases.go:213-222`). The lab's recurring profile-deletion failure therefore reads like a security incident. | Change |
| 28 | A closure receipt listing each check (7.3) | The journal has every step (`journal.rs:85-142`); the `lease` envelope sends a summary. | Change (send the checks) |
| 29 | Child policy that promises prevention needs the strict profile; the baseline discloses that it only observes (7.2) | `strict` is always refused (`grant.rs:139-143`, `issuer.go:502-504`). Rules may still say "no elevated children" under the baseline, and nothing tells the approver it is observed, not prevented. | Change (disclosure) |
| 30 | Strict pre-execution enforcement (7.2) | Not built; reported unavailable. | Deferred |
| 31 | Journal unwritable: no new work of any kind (16.3) | `work_blocked` (`broker/mod.rs:191-196`). | Satisfied |
| 32 | A broad session begins closure after 2 minutes without contact (17) | The server stops issuing grants and raises `jit:presence` (`workers.go:40-168`). The broker leaves the lease running (`broker/agent.rs:117, 169`). | Change (decision J5) |
| 33 | Offline rules: latest start, latest finish, launch count, no renewal (16.1) | `until` and policy age bound the start only; the lease runs `max_s` from then; no count (`policy.rs:394-440`, `lease.rs:448`). | Change |
| 34 | Clock rollback blocks new high-risk work (16.2) | D15 (`broker/mod.rs:598-602`). | Satisfied |

### 3.4 Policy, approval and portal

| # | v2 requirement | Today | Status |
| --- | --- | --- | --- |
| 35 | Deny dominates; security review before support approval before user confirmation before automatic (8.3) | Deny and security review take precedence (`server/internal/jit/eval.go:497-508`). Allow rules with different outcomes become a "conflict" (`eval.go:509-518`) instead of the fixed order. | Change |
| 36 | Compatible limits intersect: shortest time, strongest assurance, narrowest children (8.3) | Not done across rules. | Change |
| 37 | Evaluation does not depend on database or group order (8.3, test 50) | No order dependence found; no test proves it. | Change (tests) |
| 38 | A rule drafted from a request defaults to the device, the exact artifact and a 14-day expiry (8.5) | Device scope and exact digest: yes. No expiry; `review_date` is three months out and nothing acts on it (`api_rules.go:782-785`, `rules.go:236-240`). | Change |
| 39 | A grant waits until the endpoint acknowledged the policy revision and capabilities it depends on (8.6, test 54) | The issuer refuses only when nothing was ever acknowledged (`issuer.go:390-392`). | Change |
| 40 | Technician Mode keeps every mandatory deny, malware gate and exact input binding (13, test 49) | Palette launches rerun evidence and policy. Portal-chosen launches bind to the item's path and arguments, not a manifest digest (`broker/ui.rs:1217-1487`); an item without a pinned digest runs on the technician's confirmation alone. | Change |
| 41 | Broad sign-in is refused when the tenant requires enforcement that is not certified (2.3) | The issuer turns the strict guardrail into a refusal when it builds a grant (`issuer.go:502-504, 613`). No test shows that this path covers sign-in grants. | Change (test, and fix if needed) |
| 42 | The request page shows route, attempt status, approval validity, the user's next step and the promised closure (10.1) | Evidence is shown field by field (`web/src/pages/jit/RequestDetail.tsx:372-457`). The grant appears only as a history line; the next step and the lease length are not stated. | Change |
| 43 | Capability matrix per endpoint, shown in the portal; a rule is inactive where its capability is missing (3.2, 3.5, 8.6, 24) | Nine flat booleans (`broker/server.rs:25-46`); two of them are never read by the server. The device page hard-codes "Strict child control: not available" (`web/src/pages/jit/DeviceTab.tsx:227`). | New |
| 44 | Reason categories for the new states (18.2) | Missing: stale attempt, unsupported route, consumer mismatch, execution unconfirmed, access closure unverified, disposal pending, scan pending. The server has no list at all; six contract codes are never sent. | Change |
| 45 | Dedupe fingerprint includes the route (10.4) | Client, device, SID, logon, kind, manifest digest (`requests.go:76-79`). | Change (comes with manifest v2) |
| 46 | First valid decision commits atomically; stale screens cannot overwrite (10.2) | Version check and idempotency keys (`api_requests.go:419-452`). | Satisfied |
| 47 | Observation mode that maps which launch surfaces users really hit (21.1) | Not built. | Deferred (depends on J3) |
| 48 | Mobile app and push (10.3) | `501` stubs. | Deferred |

### 3.5 QR sign-in

| # | v2 requirement | Today | Status |
| --- | --- | --- | --- |
| 49 | QR sign-in and native elevation are separate credential purposes; generic credential dialogs get neither (12.3) | One provider, sign-in and unlock only; `CPUS_CREDUI` returns `E_NOTIMPL` (`agent/crates/jit-credprov/src/provider.rs:193-199`). | Satisfied; stays that way |
| 50 | The broker authenticates the real host from process, token, session, protected image and process-lifetime evidence (12.3, 3.2 point 1) | Image path, SYSTEM token user and session are checked on `begin` and every `poll` (`callers.rs:109-120`). Not checked: the image's signature, integrity level, or that the process behind the connection is still the one identified (no handle or creation time is kept, `sys/pipe.rs:559-631`). | Change |
| 51 | Unlock distinguished from sign-in by verified session state, not the scenario value (12.3) | D10. | Satisfied |
| 52 | The password exists only in memory for the lease and is cleared (12.1) | Zeroizing buffers in the broker, on the wire and in the provider (`broker/login.rs:562`, `jit-credprov/src/pack.rs:105-122`). | Satisfied |

## 4. The native UAC route

*Read with the S2 revision. 4.1 and 4.2 stand as the record of why v2's own contract cannot be met. 4.3 is now the
fallback (S2.6). 4.5 stands with the additions in S2.4.*

### 4.1 The six requirements against the evidence

Evidence is from the proof of concept on Windows 11 25H2 (build 26200.7840, workgroup, default UAC settings, also
with Administrator protection on).

| v2 3.2 requirement | Evidence | Verdict |
| --- | --- | --- |
| 1. Authenticate the genuine elevation host | The broker's side of the pipe identified `consent.exe` from the client process's image path, LocalSystem token, system integrity, session and Microsoft Windows signature, with the process ID and creation time compared again at the end. Ten of ten UAC prompts passed. Every other host was refused, including two Microsoft-signed hosts of the same credential-dialog scenario. | **Met.** Buildable now. |
| 2. Tie the interaction to one user and one operation, with the image, payload and inputs from independently verified evidence | The tile receives the scenario, a flag and the list of administrators. Nothing names the program. The event logs record nothing before approval. The program's name is on the screen, and `consent.exe`'s command line points into the Application Information service, but both are internals. | **Not met.** See 4.2. |
| 3. Minimal helper, supported access path, no patching or hooks | A credential provider loaded by `consent.exe` is the documented way to take part in the prompt. No helper on the secure desktop is needed. | **Met** for a tile that does nothing privileged. |
| 4. Complete through the certified Windows hand-off, and recheck target and transaction at the last point that can prevent substitution | Returning a credential is the documented hand-off. After it, Windows signs the account in and creates the process itself. The broker has no point between the two. | **Not met.** |
| 5. Keep the live interaction short; cancel or defer and keep a case on the ordinary desktop | The tile cannot end the prompt: of the three documented "no credential" answers, two leave it open and one reads as a wrong password. Only the user's "No" closes it. An open prompt stayed more than three minutes without timing out. | **Met in a weaker form.** The broker stops waiting; the user closes the prompt. Ending `consent.exe` from outside would be denying a native prompt, which D5 forbids. |
| 6. Treat serialization, authentication, execution and closure as separate outcomes | The module already separates credential release from Windows' sign-in event for QR sign-in. Execution could be seen only after the process exists. | **Met for observation,** which is not enough for requirement 4. |

### 4.2 Requirement 2 weighed against the finding

Requirement 2 asks for the intended image and inputs "through independently verified route-specific evidence" and
says UI Automation and display text "cannot alone authorize privilege". The proof of concept's answer to its question 4
was that no supported interface gives the tile or the broker the program before the user approves. I looked for
anything that could change that answer:

| Possible source of the target | Assessment |
| --- | --- |
| The credential provider interfaces | Nothing. Measured. |
| `consent.exe`'s command line and the service memory it points to | Undocumented layout in another process. Excluded by v2 3.2 point 3 and by the standing rules. |
| Display text of the prompt read through UI Automation | Allowed by v2 for discovery only. The prompt's layout is not a contract; it changes with builds and languages. |
| Event logs and process-creation auditing | Only after the program has started. |
| The product starts the elevation itself, so it knows the target | The broker can already start the program under the lease account with a job object and a held file handle. Routing the same launch through a UAC prompt loses the job object and the handle and adds nothing. And the prompt that appears can only be matched to the product's request by timing, which a second prompt raised at the same moment defeats. |
| The SDK's UAC antimalware provider interface | New lead; see below. |

**The new lead.** The Windows SDK (10.0.26100, `um\amsi.h` and `amsi.idl`) declares `IAntimalwareUacProvider` with
one scan method that receives an `AMSI_UAC_REQUEST_CONTEXT`: the requesting process ID, the request type (program,
COM, Windows Installer, ActiveX, packaged app), and for a program its application name, command line and DLL
parameter; for Windows Installer the package path and action; for COM the server binary and class ID; plus whether
the request auto-elevates. That is exactly the "route-specific evidence" requirement 2 asks for, from the service that
performs the elevation. What is known and not known:

- Known: the declarations exist in the public SDK and in the Rust `windows` crate. The general antimalware provider
  model (an in-process COM DLL registered under `HKLM\SOFTWARE\Microsoft\AMSI\Providers`) is documented.
- Not known: the reference pages for the UAC structures return "not found", and no page read describes how a UAC
  provider registers, which process loads it, when it is called relative to the prompt, or for which operations.
  None of this has been tried in a lab.
- Costs if it works: product code would run inside the Application Information service. A fault there breaks
  elevation for the whole device, which is a larger blast radius than a tile in `consent.exe`. Such a provider can
  also block a request; ours must never do so (D5).

Even if the lead holds, **it does not make continuation certifiable**, for two reasons:

1. It names the target of an elevation request. It does not say which `consent.exe` instance belongs to which
   request. Matching them by order and timing fails when two requests overlap, and a standard-user process can
   make them overlap on purpose.
2. Requirement 4 still fails. Between the credential and the process there is no supported point to check that the
   program Windows is about to start is the approved one with the approved arguments. Seeing the process after it
   exists and ending it is observation; v2 7.2 says observation cannot be presented as prevention, and 3.2 point 4
   says a route that cannot prove this binding is ineligible. The only identified fix is pre-execution enforcement
   tied to the lease account (v2's strict profile: App Control, AppLocker or a driver), which is v2 Phase 4.

**Conclusion.** On supported interfaces, with no pre-execution enforcement, no class of native operation can be
certified for continuation. That rests on one tested build (Windows 11 25H2); the reasons are structural, so I do
not expect another build to differ, but none was tested. This is the case v2 itself provides for (3.1: "offer an
equivalent fixed task or a new managed launch when that preserves the intended operation; otherwise show unsupported
with an actionable alternative"; Phase 0 exit gate: "unproven native classes receive a constrained task or
managed-launch alternative or remain explicitly unsupported"). The capability matrix will say `native_continuation:
false` for every surface, and no credential will ever be returned to an elevation prompt.

### 4.3 The safest first increment: native hand-off (now the fallback, S2.6)

What the user gets: at a Windows elevation prompt they cannot answer, "More choices" offers "Request access from IT".
Choosing it and closing the prompt opens the Admin Access request window on their own desktop. Nothing is elevated
by the prompt. The Windows password option stays pre-selected and works exactly as before.

How it works:

1. **A second, separate credential provider** (`itkj_jit_elevprov.dll`, its own class ID, its own pipe). It accepts
   only the credential-dialog scenario, and offers its tile only when its own host is `%SystemRoot%\System32\consent.exe`,
   so it never appears in the sign-in screen or in other programs' credential dialogs. That in-process check is for
   presentation only; it gives no authority.
2. **It never serializes a credential.** Its pipe protocol has no message that carries one, and the broker has no
   code path that could send one on that pipe. This is what makes the tile safe without target binding.
3. **The broker authenticates the host** as in the proof of concept (image path, LocalSystem token, system
   integrity, session, signature), and keeps the process handle for the whole exchange so the process ID cannot be
   reused. Pipe ACL: SYSTEM only.
4. **A live attempt is recorded** (`observed`, then `verified`): session, the session's user, host facts, time. It
   expires after 60 seconds or when `consent.exe` exits, whichever is first. It authorizes nothing.
5. **The tile tells the user what to do**: "Choose No to close this prompt. Admin Access will open on your desktop."
   The module does not close the prompt (D5).
6. **When `consent.exe` exits**, the broker sends the per-session UI a `native_handoff` event. The UI opens the
   request form. The user names the program (or picks a catalog item) and the request continues as today, marked
   `source: uac_handoff` and linked to the attempt. Authorization rests entirely on the managed launch: the broker
   opens the file itself, hashes and scans it, the technician reviews that evidence, and the user chooses Run now.
7. **If the spike in J3 succeeds**, a later increment can prefill the form with the program Windows was asked to
   elevate, and show "unsupported, here is the alternative" for COM, Settings and packaged-app requests. A wrong
   prefill can only produce a wrong suggestion that the user sees and the technician reviews; it cannot authorize.

Rules that keep it inside D5 and safe inside `consent.exe`:

- Its own RMM policy switch (`jit.uac_handoff`, default off), separate from `jit.enabled` and `jit.qr_login`.
- Registered only on Windows builds the matrix certifies for hand-off (first: Windows 11 25H2).
- No network, files, registry writes or logging in the provider; every COM method under `catch_unwind` as in the QR
  provider; on any error or a broker that does not answer at once, it offers no tile.
- Never asks to be the default tile and never auto-submits.
- The broker rate-limits attempts per session, and a hand-off creates no case and no notification until the user
  files a request.

What it does not do: it does not learn the program, does not shorten the prompt, and does not elevate anything.
The matrix shows it as `handoff`, never as support.

### 4.4 What stays a feasibility gate

| Gate | What must be proved | Blocks |
| --- | --- | --- |
| G1. Target evidence | That a supported, documented interface supplies the program, inputs and requesting process before approval (J3 spike). | Prefilled hand-off; observation mode; any continuation |
| G2. Transaction correlation | That the evidence in G1 can be tied to the one `consent.exe` instance receiving the credential, with overlapping requests refused. | Any continuation |
| G3. Pre-execution binding | That the lease account can start only the approved image with the approved inputs (strict profile). | Any continuation |
| G4. Closure for native work | That work Windows started (no job object) can be found and ended by SID, and that this is verified per operation class. | Any continuation |
| G5. Administrator protection, domain and Entra joined devices, Windows 10, Server | The hand-off tile's behavior on each. Untested. | Hand-off on those configurations |

Continuation is not planned in this round. G1 is a research spike (J3). G2 to G4 depend on v2 Phase 4.

### 4.5 The capability matrix as a data model

**Where the truth lives.** The certification table is compiled into the broker: a row is certified by a code change
that cites lab evidence, recorded in a new `docs/jit-capability-matrix.md`. The broker combines the table with what
it finds on the device and reports the result. The server stores what the broker reports and holds no second copy.

**How it travels.** In the broker's signed `register` envelope, sent again whenever the result changes. Not in the
agent's inventory: the server refuses grants based on it, and the agent is not trusted for authorization (D2). The
agent keeps reporting only whether the module is installed.

```json
"capabilities": {
  "v": 2,
  "matrix_rev": "2026.12.1",
  "os": { "build": "10.0.26200.7840", "arch": "x86_64", "product_type": "workstation" },
  "security": { "admin_protection": false, "uac_user_prompt": "credential_secure_desktop",
                "enumerate_admins": true, "app_control": "off", "applocker": "off",
                "credential_guard": false, "lsa_protection": false, "hvci": true,
                "other_credential_providers": 0 },
  "providers": { "scan": { "engine": "defender", "on_demand": true },
                 "enforcement": { "profile": "baseline", "rev": 1, "strict": false } },
  "routes": {
    "fixed_task":       { "state": "certified",   "adapter_rev": 1 },
    "managed_launch":   { "state": "certified",   "adapter_rev": 1, "identity": "temp_account" },
    "native_uac":       { "state": "handoff",     "adapter_rev": 1, "reason": null },
    "technician_login": { "state": "certified",   "adapter_rev": 1 }
  },
  "surfaces": [
    { "surface": "context_menu", "detected": "explicit", "exact_binding": true, "broker_launch": true,
      "native_continuation": false, "execution_prevention": false, "closure_verified": true,
      "alternative": null }
  ],
  "is_vm": false, "offline": true
}
```

- Route `state`: `certified`, `handoff` (native only), `unsupported`, `off` (policy), with `reason` (`os_build`,
  `admin_protection`, `domain_controller`, `not_installed`, ...).
- `detected`: `explicit` (the user asked through the module), `prompt_only` (a UAC prompt was seen, its kind
  unknown), `classified` (kind known; needs G1), `no`.
- `alternative`: what the user is offered where the surface is unsupported (`managed_launch`, `catalog`,
  `technician`).

Initial content, from the v1 build and the proof of concept:

| Surface (v2 3.2) | Detected | Exact binding | Broker launch | Native continuation | Prevention | Closure verified | Offered instead |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Context menu "Run with IT approval", `.exe` and `.msi` | explicit | yes | yes | no | no | yes | |
| Admin Access app and catalog (apps, tasks) | explicit | yes | yes | no | no | yes | |
| Manifest elevation, explicit "Run as administrator" | prompt only (with hand-off) | no | yes, as a new managed launch | no | no | for the managed launch | managed launch |
| Windows Installer packages | prompt only | no | yes, single-file `.msi` | no | no | for the managed launch | managed launch or catalog package |
| Script hosts | prompt only | no | no (denied by default profile) | no | no | | catalog task |
| Application updaters that elevate themselves | prompt only | no | no (state cannot be recreated) | no | no | | catalog package |
| COM elevation, Settings, Control Panel | prompt only | no | no | no | no | | catalog task, technician |
| Packaged apps | no | no | no | no | no | | technician |
| Scheduled tasks, services | no | n/a | fixed tasks only (`service.restart`) | no | no | task result | catalog task |
| RDP | no | no | no | no | no | | console QR sign-in |
| Remote support tools | no | | | | | | a separate privileged route the module does not constrain |

**Server.** `jit_brokers.capabilities` keeps the v2 shape; a history table records each change. Evaluation and the
grant issuer refuse work whose route or enforcement the device does not report as certified (`unsupported_route`,
`enforcement_unavailable`). When a route goes from certified to anything else on a device with rules that need it,
the server records an event and raises an alert. The policy bundle gains `route_overrides` so a route can be switched
off for a range of Windows builds without shipping a new module.

**Portal.** The device's "Admin access" tab shows the routes and the surface table with reasons. A fleet page
(`/jit/capabilities`) shows devices by route state and lists rules that are inactive on some devices and why.

**Endpoint UI.** `hello.features` gains `uac_handoff`, and catalog items carry the route they will use.

## 5. Decisions I made

These are engineering choices within v2 and the standing decisions. Say so if any should go the other way.

1. **Keep the name "request"** in tables, API paths and UI for v2's "support case". Renaming it everywhere buys
   nothing. The contract will say request = case. New names are used for what is new: attempt, decision state,
   execution slot, access closure, disposal.
2. **Record states** (v2 14.3):
   - Request: `captured`, `evaluating`, `awaiting_approval`, `awaiting_confirmation`, `approved`, `denied`,
     `canceled`, `superseded`, `expired`. It stops at `approved`; what happens afterward is on the other records.
   - Decision: `redeemable`, `reserved`, `spent`, `expired`, `revoked`.
   - Attempt: `observed`, `verified`, `waiting`, `ready`, `canceled`, `stale`, `expired`.
   - Grant: `issued`, `consumed`, `invalidated`, `expired`.
   - Lease: `starting`, `active`, `closing`, `access_closed`, `closure_unverified`.
   - Disposal (on the lease): `not_required`, `pending`, `retrying`, `complete`, `intervention`.
3. **The Run now protocol.** Run now creates an attempt on the broker, which re-verifies the file and keeps that
   handle. The broker sends `attempt`; the server checks the decision is redeemable, reserves its slot and issues a
   grant bound to the attempt, valid for at most 60 seconds and never past the decision's deadline. The broker
   verifies, journals consumption and launches. A grant that was not used is released only on the broker's signed
   word that it journaled the grant as void (`grant_state`), or that it was consumed. With no answer the slot stays
   reserved and the decision ends as "execution unconfirmed"; nothing is reissued on a guess.
4. **Automatic and offline rules stay local** (D13, D14): the broker records a local decision, attempt and
   consumption and reports them. No round trip is added there.
5. **Technician Mode launches chosen in the portal go through an attempt too.** The server sends a launch intent,
   the broker measures the file and reports the manifest digest, and the grant binds that digest. An item without a
   pinned digest still needs the technician, but the grant and the audit record now name exactly what ran.
6. **Manifest v2** adds route, identity class, adapter revision and closure contract to the digest. Child policy and
   required enforcement stay grant fields, because policy sets them at decision time, after the manifest exists.
7. **Access closed** means: the job is empty or the account's processes are gone, its sessions are logged off, the
   account is disabled and out of Administrators, its logon rights and desktop access are removed. **Disposal** is
   deleting the account, its profile, the staging folder and the lease task. This amends D21, which made
   "verified" wait for the SID to be gone; v2 12.5 changes that explicitly. A disposal backlog gets a minor alert
   that escalates if it is still open after 7 days.
8. **Revocation of signing certificates** is checked from the local cache only, so the broker still opens no network
   connection (D1). The signature evidence gains `revocation`: `good`, `revoked`, `not_checked`, `offline`, and
   `source`: `embedded` or `catalog`. A cached revocation makes the signature `invalid`.
9. **No dual protocol.** The server will not issue grants to a broker that still speaks the v1 contract; it reports
   "module update required". Only the dev server and lab machines run the module today.
10. **Certification is per Windows feature release** (for example 25H2), not per monthly build, with the bundle's
    `route_overrides` as the quick way to turn a route off after a bad update.
11. **A grant waits for acknowledgement** simply: the issuer defers while the device has not acknowledged the
    newest policy revision the server sent it, for up to 10 seconds, then refuses with a reason the technician can
    read.
12. **The 14-day pilot expiry** applies to rules drafted from a request from now on. Published rules are not
    touched.
13. **Offline rules** get an explicit `start_by` and `finish_by` in the bundle (the lease deadline is capped by
    `finish_by`) and a launch count per rule and bundle revision, default 10.
14. **The contract documents have one owner.** Workstream 0 writes them before any other code; later sessions do not
    edit them and record deviations in a notes file that the last workstream reconciles.

## 6. Decisions for the maintainer

Each has my recommendation. Nothing in section 7 that depends on one starts before it is answered.

**Answered 2026-12-07: The maintainer approved all seven as recommended.** J1 and J2 were then superseded by revision S2 (see
S2.8, U17 and U19); J3 to J7 stand, and J3's open point is settled: The maintainer approved using R1's findings in the product
(S2.8, Q5). In short:

- J1: build the hand-off; continuation stays uncertified.
- J2: D5 is reworded to allow one optional tile, behind its own policy switch, off by default.
- J3: the research spike R1 is approved (throwaway VM, no product code). Whether an interface declared in the SDK
  without reference pages counts as documented is decided when R1 reports. WS5 starts after R1 reports.
- J4: Run now needs the server.
- J5: presence-loss closure is a setting: 120 seconds for Technician Mode, off for QR sign-in.
- J6: the elevation provider ships as a fourth module file; the agent release that knows it is 0.1.26.
- J7: the out-of-scope list in section 9 stands.

**J1. Accept that native UAC continuation is not certifiable now, and build the hand-off as the native route's first
increment?**
Recommendation: yes. It is the part of v2 3.2 that the evidence supports, it is the fallback v2 3.1 prescribes, and
it never returns a credential. The alternative is to keep native UAC untouched, as the proof of concept recommended,
and build only the lifecycle and matrix changes.

**J2. Reword D5 to allow one optional tile in the elevation prompt?**
Today D5 says native prompts are "left alone". The tile adds a "More choices" entry; it cannot be pre-selected, never
blocks or delays the prompt, and the password option is unchanged. Recommendation: yes, behind its own policy switch
that is off by default, with D5 reworded to "the module never denies, delays, answers or pre-empts a native prompt;
when policy turns it on, it adds one optional choice".

**J3. Approve a short research spike on the SDK's UAC antimalware provider interface?**
A throwaway VM and a research branch, as for the proof of concept; no product code. It answers gate G1: is a
third-party provider called, in which process, when, for which operations, with which fields, and what happens to
elevation when the provider fails. It also needs your ruling on principle: does an interface that is declared in the
public SDK but has no reference pages count as a "documented platform contract"? Recommendation: approve the spike
and decide on the principle with its results in hand. Build the hand-off after it reports, because the result
decides whether the hand-off can name the program. If you would rather not put code inside the Application
Information service under any result, say no and the hand-off is built without prefill.

**J4. Run now will need the server.**
Under v2 the approval no longer delivers a grant; the grant is issued when the user chooses Run now. A device that
goes offline between approval and Run now cannot start the work until it is back and the approval is still valid.
Automatic and offline rules are not affected. Recommendation: accept; it is what v2 5.2 step 7 asks for.

**J5. Close a broad session after two minutes without contact?**
v2 17 says a high-risk session begins closure at the two-minute limit. A technician signed in by QR to repair the
network would be logged off two minutes after unplugging it. Recommendation: make it a setting; default 120 seconds
for Technician Mode; default off for QR sign-in, where the local hard deadline (30 minutes) already bounds the
session. Tell me if you want v2's default for both.

**J6. A fourth module file.**
Recommendation: ship the elevation provider as its own DLL (`itkj_jit_elevprov.dll`) so that what runs inside
`consent.exe` is small and changes only when it must. That makes a complete module build four files instead of
three, and needs an agent release (0.1.26) that knows the fourth. The alternative is a second class inside the
existing provider DLL: no agent or release changes, but the QR code would also sit inside `consent.exe`, and every
QR change would touch a file loaded into every elevation prompt.

**J7. Confirm what stays out of this round** (section 9): strict pre-execution enforcement, the mobile app, a
separate evidence worker process, reopening a denied request, observation mode, Windows 10, Server, ARM64 and
domain-joined certification of the hand-off.

## 7. Workstreams

*S2.7 is the current list, order and effort table. The descriptions below still apply to WS0 to WS4 and WS6 to WS8,
with S2.7's additions. WS5 below describes the fallback; the native route's WS5a and WS5b are in S2.7.*

Order: **WS0 lands first, alone.** Then WS1 to WS7 run in parallel, each in its own worktree cut from WS0's commit
on an integration branch (`jit-v2`). WS8 integrates. R1 (the J3 spike) can run alongside WS0 to WS4; WS5 starts when
R1 has reported and J1, J2 and J6 are answered.

File ownership is exclusive. WS0 creates every new file, call site, route registration, enum variant and stub that
later sessions need, so that each later session fills in bodies inside its own files. A session that needs a change
in a file it does not own asks the coordinating session.

| WS | Goal | Effort | Lands |
| --- | --- | --- | --- |
| 0 | Contract and shared types | xhigh | first |
| 1 | Server lifecycle: attempts, decision states, slots, grants v2, closure and disposal | xhigh | parallel |
| 2 | Server policy and capabilities | high | parallel |
| 3 | Broker core: closure split, attempts and grants v2, offline and presence | xhigh | parallel |
| 4 | Broker evidence and capability report | high | parallel |
| 5 | Native UAC hand-off | xhigh | parallel, after R1 and J1, J2, J6 |
| 6 | Per-session UI | medium | parallel |
| 7 | Web | high | parallel |
| 8 | Integration, lab verification, contract reconciliation | high | last |
| R1 | Research spike: target evidence (J3) | xhigh | independent |

### WS0. Contract and shared types

- **Goal.** One written contract for everything below, and the shared types on both sides, with behavior unchanged.
- **Owns.** `docs/jit-admin.md`, `docs/agent-protocol.md`, `docs/api/jit.md`, the JIT lines of `docs/api/rmm.md`,
  new `docs/jit-capability-matrix.md`; `agent/crates/jit-common/src/**`; `agent/crates/jit-broker/src/wire.rs`.
  While it is the only session running, it also makes the compile-keeping edits and stubs in other files.
- **S2 note.** The native items below (hand-off decision, `native_handoff`, `handoff_attempt`, `uac_handoff`, the
  pipe with no credential message) are replaced by "Contract additions" in S2.4. WS0 writes the native route
  contract, and keeps the hand-off as a short, clearly marked fallback variant.
- **Contract changes.** New decisions D22 to D30: routes; request, attempt, decision, grant, lease; manifest v2;
  access closure and disposal (amends D21); capability matrix; native hand-off (amends D5, if J2); evidence states;
  rule combination; offline bounds and presence. Scope table row "Native UAC interception" becomes "Hand-off tile
  (optional); continuation not certified". Frames:
  - Broker to server: `register` with capabilities v2 and `proto: 2`; `request` with `route`, `manifest_version`,
    `handoff_attempt`; new `attempt`, `attempt_update`, `grant_state`, `native_attempt`; `lease` with `route`,
    `logon_id`, `access` (state and each check) and `disposal`.
  - Server to broker: new `decision` (state, `approved_at`, `redeem_until`, `slot_id`, limits), `launch_intent`,
    `grant_query`; `grant` v2 (`attempt_id`, `slot_id`, `route`, `adapter_rev`, `identity`, `enforcement_rev`,
    evidence constraints).
  - UI pipe: request view with `route`, `approval_expires_at`, `next_action`, access and disposal states; the v2
    state names; event `native_handoff`; `request_app` with `handoff_attempt`; `features.uac_handoff`.
  - New elevation pipe `\\.\pipe\itkj-jit-elevate` (section 4.3), with no credential-bearing message.
  - Policy key `jit` gains `uac_handoff`; the module package gains `jit_elevprov` (if J6); inventory `jit` gains
    `elevation_provider`.
  - Settings: `attempt_grant_s` 60, `native_attempt_s` 60, `pilot_rule_days` 14, `presence_loss_close_s`.
  - Reason codes: `stale_attempt`, `unsupported_route`, `consumer_mismatch`, `execution_unconfirmed`,
    `access_closure_unverified`, `disposal_pending`, `scan_pending`, `approval_expired`, `update_required`;
    `cleanup_pending` retired.
- **Migrations.** None.
- **Tests.** Serialization round trips for every new type in Rust and Go against shared JSON samples in the
  contract; a second signed-statement test vector for grant v2; the workspace and `go vet ./... && go build ./...`
  stay green.
- **Lab.** None.
- **Security review.** Yes, by Fable, before WS1 to WS7 start: the Run now protocol, slot reservation and release,
  what each signature covers, and the elevation pipe.

### WS1. Server lifecycle

- **Goal.** The server keeps request, attempt, decision, grant and lease as v2 describes and never lets one decision
  run twice.
- **Owns.** `server/internal/jit/`: `requests.go`, `api_requests.go`, `issuer.go`, `gateway.go`, `leases.go`,
  `workers.go`, `techmode.go`, `qr.go`, `events.go`, `signed.go`, `jit.go`, `optout.go`, and their tests
  (`jit_integration_test.go`, `optout*_test.go`, `signed_test.go`).
- **Work.** Approval creates a redeemable decision and sends `decision`, no grant. `attempt` handling: validate
  against the request's manifest and requester, reserve the slot, issue the attempt-bound grant. Grant expiry asks
  the broker (`grant_query`) before releasing a slot. Repeat requests inside the window attach to the decision
  (gap 7). Technician Mode launches through `launch_intent` (gap 40). Lease closure and disposal stored and alerted
  separately: `jit:lease:<uid>` becomes the access incident (critical), new `jit:disposal:<uid>` is maintenance
  (gap 27). `native_attempt` stored and linked when a request names it. Refuse v1 brokers with `update_required`.
  A Go list of reason codes. Sign-in refused under the strict guardrail (gap 41). Ticket notes and audit entries for
  the new transitions.
- **Migration.** `0160_jit_v2_lifecycle.sql`: `jit_attempts`; `jit_decisions` gains `state`, `approved_at`,
  `redeem_until`, `slot_id`; `jit_grants` loses the unique index on `decision_id`, gains `attempt_id` and `slot_id`,
  a partial unique index "one `issued` grant per slot", and the new state names; `jit_requests` gains `route`,
  `manifest_version`, `revision`, with old states mapped; `jit_leases` gains `access`, `disposal_state`, `disposal`,
  `logon_id`, with `closed` and `cleanup_pending` mapped.
- **Tests.** Integration tests for v2 22.5 items 42 to 44 (a closed prompt leaves a case and no credential; two
  attempts, late decisions, duplicate delivery, replacement and retry cannot spend one slot twice; a grant for one
  route, identity or enforcement cannot be redeemed for another), item 53 (closure and disposal reported
  separately), concurrent approve and deny, attach inside the window, and the state migration on a copy of real
  rows.
- **Lab.** None of its own; exercised in WS8.
- **Security review.** Yes: issuer, slot transactions and races, `grant_query` handling.

### WS2. Server policy and capabilities

- **Goal.** Rule evaluation follows v2 8.3 exactly, and the server stores, enforces and serves the capability matrix.
- **Owns.** `server/internal/jit/`: `eval.go`, `eval_test.go`, `rules.go`, `api_rules.go`, `bundle.go`, `config.go`,
  `catalog.go`, `api_admin.go`, `emergency.go`, `capabilities.go` (stub from WS0) and new tests.
- **Work.** Fixed precedence and intersected limits in place of the conflict branch; "conflict" kept only for
  incompatible identity, route or persistence requirements (gaps 35, 36). Rules gain a required route; evaluation
  refuses a rule whose route or enforcement the device lacks. Pilot expiry (gap 38). Certificate thumbprints of 64
  characters for any rule that can approve, and a check that a signer-only rule can never approve automatically
  (gap 15). The issuer's wait for acknowledgement is exposed to WS1 as one function (gap 39). Capabilities v2
  parsing with the old flat shape mapped, history, change events and the alert, `route_overrides`, offline
  `start_by`, `finish_by` and launch count in the bundle (gap 33), `GET /jit/capabilities`, and the capability block
  of `GET /jit/devices/{id}`. Child policy under the baseline is marked "observed, not enforced" in evaluation
  results and the decision record (gap 29).
- **Migration.** `0161_jit_v2_policy.sql`: `jit_capability_history`; `jit_brokers.capabilities_rev`;
  `jit_rule_revisions` gains `route` and `pilot`.
- **Tests.** Unit tests without a database: every pair of review and confirmation actions, results unchanged under
  any ordering of rules and groups (item 50); a rule requiring a missing capability is inactive, and policy
  activation waits for acknowledgement (item 54); pilot expiry; thumbprint rules; bundle offline fields.
- **Lab.** None.
- **Security review.** Yes: the evaluation diff and its precedence tests.

### WS3. Broker core

- **Goal.** The broker implements attempts and grants v2 and reports access closure separately from disposal.
- **Owns.** `agent/crates/jit-broker/src/`: `broker/{mod,ui,lease,server,model,techmode,agent,login}.rs`,
  `grant.rs`, `manifest.rs`, `journal.rs`, `policy.rs`, `cleanup.rs`, `supervisor.rs`, `outbox.rs`, `clock.rs`,
  `store.rs`, `keys.rs`, `main.rs`, and `sys/{token,launch,accounts,desktop,profile,procs,sessions,idle,tasks,time,run,service}.rs`;
  `agent/crates/jit-broker/README.md`.
- **Work, in two commits.**
  - *3a, closure.* Split the closure result into access checks and disposal steps (gap 27); the lease envelope
    carries both and the receipt (gap 28); retries of disposal no longer keep the lease "unverified"; the supervisor
    and sweep report the same split; token checks for elevation type, integrity and Administrators membership, and
    the logon ID journaled (gap 21).
  - *3b, attempts.* Run now, `decision`, `attempt`, grant v2 verification with attempt and slot binding, journal
    records for attempts and voided grants, `grant_state` answers (decision 3); manifest v2 (gap 14);
    `launch_intent` for Technician Mode (gap 40); offline `start_by`, `finish_by` and launch count (gap 33);
    presence-loss closure per J5 (gap 32); the grant's `child_policy` read and reported as observed.
- **Migrations.** None on the server. The journal format gains record kinds; an update drains leases first, as
  today, and the new broker must read an old journal.
- **Tests.** Unit tests for grant v2 checks, the attempt state machine, manifest v2 vectors shared with the
  contract, journal replay with a crash at every step between attempt and launch, closure classification from step
  sets, offline bounds. Covers v2 22.5 items 43, 44, 48, 49, 52, 53 and 55 on the endpoint side.
- **Lab** (Windows VM, with your go-ahead as before): approve, Run now, launch, close; Run now with the server
  unreachable; kill the broker between consumption and launch and after launch; a profile held open so disposal
  fails while access closure verifies; a session that cannot be logged off; a module update with a lease open;
  Technician Mode pause and presence loss.
- **Security review.** Yes, full: grant consumption, journal, closure classification, token checks.

### WS4. Broker evidence and capability report

- **Goal.** Evidence says exactly what was checked, and the broker reports the capability matrix.
- **Owns.** `agent/crates/jit-broker/src/evidence/**`, `sys/fs.rs`, `sys/platform.rs`, `trust.rs`,
  `broker/caps.rs` (stub from WS0).
- **Work.** Signature `revocation` and `source` (decision 8, gap 17). Scans run while the verification handle is
  held, and the scan record carries the SHA-256 and file identity it covered; a result for other content is not
  reused (gap 18). `quarantined` reported as unknown (gap 19). The capability report: certification table, security
  configuration detection (Administrator protection, UAC prompt behavior, App Control, AppLocker, Credential Guard,
  LSA protection, memory integrity, other credential providers), route states and reasons, surface rows.
- **Migrations.** None.
- **Tests.** Unit tests for signature state mapping (valid, invalid, unsigned, revoked, offline, embedded and
  catalog; item 46), scan binding and the "installed and healthy is not a scan" cases (item 47), matrix
  computation from platform facts.
- **Lab.** A signed file with altered content; a catalog-signed Windows file; a file whose signing certificate is
  revoked in the local cache; the EICAR test file; Defender off; the capability report on the lab machine compared
  with its real configuration, with Administrator protection on and off.
- **Security review.** Yes, focused: signature and scan semantics.

### WS5. Native UAC hand-off (fallback only; see S2.7 for WS5a and WS5b)

- **Goal.** Section 4.3, off by default, certified for Windows 11 25H2.
- **Owns.** New crate `agent/crates/jit-elevprov/**`; `agent/Cargo.toml`; in the broker `callers.rs`,
  `broker/pipes.rs`, `sys/pipe.rs`, `broker/elevate.rs` (stub from WS0), `install.rs`, `sys/reg.rs`, `paths.rs`;
  the agent's `agent/crates/agent/src/jit/**`, the `jit` parts of `agent/crates/common/src/policy.rs` and
  `protocol.rs`; `agent/README.md`; on the server `server/internal/rmm/jit_module.go`, `library.go`, `jit_pe.go`,
  `signing.go` and their tests.
- **Work.** The provider (tile only in `consent.exe`, credential-dialog scenario only, never a credential). The
  elevation pipe and the attempt registry. Host verification shared by both pipes: image, token user, integrity,
  session, signature, and the process handle kept for the connection; the same hardening for the QR sign-in pipe
  (gap 50). Registration under the `uac_handoff` switch and only on certified builds; repair and uninstall. The
  fourth release component through the agent, the server's release handling and the policy key (J6). The
  `native_handoff` event to the session UI and the `native_attempt` envelope.
- **Migration.** `0162_jit_elevprov_release.sql`: the release component check and release history accept
  `jit_elevprov`.
- **Tests.** Unit tests for the host verdict from fact sets (the proof of concept's table as fixtures), the attempt
  registry and its rate limit, the provider's state machine through a test seam as the QR provider has. Covers v2
  22.5 items 41, 42 and 45.
- **Lab.** A throwaway clone first, never first on the agent test device. The tile appears under "More choices"
  for a standard user and nowhere else (sign-in screen, an ordinary credential dialog, a secure credential dialog);
  the password option stays pre-selected and works; "No" opens the request form; closing the prompt any other way
  does not break anything; impostor clients and a self-loaded provider get nothing; the broker stopped or the
  switch off means no tile; Administrator protection on; a crash injected into the provider leaves the prompt
  usable; update and uninstall while a prompt is open; ten prompts in a row.
- **Security review.** Yes, full, before any lab machine other than the throwaway clone: everything loaded into
  `consent.exe`, the pipe, the host verification, denial-of-service paths.

### WS6. Per-session UI

- **Goal.** The user sees the new states and deadlines and gets the hand-off window.
- **Owns.** `agent/crates/jit-ui/**`.
- **Work.** State names and texts: approved with "approval expires in", approval expired as distinct from request
  expired, "ready", "started", "access ended", "access ended; cleanup continues" (disposal), "access could not be
  confirmed ended" (gap 9). Run now waiting on the server and its failure texts. The `native_handoff` event opens
  the request form with a short explanation. Catalog items show their route where it matters.
- **Migrations.** None.
- **Tests.** Unit tests in `model.rs` and `text.rs` for every state and timer text.
- **Lab.** Walked through in WS8 with keyboard only, high contrast and a screen reader (v2 11).
- **Security review.** No; ordinary code review. It decides nothing.

### WS7. Web

- **Goal.** The portal shows what v2 10.1 and 24 ask for.
- **Owns.** `web/src/pages/jit/**`; `web/src/pages/automation/policy/sections/AdminAccess.tsx`;
  `web/src/pages/automation/admin/{AgentUpdateDialogs,BuildFiles}.tsx`; the JIT tab mount in
  `web/src/pages/rmm/DevicePage.tsx`.
- **Work.** Request page: route, attempt status, decision state with its deadline, the user's next step, lease
  length and the closure promised, "observed, not enforced" beside child policy (gaps 29, 42). Queue and leases:
  the new states; "Access incidents" and "Disposal backlog" as separate views with a closure receipt on the lease
  (gaps 27, 28). Device tab: routes and surface matrix with reasons (gap 43). New fleet page `/jit/capabilities`.
  Rule editor: required route, pilot expiry and its review prompt, 64-character thumbprints. Settings: the four new
  values. Policy editor: the `uac_handoff` switch with a plain description of what it adds to the prompt. Build
  upload: the fourth file. `devMock.ts` updated to the v2 shapes.
- **Migrations.** None.
- **Tests.** `npm run build` and type checks; the mock covers every new state.
- **Lab.** Checked against the dev server in WS8.
- **Security review.** No; ordinary code review, with attention to rendering untrusted file and signer text as
  plain text.

### WS8. Integration, lab verification, contract reconciliation

- **Goal.** One branch that builds, passes, matches its contract and has been seen working.
- **Owns.** Merges, version numbers, the contract documents again (reconciling recorded deviations), READMEs,
  `docs/jit-capability-matrix.md` (first certification entries with their evidence).
- **Work.** Merge order WS2, WS1, WS4, WS3, WS5, WS6, WS7. Full test runs, including the integration tests against
  a throwaway database. The lab steps of WS3, WS4 and WS5 end to end on the lab machine through the dev server,
  only after you approve touching them. A final cross-component security review by Fable: replay, two attempts on
  one slot across server and broker, changed route or enforcement, v1 broker against v2 server.
- **Security review.** Yes, the final one.

### R1. Research spike: target evidence (only if J3 is yes)

- **Goal.** Answer gate G1 with measurements, and state plainly what is documented and what is not.
- **Owns.** A research branch: `agent/research/uac-target-evidence/**` and `docs/research/uac-target-evidence.md`.
  No product files.
- **Questions.** Is a third-party UAC provider called at all on Windows 11 25H2, how is it registered, and what
  must its signature be? In which process and as which account does it run? Is it called before `consent.exe`
  starts? For which operations (program, Windows Installer, COM, packaged app, auto-elevated)? Are the fields
  complete and exact? What happens to elevation when the provider is slow, fails or crashes? How do calls and
  `consent.exe` instances line up when two requests overlap? Does it coexist with Defender's own provider? Behavior
  with Administrator protection.
- **Lab.** A throwaway clone, removed afterward, as for the proof of concept. The provider always answers "not
  detected" and never blocks.
- **Security review.** Yes, of the report's conclusions, before anything is built on them.

## 8. Risks

1. **Code inside `consent.exe`.** A fault in the elevation provider affects every elevation prompt on devices
   where the switch is on. Kept small by: a separate tiny DLL, no credential path, panics contained, off by
   default, registered only on certified builds, a bundle override to turn it off, and a full review before it
   reaches a real machine.
2. **The hand-off may be little used.** The tile sits behind "More choices" and cannot name the program without
   G1. Its cost should stay small; that is the reason to run R1 first and to keep WS5 separable.
3. **The research lead may tempt building on an interface Microsoft does not describe.** R1 produces a report and a
   decision, not product code.
4. **Run now depends on the server** (J4). A flaky connection turns "approved" into "cannot start yet". The UI must
   say so plainly, and the five-minute window may need to be longer for some tenants; it is a setting.
5. **State migration.** Rows on the dev server carry the old combined states. The migration maps them, and is
   tested on a copy first. Brokers on the old contract get no grants until updated (decision 9).
6. **Reclassifying disposal failures could hide a real problem.** A lease is "access closed" only when every access
   check passed; disposal backlogs alert and escalate after 7 days.
7. **Seven parallel sessions can drift from the contract.** WS0 fixes types and stubs first; deviations are written
   down, not improvised; WS8 reconciles and a final review reads across components.
8. **Certification per feature release can be broken by a monthly update.** The bundle override is the fast switch;
   the matrix history shows when a device's report changed.
9. **The plan is large.** If it must be cut, WS5 and R1 can be dropped or postponed without affecting WS0 to WS4,
   WS6 and WS7 (the hand-off pieces in WS0, WS6 and WS7 are small and inert without WS5).

## 9. Out of scope

- *(Replaced by S2: credential release to the verified Windows prompt is now in scope.)* Out of scope for the native
  route: workflow policies (AppLocker, App Control), an LSA authentication package, a driver (U10, U11).
- **Strict descendant enforcement** (App Control, AppLocker or a driver): v2 Phase 4. Rules that require it keep
  failing closed.
- **Same-user elevation.** Not offered; v2 3.3 keeps it a separately proven extension.
- **A separate low-privilege evidence worker process** (v2 4.1). The parsers are memory-safe and unit-tested;
  moving them out is hardening for a later round.
- **Reopening a denied request** as a linked revision (v2 10.4), **installer continuation after a restart**
  (v2 7.4), **durable outcome records** beyond today's change receipts.
- **Observation mode** and per-kind detection of native prompts: needs G1.
- **Mobile app and push**, rollout rings, customer co-signing, offline rescue, block-execution enforcement, other
  scan engines, signed PowerShell task packages: unchanged from the v1 build's "later" column.
- **Certification of the hand-off** on Windows 10, Windows Server, ARM64, domain-joined and Entra-joined devices,
  and on an administrator's own prompt under Administrator protection: untested, reported unsupported until tested.
- **Lab machines, the dev server and other branches**: nothing in this plan was run or changed on them. Lab steps
  happen in the workstreams, with approval, as before.
