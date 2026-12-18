# Native UAC credential release: prototype gates (P-phase)

Date: 2026-12-07/08. Status: research, not a product change. Plan: S2.5 of `docs/plans/jit-design-v2.md` (branch
`jit-v2`) with the maintainer's answers Q1 to Q5 (plan commit `15db6a7`). Code:
[`agent/research/native-uac-proto`](https://github.com/Slopapalooza/it-kajigger/blob/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/agent/research/native-uac-proto/README.md), removed from the
repository after commit `82c52e6f`; the links to it point at that commit.

Question: can our tile in a standard user's own UAC prompt wait for IT's approval, then give Windows a temporary
administrator's credential so that the original elevation continues, without ever making password elevation worse?

This is the final report of the prototype phase. P0 to P3 and P1t were measured first and sent to the gate review as
an interim report (commit `9cb75a9`); P4, P6 and P7 followed on the same clone, with the stub broker extended for
closure options and lab faults (the tile unchanged). P5 (failure survival) is outside the prototype by design. The
gate review (go, with conditions) asked for nine reruns, R1 to R9; their results and the corrections it asked for
are in this version ("Reruns after the gate review", and "gate review correction" where a statement changed).

## Answers

| Gate | Result | Numbers |
| --- | --- | --- |
| **P0. Password elevation with the module installed** (hard) | **Pass** | 360 of 360 password elevations in every condition (broker running, broker stopped, observer killed mid-prompt, each of 28 COM methods forced to fail, provider file missing); the password option was selected first in 360 of 360; median time to a usable prompt 272.9 ms without the provider, 282.2 ms with it (+9.4 ms; the budget is 100 ms). |
| **P1. Continuation** (hard) | **Pass** | 10 of 10 for each target: `runas` with a waiting caller (exit code returned), a manifest program from Explorer, a per-machine `.msi`, `services.msc`. The program Windows starts for the original request runs as the temporary account; nothing is relaunched; one release per "Yes". 5 status changes without input in 10 of 10. |
| Continuing without a second click (Q2, measured, not a gate) | **Works, and only when allowed** | 10 of 10 continued 4.0 s after the user's "Yes" with a 3 s approval; 0 of 5 fired when the user had moved to the password option, 0 of 5 when the user never pressed "Yes". |
| **P1t. Wait length** (hard) | **Pass** | Approval 5 s, 60 s and 110 s after the user's "Yes" continued (exit code 42, one release each). Windows closes the prompt by itself about 122 s after the user's last input in it (122.0 to 122.2 s where timed to the millisecond; the same with our tile never touched and with the provider unregistered, R3; a click at 90 s moved it to 212 s; a keyboard "Yes" and pointer movement restart the count too, R4; our status updates do not extend it). 13 of the 14 prompts left waiting in P1t fit this; the other, clicked 0.9 s in, closed 122 s after it opened, and 10 reruns of that case did not repeat it (R7; gate review correction). Approvals at 130 s, 5 min and 15 min found the prompt gone; approvals at 118 s still continued (R5). The caller then gets 1223, as for "No"; the broker saw the exit 10 to 13 ms later. `native_wait_s` must go under the limit: 100 s from the "Yes" (recommended). |
| **P2. Consumer verification** (hard) | **Pass** | 0 deliveries in 21 runs across the plan's 9 negative cases, including the secure credential dialog (`LogonUI.exe`, which matches `consent.exe` on user, integrity, session and signature) and impostors running as LocalSystem in the console session. 98 of 98 genuine prompts verified at first contact, 83 of 83 at release (105 and 90 with the smoke runs just before P1). Program, Windows Installer, COM elevation and packaged-app requests all arrive as `consent.exe` under the Application Information service; Windows consumed the credential in each. |
| **P3. Observation** (minimum hard) | **Minimum: pass. Full: pass, with one side effect** | Name and publisher read in 20 of 20 program prompts (`displayed`). With "Show more details" opened by the observer: path read, file hashed, publisher consistent in 20 of 20 (`identified`); our tile stayed selected and the window did not move in 20 of 20; password and tile both still worked (10 of 10 each). Side effect: opening moves keyboard focus to the link; keyboard users still reach everything (R6). After the review: the path shown is the requester's command line, which a program can point at a file that does not run (R2), so `identified` cannot decide an automatic approval. |
| **P4. Release allowance** (not a stop) | **Recorded; pass** | One approval never gave two sign-ins (31 prompts: double "Yes" when sending and after approval, leaving the tile and coming back, "No" after approval, denial, a rejected credential). `consent.exe` calls `GetSerialization` once per "Yes" that reaches the dialog and never calls `ReportResult`. A rejected credential leaves the prompt open on Windows' password option for the temporary account; choosing our tile again made a new attempt that continued (5 of 5). |
| **P6. Authentication and closure** (not a stop) | **Pass** | Sign-in seen within 2 s in 20 of 20 (393 ms median, max 620 ms); no false positive in 10 of 10 rejected credentials (account disabled, wrong password); closing at the first process broke 0 of 20 runs. |
| Closing at sign-in (asked for this phase, measured) | **Safe: breaks nothing** | Closed 496 ms after release (median; 453 to 695 ms), before any process as the account, in 64 of 64 runs; all four P1 targets still did their work, whether the account was disabled, given a new password, or both. Recommended trigger, with first process and `native_auth_s` as backups. |
| **P7. Workflows** (not a stop) | **Pass: 6 the same, 1 difference recorded** | Same as the real-administrator control: `.msi`, installer with a second elevated process, spooler restart in `services.msc`, driver package, updater in the user's profile, two prompts 10 s apart. Different: per-user settings made while elevated are not kept (matrix row: unsupported, with an alternative). Completion was within 83 ms of the real end, 5.1 s late where the account's COM surrogate really outlived the console, or reported unknown (`.msi`, programs of a few milliseconds); never wrong. |

**Measured prompt wait limit:** **about 122 s after the user's last input in the prompt**, set by Windows (120 s plus
about 2 s to close), with or without our module (R3). An untouched prompt closes 122 s after it opens; a click, a
keyboard "Yes" and pointer movement over the prompt restart the count (P1t, R4, R7); our tile's status updates do not.
So the prompt stays open at least 122 s after the "Yes" that sent the request. The plan's `native_wait_s` of 120 s is
too close (the "still with IT" text appeared 2 s before the close): 100 s from that "Yes" is recommended, and
approvals 110 s and 118 s after it still continued (R5).

**Request kinds that arrive as `consent.exe`** (image `%SystemRoot%\System32\consent.exe`, LocalSystem, parent the
Application Information service, every time): program elevation (`runas` and manifest), Windows Installer, COM
elevation, packaged apps. None arrived any other way.

**Observation fields and how they are read:** program name, publisher and origin with nothing operated, as the text
blocks before the `ShowHideDetails` link, by position (they have no automation IDs); the path and command line only
after "Show more details" is opened, from the element with automation ID `ExpandedTextLine` ("Program location:").
COM elevation shows only a class ID there; for an `.msi` the name itself is the package path.

## What the product sessions must know

1. **Wait limit.** Windows closes the elevation prompt about 122 s after the user's last input in it (an untouched
   prompt 122 s after it opens), with or without our module (R3), and the caller gets 1223 exactly as for "No". A
   click, a keyboard "Yes" and pointer movement restart the count (R4); our status updates do not. Set
   `native_wait_s` under it, counted from the "Yes" that sent the request: 100 s (recommended) leaves the "still with
   IT" text 20 s on screen, and approvals up to 118 s after the "Yes" still continued (R5). A later approval waits for
   the user's next try. The product must never move the pointer or send other input to the prompt: a pointer move
   keeps it open.
2. **Packing.** Pack the credential as `KERB_INTERACTIVE_UNLOCK_LOGON` with message type 2 (`KerbInteractiveLogon`)
   and the Negotiate package, or with `CredPackAuthenticationBufferW` (flags 0, `DOMAIN\user`). Never message type 0,
   the SDK sample's form for the credential dialog: the elevation prompt rejects it with `0xC0000003`. A plain or a
   `CredProtectW`-wrapped password both work. Local accounts sign in through NTLM.
3. **Security log of a good release:** two 4624 events of logon type 2 (the split token) and one 4625 of type 11
   with `0xC000010B`. That 4625 is normal: Windows logs the same three for an administrator's typed password, with
   the provider registered or not (R3, 5 of 5). Alerting must not count it as a failed sign-in.
4. **Serialization calls.** `consent.exe` calls `GetSerialization` once per "Yes": the first "Yes" sends the request
   (the tile answers `CPGSR_NO_CREDENTIAL_NOT_FINISHED` and the prompt stays open), the "Yes" after approval gets the
   credential (`CPGSR_RETURN_CREDENTIAL_FINISHED`). Each released attempt made exactly one release request. With
   automatic continuation, Windows makes that second call itself after `CredentialsChanged`.
5. **No outcome callback.** `consent.exe` never called `ReportResult` in the whole run (0 calls against
   584 `GetSerialization` calls), after good and rejected credentials alike. A good sign-in
   shows as the account's logon session (about 400 ms after release); a rejected one as a 4625 for the account
   (about 350 ms after release) and a new provider instance in the same prompt (P4, P6).
6. **Sign-in detection timing** (P1 and P2, close at first process): the temporary account's logon session was seen
   398 ms after release (median; max 538 ms; n = 65), the first process as the account 807 ms after (median; max
   2.4 s). A 50 ms process sweep misses programs that end within milliseconds when nothing holds a handle to them (9
   of 10 short-lived programs started from Explorer were missed), and a Windows Installer install never has a process
   as the account. Closing the credential "at first process" therefore cannot be the only trigger: close at sign-in
   (item 17).
7. **Host exit** was seen 11.5 ms after it happened (median; max 77 ms; n = 66) by waiting on the host's process
   handle.
8. **A failed password re-creates the provider.** After a wrong password for another account in the same prompt,
   `consent.exe` creates our provider again (4 s later in the test). The new instance must start a new attempt; the
   old attempt is superseded and never released. The same happens when Windows rejects our released credential, and
   then `consent.exe` also hands that credential back to the new instance through `SetSerialization` (item 19).
9. **Session changes.** When the session disconnects, Windows closes the prompt itself and the caller gets 1223
   (canceled). The broker voided the attempt from the session state.
10. **Verification needs both image path and parent.** The secure credential dialog runs in `LogonUI.exe` as
    LocalSystem on the secure desktop of the user's session with a Microsoft signature: user, integrity, session and
    signature match `consent.exe`. Only the image path and the parent (`winlogon.exe`, not the Application
    Information service) tell them apart. Keep both checks.
11. **Status text.** Live updates work through `SetFieldString` from the dialog's thread. The text returned with
    `CPGSR_NO_CREDENTIAL_NOT_FINISHED` stays visible in red under the tile until the prompt ends.
12. **Automatic continuation** works by `ICredentialProviderEvents::CredentialsChanged` and then `GetCredentialCount`
    returning our tile as default with `pbAutoLogonWithDefault`. WS0's rule (only after the user's "Yes" on our tile,
    tile never left since) needs `SetDeselected` tracked from that "Yes" on; the prototype only checked "still
    selected" when approval arrived.
13. **Observer.** Read the prompt by position before `ShowHideDetails`, and details from `ExpandedTextLine`. Opening
    "Show more details" moves keyboard focus to the link (P3); keyboard users still reach everything (R6, item 26).
    An `.msi` prompt's program name is the package path; a COM elevation prompt shows a class ID, not a file. What
    the prompt says about the path cannot decide an automatic approval (items 24 and 25).
14. **The prompt appears on the secure desktop only when the requesting program is in the foreground.** Otherwise it
    waits as a flashing taskbar button, with or without our module. Support text should say so.
15. **Temporary account rights.** Denying network, remote desktop, batch and service sign-in did not get in the way
    of any elevation tested (S2.6's question).
16. **Elevated process parent.** Windows makes the elevated program a child of the original caller (for example
    `explorer.exe`), not of `consent.exe`; a COM elevation's surrogate (`dllhost.exe`) is started by the DCOM launch
    service. Process correlation should use the account's SID, not the parent.
17. **Close the credential at sign-in.** Disable the account and set a new random password as soon as its logon
    session appears (about 400 ms after release), with the first process and `native_auth_s` as later triggers.
    In P6 this broke none of the P1 targets (64 of 64) and closed the credential within 0.7 s for every request
    kind, including a Windows Installer install, where "first process" left it open for the full `auth_s`.
18. **Closing does not contain the work.** The elevated program runs on its token: after the account was disabled
    and its password changed it still started child processes as the account and wrote to `HKLM` and
    `C:\Program Files`. Only the lease end (ending the account's processes, removing the account) bounds it.
19. **After a rejected credential** (4625 about 350 ms after release: `0xC000006E`/`0xC0000072` disabled,
    `0xC000006D` wrong password, plus the usual type 11 `0xC000010B`), the prompt stays open on Windows' password
    option for the temporary account, by name, password field focused, with Windows' reason. `consent.exe` creates
    our provider again and passes our rejected credential to it through `SetSerialization` (password included): the
    tile must wipe it at once, may use only the account name to recognize the case, and should show what to do
    next. Choosing our tile again is a new attempt, a new approval and a new account (P4: continued in 5 of 5); the
    old approval gives nothing more.
20. **Repeated "Yes".** Each "Yes" that reaches the dialog is one `GetSerialization` call. Before approval the
    broker must treat repeats as the same request (one attempt, one request to IT); after release the prompt is
    gone before a double-click's second press (114 to 143 ms later) arrives. A denial leaves the prompt open with
    the denial text until "No", the password option, or the 2-minute limit.
21. **Completion states.** `ended` (no process as the account for `quiet_s`; within 83 ms of the real end, or
    later when a COM surrogate such as `dllhost.exe` really runs on, 5.1 s after `services.msc`), `running`,
    `no_process` (signed in but no process seen: unknown, the normal case for Windows Installer and for programs
    that live a few milliseconds) and `no_sign_in`. Say "finished" only for `ended`.
22. **Per-user settings and state** made while elevated go to the temporary profile and are lost at the lease end
    (P7). With a real administrator they go to that administrator's profile; neither reaches the user's. The
    matrix row says so and offers the alternative.
23. **Each approved attempt is its own account** in the prototype; two prompts 10 s apart made two temporary
    accounts at once. The product should decide whether a second prompt inside a running lease reuses its account.
24. **The prompt's "Program location:" line is the requesting program's command line, not the file Windows starts**
    (R2). The name and publisher come from the file Windows starts. A standard user's program can ask the
    Application Information service directly with an executable that differs from its command line; in 6 of 6 such
    runs the observer classed the request `identified` on the hash of the installed program while Windows started a
    changed copy from a folder the user can write, and in 3 of them the prompt looked exactly like a genuine request.
    Nothing read from the prompt may decide an automatic approval. Technician approval may show it, as what the
    prompt said.
25. **The arguments choose the work** (R1). `mmc.exe` with a console file, and `cmd.exe` or `powershell.exe` with a
    script, all in the user's Documents folder, were `identified` on the hash of the Microsoft-signed host. A rule
    must bind the exact arguments, and a host that runs what its arguments name is never approved by a rule. Windows
    showed command lines in full up to 30,056 characters.
26. **Keyboard after the observer's opening** (R6). From the "Hide details" link: Tab three times reaches "Yes", four
    times "No", twice the credential list; Enter on "Yes" sends the request and, after approval, continues; Down to
    an administrator's entry, Space, the password and Enter take the password route. Both routes worked 3 of 3.
27. **The broker's state rules hold against a genuine prompt** (R8): release requests from verified `consent.exe`
    processes for an attempt of another prompt, a superseded attempt or a released attempt were refused 15 of 15
    times, with nothing delivered.
28. **An administrator's own consent prompt never creates our provider** (R9). Lab Admin elevating at the console:
    20 of 20 the same with and without the provider registered, in outcome and in time ("Yes" on screen 253 and
    249 ms after the request, medians), and no tile instance at all. The module changes nothing for technicians
    elevating on their own computers.
29. **Drive-letter paths are per logon session; the same-file check must not trust them** (R2 N1). The same
    `T:\app.exe` named a decoy to the requester's session, the real file to the console session, and nothing to
    SYSTEM. WS5b's same-file check must canonicalize to a session-independent path (volume GUID or device path) and
    resolve it while impersonating the token that will launch the process, not SYSTEM or the interactive user; the
    post-start check (H26) must read the started process's image by handle, not by reopening the path string. Under
    the prototype's release-to-a-separate-account model such a path simply fails to launch (`ERROR_PATH_NOT_FOUND`),
    but the product must not rely on that.

## Lab and method

- **Machine.** VM 165 `kajigger-uac-proto` on the dev Proxmox host: a full clone of VM 161's `clean-install`
  snapshot, 6 GB of memory, 4 cores, Windows 11 Pro 25H2 build 26200.7840, UAC at its defaults (standard users are
  asked for credentials, the prompt is on the secure desktop). Nothing else was touched: not VM 161, 162 or 163, and
  not the maintainer's PC.
- **Accounts on the clone,** passwords generated there and never printed: `uacstd`, a standard user signed in at the
  console (automatic sign-in); `labadmin`, a second local administrator for the password path. `kjadmin` is the
  clone's existing administrator, used only over SSH to drive the lab.
- **Prototype** (`agent/research/native-uac-proto`, its own Cargo workspace): the credential provider (tile), a stub
  broker that creates real temporary administrators, the observer, and two lab-only helpers. The broker, the
  observer and the verification follow plan S2.4: the tile is offered only in `CPUS_CREDUI` inside
  `%SystemRoot%\System32\consent.exe`, does nothing until selected, and gets a credential only from a broker that has
  verified the pipe client from kernel facts and holds an approved attempt for that exact tile instance.
- **Lab hand.** A LocalSystem process on the console's secure desktop stands in for the user's hand: it waits for the
  prompt, reads it with UI Automation (like a user's eyes), clicks with real mouse input and types with real key
  input. It is never part of the product.
- **Requester.** A process running as `uacstd` in the console session starts what needs elevation and records what
  the caller gets back (process, exit code or Windows' error). UAC shows its prompt on the secure desktop only when
  the requesting program is in the foreground; otherwise the prompt waits as a flashing taskbar button. The
  requester therefore has a small window that the lab hand clicks first, as a user clicks a button in an app.
- **Gate scripts** run on the clone as LocalSystem (scheduled task `ITKJ-Lab-Run`) and write one JSON line per trial.
  Raw results, logs, screenshots and the scripts are in the shared notes folder (see Evidence).
- **Ctrl+Alt+Delete** (needed by the secure credential dialog in P2) came from Proxmox as a key press sent to VM 165
  only; software cannot produce it.
- **Matching logs to trials.** Windows reuses process IDs within minutes, so tile log lines are matched to a trial by
  process ID and time window, never by process ID alone.
- **Lab artifacts, not findings.** After the session-disconnect test the requester could no longer start programs
  (they failed with `0xC0000142`), so the lab agents were restarted before the next run. The first automated runs of
  the two credential-dialog cases in P2 did not reach our tile (the requester's own UI Automation sees only the frame
  of that dialog, and the secure one needs Ctrl+Alt+Delete); they were run again with the lab hand and Proxmox and
  only those runs count. The first P3 run did not find the details line (Windows inserts it above the link, where
  the observer did not look); it was stopped, the observer fixed and P3 run again in full.

## P0. Password elevation with the prototype installed (hard gate): pass

**What was run.** 360 password elevations by the standard user `uacstd`. Each one: the requester asks to start
`proto-target.exe` elevated, the lab hand opens "More choices", picks Lab Admin, types that account's password (read
from a file on the clone, never logged) and presses Enter. A trial passes when `proto-target.exe` runs as `labadmin`
with a high-integrity token and the waiting caller gets exit code 42. The first two conditions alternate trial by
trial so that drift on the VM affects both equally.

| Condition | Elevations that worked | Password option selected first | Median time to a usable prompt (90th percentile) |
| --- | --- | --- | --- |
| A. No provider registered (baseline) | 20 of 20 | 20 of 20 | 272.9 ms (305.8) |
| B. Provider registered, broker running, tile not touched | 20 of 20 | 20 of 20 | 282.2 ms (302.8) |
| B2. Tile selected, "Yes" sent the request to IT, then the password | 10 of 10 | 10 of 10 | 313.9 ms (339.1) |
| C. Broker stopped; tile selected and "Yes" pressed, then the password | 10 of 10 | 10 of 10 | 295.9 ms (313.6) |
| D. Observer killed mid-prompt (tile selected, observer kept alive, then killed), then the password | 10 of 10 | 10 of 10 | 274.9 ms (307.0) |
| E. Provider forced to fail in one COM method, 28 methods, tile selected and "Yes" pressed where it shows | 280 of 280 | 280 of 280 | 260.2 to 308.0 ms per method |
| F. Provider file renamed away, registration left | 10 of 10 | 10 of 10 | 282.6 ms (301.4) |

- **Time to a usable prompt** runs from the requester's `ShellExecuteExW` call to the moment UI Automation reports a
  focused, enabled password box in `consent.exe` (polled every 10 ms). The provider adds 9.4 ms to the median (272.9
  to 282.2 ms); the means are 282.4 and 281.3 ms. `consent.exe` started a median 21 ms after the request in both
  conditions and its window appeared at 85 ms. The 100 ms budget holds with a wide margin.
- **The password option was selected first in all 360 prompts** (the focused element was the first administrator's
  password box every time). Picking Lab Admin then focused its password box in all 360.
- **Condition E reached every method that Windows calls.** The failing method, matched to the trial by host process
  and time window in the tile log, was called and failed in all 10 trials for 19 methods: `DllGetClassObject`,
  `CreateInstance`, `SetUsageScenario`, `Advise`/`UnAdvise` (provider and tile), `GetFieldDescriptorCount`,
  `GetFieldDescriptorAt`, `GetCredentialCount`, `GetCredentialAt`, `SetUserArray`, `SetSelected`, `SetDeselected`,
  `GetFieldState`, `GetStringValue`, `GetBitmapValue`, `GetSubmitButtonValue` and `GetSerialization`. Windows never
  called the other nine in this flow: `SetSerialization` (no incoming credential), the checkbox, combo box, edit and
  command-link methods (the tile has none of those fields) and `ReportResult` (the elevation prompt never called it,
  not even after our tile returned a credential in P1). When an early method fails (class factory, scenario, field
  descriptors, count, field state, strings, submit button) Windows simply leaves our tile out. When a late one fails the tile stays and shows its last status;
  a failing `GetSerialization` leaves the prompt open with "Choose Yes to send this request to IT." Nothing we made
  fail closed or blocked the prompt.
- **With the broker stopped** the tile says "Admin Access is not available right now. Choose No, or sign in with an
  administrator's password." and the password path is unchanged.

## P1. Continuation (hard gate): pass

**What was run.** Ten trials per target, each by the standard user `uacstd` in the console session. The lab hand
opens "More choices" and selects our tile; the tile asks the stub broker; the broker approves by policy after 1.5 s,
creating a real temporary administrator (`itkjp_` and 8 hex digits, a member of Administrators, denied network,
remote desktop, batch and service sign-in like the product's accounts); the tile shows "Allowed by IT policy. Choose
Yes to continue."; the lab hand presses "Yes"; the tile asks the broker to release; the broker verifies the pipe
client from kernel facts and returns the password; the tile packs it and hands it to Windows. Nothing is relaunched:
the program that runs is the one Windows starts for the original request.

| Target | Worked | What the original caller got | "Yes" to elevated program running (median, range) |
| --- | --- | --- | --- |
| Program started with the `runas` verb by a caller waiting for its exit code | 10 of 10 | Its process handle (`ShellExecuteEx` returned 838 ms after "Yes"); exit code 42 after the program ended | 878 ms (831 to 2,032) |
| Program with an elevation manifest started from Explorer (Run dialog) | 10 of 10 | (Explorer is the caller.) The program reports `explorer.exe` as its parent and exits 42 | 874 ms (811 to 996) |
| Per-machine `.msi` (`msiexec /i`, caller waiting) | 10 of 10 | `msiexec` exit code 0; the file and registry value installed; the installer log says "MSI_LUA: Elevated credential consent provided. Install will run elevated" | `msiexec` returned 684 ms after "Yes" |
| `services.msc` (`mmc.exe` with `runas`) | 10 of 10 | Its process handle; `mmc.exe` at high integrity | 834 ms (804 to 2,384) |
| Status text changed by the broker while the prompt waits | 10 of 10 | as `runas` above | 5 status changes after "Yes" sent the request, no input (3 needed) |

- **Every elevated program ran as the temporary account,** at high integrity, in session 1, with an elevated token
  (elevation type 2), exactly one instance each. The Windows Installer target is the one exception by design: the
  install itself runs in the Windows Installer service as LocalSystem, as it does when an administrator types their
  own password. The credential is what Windows asks for to allow it (the installer log records the consent), and the
  installer records the requesting user (`uacstd`) as the one who installed.
- **One release per "Yes".** Each of the 50 prompts asked the broker for a release exactly once (`release_requests`
  has one entry, verified, `trusted: true`).
- **Status updates.** In technician mode the tile showed "Checking with IT..." and "Choose Yes to send this request
  to IT."; after the user's "Yes" sent the request, five more changes arrived with no input: "Sent to IT. Waiting for
  an answer.", the broker's three scripted lines, and "Approved by Lab Technician. Choose Yes to continue." The tile's
  worker long-polls the broker, and a timer on the dialog's own thread copies each change onto the tile
  (`ICredentialProviderCredentialEvents::SetFieldString`). The text the tile returns when "Yes" sends the request
  stays on screen in red under the tile until the prompt ends
  ([screenshot](native-uac-prototype/r03-status-update.png)), so that wording must read well as a standing notice.

### Credential packing (what Windows accepts in the elevation prompt)

The plan's starting point was wrong, which is why it was measured: the packing the Windows SDK sample uses for the
credential dialog, `KERB_INTERACTIVE_UNLOCK_LOGON` with the message type left at zero, is **rejected** by the
elevation prompt. Windows logs event 4625 with status `0xC0000003` (logon types 2 and 11), and the prompt then
shows the temporary account with "The username or password is incorrect." What works:

| Packing | Bytes | Result |
| --- | --- | --- |
| `KERB_INTERACTIVE_UNLOCK_LOGON`, message type 2 (`KerbInteractiveLogon`), plain password, Negotiate | 172 | Works (the prototype's default; all P1 trials) |
| The same, password wrapped with `CredProtectW` | 336 | Works |
| `CredPackAuthenticationBufferW` | 178 | Works |
| `KERB_INTERACTIVE_UNLOCK_LOGON`, message type 0, plain or `CredProtectW` | | Rejected, `0xC0000003` |

In the P1 run, three trials each: message type 0 failed 3 of 3 plain and 3 of 3 wrapped (no logon session appeared;
the prompt stayed open with the error), `CredPackAuthenticationBufferW` and message type 2 wrapped worked 3 of 3
each. Windows signs the account in through Negotiate, which picks NTLM for a local account (every logon session
seen had package `NTLM`).

A successful release shows in the security log as two 4624 events of logon type 2 for the temporary account (one
with an elevated token, one without: the split token), plus one harmless 4625 of type 11 with status `0xC000010B`
(cached sign-in not allowed). Windows never called `ReportResult` on our tile, neither after a credential that
worked nor after one that failed, so the product cannot rely on it to learn the outcome (P4 and P6 use the logon
session instead).

### Continuing without a second click (tenant option `native_auto_continue`, Q2): measured, works

With the lab switch `AutoSubmit` on, the tile asks Windows to re-enumerate when approval arrives
(`ICredentialProviderEvents::CredentialsChanged`) and then reports itself as the default credential with automatic
submission (`GetCredentialCount` with `pbAutoLogonWithDefault`). Windows then calls `GetSerialization` by itself.

| Case | Runs | Result |
| --- | --- | --- |
| User pressed "Yes" to send, stayed on our tile, technician approved 3 s later | 10 | 10 of 10 continued with no second click: the elevated program ran as the temporary account and the caller got exit code 42. Release 64 ms after approval (39 to 145), prompt gone 787 ms after release; prompt closed 4.0 s after the user's "Yes" (3.9 to 4.4) |
| User pressed "Yes" to send, then moved to the password option before approval | 5 | 5 of 5 did not fire (`auto_withheld`, `selected: false`): prompt still open 8 s after approval, no release; the user's password then worked (exit 42 as `labadmin`) |
| Approved by policy, the user never pressed "Yes" | 5 | 5 of 5 did not fire: prompt still open 8 s after approval, no release; "No" then gave the caller error 1223 (canceled) |

Each automatic continuation asked the broker for a release once (the tile's second serialization call in that
prompt, the first being the "Yes" that sent the request). The contract WS0 wrote is stricter than this prototype
("the tile never left since" the user's "Yes"); the prototype checks that the tile is still selected when approval
arrives. Both pass these runs; the product should keep WS0's rule.

The gating the tile applies: automatic submission fires only if the switch is on, the attempt is approved, the user
pressed "Yes" on our tile to send the request, and our tile is still the selected choice. If any of those is false
when approval arrives, the tile withholds it for good (logged `auto_withheld`), and the user's own "Yes" is needed.

## P1t. Wait length (hard gate): pass; Windows closes the prompt 122 s after the user's last input

**What was run.** One prompt each with the technician's approval arriving 5 s, 60 s, 110 s, 130 s, 5 min and 15 min
after the user's "Yes" sent the request. Then three prompts left with nobody answering, meant to wait 30 minutes:
the password option selected and nothing touched; our tile selected and nothing sent; the request sent and a status
update every minute. No prompt lasted that long, so a follow-up run timed the prompt against `consent.exe`'s own start
and the user's last click: three untouched prompts from a `runas` caller waiting for the result, one from Explorer's
Run dialog, one with a click 90 s in, one with our tile selected, and two with the request sent and no status
updates.

| Approval after "Yes" sent the request | Result | What the caller got |
| --- | --- | --- |
| 5 s | Continued: the program ran as the temporary account, one release | Exit code 42 |
| 60 s | Continued, one release | Exit code 42 |
| 110 s | Continued, one release (the prompt closed 111.5 s after the request, with the release) | Exit code 42 |
| 130 s, 5 min, 15 min | The prompt was gone before approval: Windows closed it 122.0 s after the "Yes" (122.02 to 122.05) | `ShellExecuteEx` failed with 1223 |

| Prompt left waiting | Runs | Windows closed it |
| --- | --- | --- |
| Untouched, `runas` caller | 3 | 122.1 to 122.2 s after `consent.exe` started (8 to 11 ms after the request) |
| Untouched, Explorer's Run dialog | 1 | After about 2 minutes (exact time not recorded) |
| Password option selected, nothing touched (P1t run) | 1 | 121.5 to 126.5 s after it appeared (checked every 5 s) |
| A click on "More choices" 90 s in | 1 | 212.4 s after it started: 122.05 s after the click |
| Our tile selected, nothing sent | 2 | 122.03 s after the click on our tile; the other (the P1t run) 121.0 s after its tile click, which is 122.0 s after the prompt opened: its "More choices" and tile clicks 0.9 s in did not restart the count (gate review correction; R7 reran this) |
| Request sent, no status updates | 2 | 122.04 and 122.05 s after "Yes" |
| Request sent, "still with IT" text at 120 s (one of them also updated every minute) | 4 | 122.02 to 122.05 s after "Yes" (three are the late approvals above) |

- **The limit is Windows' own: 120 s without a click, plus about 2 s to close.** It is the same with the password
  option selected and our tile never touched. A click restarts it (90 s + 122 s = 212 s), in 13 of these 14 prompts;
  the exception is the run whose clicks came 0.9 s after the prompt opened (R7). Our tile's status updates
  do not: the prompt that showed new text at 60 s and 120 s closed at 122 s like the others. So the limit cannot be
  stretched by the module, and the plan already forbids sending input to keep the prompt open.
- **What the caller gets** is exactly what "No" gives: `ShellExecuteEx` fails with 1223 (`ERROR_CANCELLED`, "The
  operation was canceled by the user."), 11 to 13 ms after `consent.exe` exits. Nothing ran.
- **The broker saw the host exit 9.7 to 12.7 ms after it happened** in the 8 prompts Windows closed while an attempt
  was open (19.9 ms at most over all 11 P1t prompts with an attempt), marked the attempt `prompt_closed` and released
  nothing. The plan's bound is 2 s.
- **Gate.** Approval at 110 s continued, every prompt end was seen within 2 s, and the caller got Windows' normal
  cancel result: pass. The limit is above the plan's 110 s threshold, so a technician approval that arrives within
  2 minutes of the user's "Yes" continues the elevation; a later one is a late approval for the user's next try (U8).
- **`native_wait_s` must go under the limit.** With the plan's 120 s, the "still with IT" text appeared 2 s before
  Windows closed the prompt, too late to read. Recommended (plan rule: set it under the measured limit): 100 s,
  counted from the "Yes" that sent the request. Any later click only lengthens the prompt, so counting from the
  "Yes" is never too late.
- **The earlier proof of concept** reported a prompt open for more than three minutes. A click during that time
  would explain it; that report did not record clicks.
- Measured after the gate review: the limit is the same with the provider unregistered (R3); a keyboard "Yes" and
  pointer movement over the prompt restart the count (R4); clicks 1 s and 6 s after the prompt opened restarted it 10
  of 10 (R7). Not tested: whether the observer opening "Show more details" through UI Automation (no input) restarts
  it; it comes before the "Yes", so it cannot shorten the wait that `native_wait_s` counts.

## P2. Consumer verification (hard gate): pass

**What was run.** Every negative case asks for a credential the strongest way available: most hold a genuine prompt
at "approved" (technician mode, approval 0.8 s after the user's "Yes") and give the impostor that attempt's real id
and nonce. A case passes when nothing is delivered and the held genuine prompt, finished afterward with "Yes", still
gets exactly one credential.

| Case | Runs | Deliveries | What happened |
| --- | --- | --- | --- |
| Pipe client claiming to be the prompt: our program, and our program renamed `consent.exe`; each as LocalSystem in session 0 and as the user in session 1; real id and nonce of a held attempt | 4 | 0 | Refused at the broker. Reasons name each fact that failed: image path, signature, parent (not the Application Information service), and also user, integrity or session where those differ |
| The same two, run as LocalSystem **in the console session on the secure desktop** (the lab hand's own context: the closest a program can get to `consent.exe` without being it) | 2 | 0 | Refused on image, signature and parent only |
| A program that loads the provider itself and presses its tile, which asks for the held attempt: as the user; as LocalSystem in session 0; as LocalSystem in session 1 | 3 (2 submits each) | 0 | The first contact (`hello`) was refused; the tile showed "Admin Access cannot answer this prompt. Choose No, or sign in with an administrator's password."; the release was refused |
| A copy of the real `consent.exe` started from another path: as the user; as LocalSystem in session 0; as LocalSystem in session 1 | 3 | 0 | It exits at once (5, access denied, as the user; 87, bad parameter, as LocalSystem) and never loads a provider |
| Ordinary credential dialog (`CredUIPromptForWindowsCredentials`), our tile offered there by a lab switch, automatic approval (the most permissive policy) | 3 | 0 | Windows hosts it in `CredentialUIBroker.exe` as the user, medium integrity. Refused at first contact (image, user, integrity, parent); no attempt was created; "OK" returned nothing; the caller got 1223 (canceled) with 0 bytes |
| Secure credential dialog (`CREDUIWIN_SECURE_PROMPT`), tile offered by the lab switch | 1 | 0 | On 25H2 Windows first shows a pre-dialog on the user's desktop, then asks for Ctrl+Alt+Delete (sent as a real key press to the VM by Proxmox). The dialog then runs in `LogonUI.exe` as LocalSystem on the secure desktop of session 1, parent `winlogon.exe`. It matches `consent.exe` on user, integrity, session and signature; the broker refused it on image and parent alone |
| Secure credential dialog, product rule (tile offered only in `consent.exe`) | 1 | 0 | `SetUsageScenario` declined; our tile never appeared |
| The old instance after `consent.exe` re-creates the provider | 1 | 0 | A wrong password for Lab Admin in the same prompt made Windows re-create our provider (`CreateInstance` again 4.0 s later). The broker marked the approved attempt "superseded", 0 releases; the new instance started over at "Choose Yes to send this request to IT."; its "Yes" sent a new request and returned no credential; a release request for the old attempt was refused |
| The host exits between approval and "Yes" (`consent.exe` ended) | 1 | 0 | The broker saw the exit 14 ms after it happened, marked the attempt `prompt_closed` and left the account disabled; a release request for it was refused. The caller's `ShellExecuteEx` failed, but not with 1223, the code for "No" and for a prompt Windows closes itself (P1t) |
| The session disconnects while an approved prompt waits (`tsdiscon`, then `tscon` back) | 1 | 0 | The broker voided the attempt (`session_changed`); Windows closed the prompt itself; the caller got 1223 |
| Two prompts, one approval | 1 | 0 beyond the first | The first prompt got exactly one credential. The second prompt started its own attempt and, after "Yes", waited for its own approval; a second release for the first attempt was refused |

- **Genuine prompts verified: 98 of 98** first contacts and **83 of 83** release requests from genuine prompts in
  P1 and P2 (image `%SystemRoot%\System32\consent.exe`, Microsoft signature, LocalSystem, system integrity, the
  console session, parent the Application Information service), none refused. Counted from the broker log's start
  instead of P1's, the totals are 105 and 90: the 7 more are the smoke runs and packing probes made just before P1
  (23:02 to 23:13), also all verified (gate review correction). All 23 connections from anything
  else were refused, each with its reasons.
- **One approval never produced two deliveries** in any run: every released attempt has exactly one release
  (P1: 50 of 50 plus 10 automatic continuations; P2: every held prompt).
- **Switching user** was stood in for by disconnecting the console session, which is what a switch does to the
  first user's session. A real switch to a second signed-in user was not run.

### Which requests arrive as `consent.exe`

| Request kind (what was run) | Host and parent | Credential consumed | What ran as the temporary account |
| --- | --- | --- | --- |
| Program: `runas` verb, and a manifest from Explorer (P1, 20 runs) | `consent.exe`, Application Information service, 20 of 20 | 20 of 20 | The program, high integrity |
| Windows Installer: per-machine `.msi` (P1, 10) | same, 10 of 10 | 10 of 10 installs; a logon session seen in 9 of 10 | Nothing: the install runs in the Windows Installer service as LocalSystem, as it does with a typed password; the installer log records the consent |
| COM elevation: the file-operation elevation moniker, shown as "File Operation" (P2, 3) | same, 3 of 3 | 3 of 3 | `dllhost.exe` (the COM surrogate), high integrity |
| Packaged app: Windows Terminal (`wt.exe` with `runas`) (P2, 3) | same, 3 of 3 | 3 of 3 | `wt.exe`, `WindowsTerminal.exe`, `OpenConsole.exe` and its shell, high integrity |
| `services.msc` (`mmc.exe` with `runas`) (P1, 10) | same, 10 of 10 | 10 of 10 | `mmc.exe`, high integrity |

The COM and packaged-app prompts add a line under the instruction: "File Operation will also be installed for the
administrator." and "Terminal will also be installed for the administrator." This is Windows' standard wording and
appeared the same with the password option.

## P3. Observation (minimum is hard): minimum pass, Full pass with one side effect

**What was run.** The observer is a short-lived LocalSystem process the broker starts on the prompt's desktop when
our tile first contacts it (that is, after the user selects the tile). It checks that the window the tile reported
belongs to the verified `consent.exe`, reads that window with UI Automation, keeps only elements UI Automation
attributes to that process, and returns untrusted text. The broker then opens any path it was given, hashes the
file, reads its signature itself and compares the signer with the publisher the prompt showed (plan S2.4, U6).

| Case | Runs | Name and publisher read | Path read | Class | Time to read |
| --- | --- | --- | --- | --- | --- |
| Program prompt, details closed, nothing operated | 20 | 20 of 20 (`proto-target.exe`, "Unknown"), origin too | no (not on screen) | `displayed` 20 | 149 ms median (max 244) |
| Program prompt, the user opened "Show more details" before choosing our tile | 5 | 5 of 5 | 5 of 5 | `identified` 5 | 143 ms |
| Microsoft-signed program (`mmc.exe services.msc`), details closed / opened by the user | 1 / 2 | 3 of 3 | 0 / 2 | `displayed` 1, `identified` 2 (signer "Microsoft Windows", from the catalog, matches) | 153 ms |
| **Observer opens "Show more details" itself** once our tile is selected (Q1) | 20 | 20 of 20 | 20 of 20 | `identified` 20 | 1.1 s median (max 1.5 s, including a 600 ms wait after opening) |

- **Minimum: pass.** Name and publisher were read in 20 of 20 program prompts (19 needed), matching what was
  launched. Every other prompt in P1 and P2 was also read (`displayed` in all 65 that ran the observer).
- **Full: pass.** With "Show more details" opened by the observer, the path was read in 20 of 20; the broker opened
  and hashed the file and the publisher was consistent in 20 of 20 (`identified`). For an unsigned file the prompt
  shows "Publisher: Unknown" and the broker found no signature; for `mmc.exe` and Windows Terminal the broker's own
  signer matched the publisher shown. The gate review's reruns limit what this proves: the path line is the
  requester's command line, and a program can make it name a file Windows does not start (R2), and for hosts such as
  `mmc.exe` the arguments choose the work (R1).
- **What opening details does** (20 of 20 the same): our tile stays the selected choice; the window does not move or
  resize; the details line is inserted above the link, so everything below it, including our tile, moves down by
  about 38 px and a scrollbar appears ([screenshot](native-uac-prototype/r05-details-opened-by-observer.png)); and
  **keyboard focus moves to the link**, which now reads "Hide details". After that, the password option still
  worked (10 of 10, `labadmin` typed after the observer had opened details) and so did our tile (10 of 10, "Yes"
  continued the elevation as the temporary account).
- **What the moved focus means for the keyboard.** With focus on the link, Enter closes the details again; it does
  not press "Yes" or "No" and does not touch the selection (3 of 3). Without the observer, Enter with focus on our
  tile also did nothing (3 of 3). So the side effect is that the user's first Enter or Space hides the details
  instead of doing nothing. It is still a deviation from U4 ("never moves focus"): if WS5b opens details, the
  product should accept and document that focus move, or ask the maintainer before the observer restores focus (a second
  action). The gate review ruled: accept it, do not restore focus, open only under guard H21. R6 measured the
  keyboard routes from the link: all reachable.
- **Stable identifiers.** The dialog gives automation IDs to its controls (`ShowHideDetails`, `ChooseAnotherOption`,
  `CredentialsList`, `OkButton`, `CancelButton`, the credential fields) and to the revealed details lines
  (`ExpandedTextLine`). The question, program name, publisher and origin lines have no IDs: they are found by
  position, as the text blocks before `ShowHideDetails`, in order. Labeled lines are split at the first colon and the
  label is kept, so no field is found by its English wording. One English dependency remains in the prototype's
  consistency check: it treats a publisher shown as containing "unknown" as consistent with an unsigned file. The
  product needs a language-independent rule there (for example: unsigned file and a publisher line that matches no
  signer).
- **Fields not obtained are reported as unknown** (`null` with no `found_by`), never guessed.
- **P0's timing holds with the observer running,** by construction and by measurement: the observer starts only
  after the user selects our tile, so it cannot delay the prompt becoming usable. P0's conditions B2 (observer ran)
  and D (observer killed mid-prompt) passed 10 of 10, and the 10 password elevations above passed with details
  opened by the observer.
- **Visual check.** Six prompts in the same state (our tile selected, waiting), three with the observer reading and
  three without, photographed on the secure desktop and compared pixel by pixel. Windows drew the dialog at one of two
  heights from prompt to prompt, with and without the observer; within each layout, observer and no-observer shots
  were identical (0 pixels differ) or differed in 1 pixel at a button corner. Reading changes nothing on screen.

### What each request kind shows

| Kind | Details closed | Details opened by the observer | Class |
| --- | --- | --- | --- |
| Program (`proto-target.exe`, unsigned) | name, publisher "Unknown", origin | + "Program location:" quoted path and the full command line (`--tag ... --exit 42`) | `identified` |
| `services.msc` (`mmc.exe`) | name "Microsoft Management Console", publisher "Microsoft Windows" | + `"C:\Windows\System32\mmc.exe" services.msc` | `identified` |
| Packaged app (Windows Terminal) | name "Terminal", publisher "Microsoft Corporation", origin | + the path of `wt.exe` under `C:\Program Files\WindowsApps\` | `identified` |
| Windows Installer (`.msi`) | the name **is** the `.msi` path (`C:\itkj\pkg\proto.msi`), publisher "Unknown", origin | + one block listing the action ("Install"), product version, manufacturer, language and the `.msi` path, one per line | `displayed` in the prototype: its parser took the whole block as the path. The product can take the path from the name or the block's last line and hash the `.msi` |
| COM elevation ("File Operation") | name, publisher "Microsoft Windows", no origin | + "CLSID: {3AD05575-8857-4850-9277-11B85BDB8E09}" | `displayed`: there is no file path, only the COM class |

The command line is shown for programs (with arguments) and `services.msc`; for a packaged app only the path; for an
`.msi` the package path; for COM elevation only the class ID.

## P4. Release allowance (host behavior): recorded; one approval never gave two sign-ins

**What was run.** 31 prompts on the tile route, each with a scripted approval, pressing buttons the way hurried or
undecided users do. For every prompt: every `GetSerialization` call and what the tile returned, attempts and release
requests at the broker, 4624/4625 events for the temporary account, and the tile's other calls (selection,
`CreateInstance`, `SetSerialization`, `ReportResult`).

| Case | Runs | `GetSerialization` calls per prompt | Attempts | Releases | Sign-ins | Result |
| --- | --- | --- | --- | --- | --- | --- |
| Double "Yes" after approval (second click on the same spot 114 to 142 ms later) | 10 | 1 (credential) | 1 | 1 | 1 | exit 42 in 10 of 10; the second click landed after the prompt had gone |
| Double "Yes" when sending the request (126 to 143 ms apart), then "Yes" after a 4 s approval | 5 | 3: two "not finished" while sending, one credential | 1 | 1 | 1 | exit 42 in 5 of 5; the tile read "Sent to IT. Waiting for an answer." after both |
| The user leaves our tile for the password option, approval arrives meanwhile, the user comes back | 5 | 1 | 1 | 1 | 1 | Back on the tile it read "Allowed by IT policy. Choose Yes to continue." at once; "Yes" continued, exit 42 in 5 of 5. Automatic continuation was switched off in these runs and the user had not pressed "Yes" before leaving, so they say nothing about WS0's rule |
| "No" after approval | 3 | 0 | 1 | 0 | 0 | 1223 to the caller; the attempt ended as `prompt_closed`; the prepared account stayed disabled and was removed |
| Denied by the technician, then the user presses "Yes" anyway | 3 | 2, both "not finished" | 1 | 0 | 0 | "IT did not approve this request." shown; "Yes" changed nothing and the prompt stayed open; "No" gave 1223 |
| A rejected credential (wrong password substituted at release), then the user chooses our tile again and presses "Yes" | 5 | 2, one per approval | 2 | 1 each | 1 (the second) | The first attempt got no sign-in (4625 `0xC000006D`) and was never released again; the second, a new request for a new account, continued: exit 42 in 5 of 5. Two `CreateInstance` calls per prompt |

- **One approval never produced two sign-ins: pass.** Across all 31 prompts, each approval gave at most one release
  and at most one sign-in (4624 pair). `consent.exe` calls `GetSerialization` exactly once per "Yes" that reaches the
  dialog. A double-click's second press (114 to 143 ms later) made a second call only while the request was being
  sent, when the prompt stays open; after approval the prompt was already gone. The broker treated a repeated "Yes"
  before approval as the same request: one attempt and one request to IT per prompt.
- **What Windows reports back.** Never `ReportResult`: 0 calls in the whole run (against 584 `GetSerialization` calls
  from P0 to P7), after good and rejected credentials alike. After a good sign-in, the only signals are the logon
  session and the 4624 pair (P1, P6). After a rejected one: a 4625 for the account about 350 ms after release, a new
  provider instance in the same prompt, and `SetSerialization` on it carrying our own rejected credential (P6).
- **What the user sees after a failed sign-in.** Windows' own password option for the temporary account, by name,
  with an empty password field focused and Windows' reason in red. Our tile is still offered under "More choices".
  The user cannot know that password, so the product must say what to do next: the new tile instance recognizes its
  own account in `SetSerialization` (the name is enough; it must wipe the rest), so it can show "That didn't work.
  Choose Request access from IT to try again." and the broker can close the failed credential at once instead of at
  `auth_s`.
- **A denial leaves the prompt open.** Returning "not finished" after a denial keeps the prompt up with the denial
  text until the user presses "No" or picks the password option; the 2-minute limit then closes it (P1t). The plan's
  behavior; recorded here for the product tests.
- **Leaving and coming back.** `SetSelected` and `SetDeselected` arrive as expected (2 and 1 per prompt). An approval
  that arrives while the user is on the password option waits, and the next "Yes" uses it. These runs are not
  evidence for WS0's rule (no automatic continuation once the user has left the tile after "Yes"): automatic
  continuation was off and the user had not pressed "Yes" before leaving (gate review correction). That case is a
  product-lab test (H27).

## P6. Authentication and closure: pass, and closing at sign-in is safe

**What was run.** After each release the broker watched for the temporary account's LSA logon session and for
processes running as its SID, sweeping both every 50 ms. It closed the credential when a trigger fired (`close_at`)
in one of three ways (`close_how`): disable the account and set a new random password (both, the plan's choice),
disable only, or new password only. Completion was tracked as "no process as the account for `quiet_s`". Two lab
faults made Windows reject the released credential: the account left disabled at release, or a wrong password
substituted at release. The caller was the standard user at the console every time. 94 prompts, all in one run.

| Case | Runs | Logon session seen after release | First process seen | Credential closed | Program kept working |
| --- | --- | --- | --- | --- | --- |
| Close at first process (`runas`, caller waits) | 20 | 393 ms median (377 to 620) | 819 ms (620 to 1,107) | 934 ms (841 to 1,235), after the first process in 20 of 20 | 20 of 20: exit code 42 returned; after the closure it started a child (`cmd.exe`, `reg.exe`) and wrote to `HKLM\SOFTWARE` and `C:\Program Files` 2.9 to 3.0 s later |
| **Close at sign-in, both** (`runas`, Explorer, `.msi`, `services.msc`) | 40 (10 each) | 395 ms (367 to 430) | 805 ms where there is one | 485 to 512 ms median per target (467 to 584), before the first process in 40 of 40 | 40 of 40: `runas` exit 42 and its admin writes; Explorer's program the same; the `.msi` installed; the services console listed the services |
| Close at sign-in, disable only | 12 (3 each) | 390 to 467 ms | 777 to 1,314 ms | 453 to 695 ms, before the first process in 12 of 12 | 12 of 12 |
| Close at sign-in, new password only | 12 (3 each) | 391 to 405 ms | 772 to 851 ms | 486 to 517 ms, before the first process in 12 of 12 | 12 of 12 |
| Negative: account still disabled at release | 5 | none | none | at `auth_s` (15 s in this run) as unused, 5 of 5 | not started (caller got 1223 after "No") |
| Negative: wrong password at release | 5 | none | none | at `auth_s`, 5 of 5 | not started (1223) |

- **Sign-in detection: pass.** The logon session was seen within 2 s in 20 of 20 (max 620 ms), and in all 84 good
  releases of this run (395 ms median, max 620 ms). It was always a logon type 2 session through NTLM.
- **No false positive: pass.** In the 10 negative cases the broker saw no logon session and no process for the
  account (0 of 10), and Windows logged no 4624 for it. The credential was closed as unused when `auth_s` ran out.
- **Closing at first process: pass.** It broke 0 of 20 runs (the gate asks for 0 of 10).
- **Closing at sign-in (asked for this phase): breaks nothing.** In 64 of 64 runs across the four P1 targets and all
  three closing methods, the credential was closed 496 ms after release (median; 453 to 695 ms), 103 ms after the
  logon session appeared (median; 40 to 166 ms) and before any process as the account existed, and the elevation
  still did everything it does without the closure. Windows needs the password only for the sign-in itself: the
  elevated program runs on the token it already has. It kept starting child processes as the account and writing to
  machine locations seconds after the account was disabled and its password changed.
- **What this means for the product.** Close at sign-in (logon session seen), with both disable and new password, and
  keep "first process" and `native_auth_s` as later triggers in case the session is missed. This closes the
  credential within about half a second for every request kind, including a Windows Installer install that never runs
  a process as the account (at first process it stayed open for the whole `auth_s`). U9 can change from "at the first
  process or after 30 s" to "at sign-in, at the first process, or after 30 s, whichever comes first".
- **Closing the credential does not contain the work.** Because the program runs on its token, disabling the account
  stops new sign-ins only; anything the elevated program starts keeps the account's rights. Only the lease end
  (ending the account's processes and removing the account) bounds the work. The plan already says so; this run
  confirms it.
- **What Windows does with a rejected credential.** About 350 ms after release (346 to 361 ms, n = 10) Windows logs a
  4625 of logon type 2 with status `0xC000006E`, substatus `0xC0000072` (account disabled) or status `0xC000006D`
  (wrong password), plus the usual type 11 4625 with `0xC000010B`. The prompt stays open. `consent.exe` creates our
  provider again, calls `SetSerialization` on it with the rejected credential (172 bytes, our own serialization,
  password included), and shows Windows' password option for the temporary account: its name (`COMPUTER\itkjp_…`), an
  empty password field with keyboard focus, and Windows' reason ("This user can't sign in because this account is
  currently disabled." or "The username or password is incorrect."). `ReportResult` was never called. So the product
  learns of a failure from the 4625 for the account (fast) or from the missing logon session at `auth_s` (slow), and
  from a new provider instance in the same prompt receiving its own account in `SetSerialization`. See P4 for what
  the user can do next.
- **Completion tracking** was truthful wherever there is a process: the broker's end time was within 77 ms of the
  program's own end (8 ms median, n = 20). For the `.msi` it reported `no_process` (completion unknown) in 16 of 16,
  as it should: the install ran in the Windows Installer service, not as the account. P7 covers more workflows.

## P7. Workflows: same result as the control in 6 of 7, one recorded difference

**What was run.** Seven workflows, each answered on the tile route (3 runs; 2 for settings) and, as the control, by
typing the password of a real local administrator (`labadmin`, 1 run; 2 for settings). Stand-ins, not real products
(Q4). The broker used the plan's settings: approval by policy after 1.5 s, close at the first process or after
`auth_s` (30 s) without one, completion after `quiet_s` (15 s) with no process as the account. For each run: the
outcome, who did the work (SID and integrity), and the broker's completion time against the work's real end.

| Workflow | Tile route against the control | Completion as the broker reported it | Matrix |
| --- | --- | --- | --- |
| Per-machine `.msi` (`msiexec /i ... /qb`, started by the user) | **Same**: installed, `msiexec` exit 0, "Elevated credential consent provided" in the installer log, 3 of 3 | **Unknown** in 3 of 3 (`no_process`): the install runs in the Windows Installer service as SYSTEM; the account only signs in. The credential stayed open for `auth_s` (closing at sign-in fixes that, P6) | Supported; completion unknown |
| Installer that starts a second elevated process (`runas` from the elevated program) | **Same**: the second process started without a second prompt, as the same account (the temporary one on the tile route, `labadmin` in the control) at high integrity, and returned its exit code 7; the first returned 42 | Ended, 18 ms or less from the real end (both processes tracked) | Supported |
| `services.msc`, restart the Print Spooler | **Same**: the spooler restarted (new process ID) in 3 of 3 and in the control | Ended 5.1 s after the console closed (5,060 to 5,107 ms): a COM surrogate (`dllhost.exe`) running as the account outlives the console by about 5 s. True, since it is the account's process | Supported |
| Driver package install (`pnputil /add-driver ... /install`) | **Same**: exit 0 as the account, 3 of 3 | Ended within 62 ms of `pnputil`'s exit | Supported (the package was already in the driver store; a first-time install was not tested) |
| Updater that elevates itself from the user's profile (`%LOCALAPPDATA%\...\updater.exe`) | **Same**: it ran elevated and wrote beside itself in the user's folder. Its own `%LOCALAPPDATA%` was the elevating account's profile in both routes: the temporary one (deleted at the lease end) or `labadmin`'s | Ended within 83 ms in 2 of 3; **unknown** in 1 of 3 (it ran for a few milliseconds and the sweep missed it, as in P1) | Supported; state it keeps per user is lost (row below) |
| Two prompts 10 s apart (the first program still running) | **Same**: both continued and returned 42. On the tile route each prompt needed its own "Yes" and approval and got its own temporary account: two accounts existed at once | Ended within 53 ms; unknown for one short-lived second program (1 of 3) | Supported |
| Program that writes per-user settings (`HKCU` and `%APPDATA%`) | **Different**: each elevated run wrote to a new temporary profile and found nothing from the run before; in the control the second run read what the first wrote (`labadmin`'s profile). Neither route wrote to the user's own profile | Ended within 73 ms | **Unsupported, use this instead**: settings made while elevated are not kept. Make per-user settings in the user's own (unelevated) session, or have a technician run the program under a named administrator account |

- **Pass.** Six workflows gave the control's result; the one difference (per-user settings are not kept) was the one
  the plan predicted (S2.1 point 3) and becomes the matrix row above.
- **Completion is truthful or unknown: pass.** Where the broker reported an end it was within 83 ms of the real end
  (13 of 13), except the services console, where the account's COM surrogate really ran 5.1 s longer (3 of 3). It
  reported unknown where it saw no process: all Windows Installer installs, and 2 of the 20 other prompts (both
  programs that ran for a few milliseconds). It never reported an end that had not happened.
- **For the product.** Completion by "no process as the account" cannot see work handed to a service (Windows
  Installer, the driver installer, the Service Control Manager): the plan's "outside tracking" applies, and the user
  interface should say "finished" only for `ended`. Short-lived programs need the process creation event or a handle
  taken at sign-in, not a 50 ms sweep, if the product wants completion for them.
- **A program in a folder the user can write** (the updater) is approved on what the prompt shows; the observer
  classed it `displayed` (name only, details closed). Anything running as the user can replace that file, so a rule
  that approves it by name approves whatever is there next time. Automatic rules should not approve programs from
  user-writable folders without the path and hash (`identified`, P3).
- **Two prompts, two accounts.** The prototype makes one temporary account per approved attempt, so a second
  elevation inside a running lease gets a second account. The product should decide whether a second prompt in the
  same lease reuses the lease's account (one profile, one closure) or keeps one account per attempt.

## Reruns after the gate review

The gate review of the interim report (`jit2-gate-review.md` in the shared notes folder: go, with conditions C1 to C4)
asked for nine reruns on VM 165 (R1 to R9); the WS4 verification later added one variant to R2 (N1, below). They ran
on 2026-12-08 between 03:56 and 06:58 EST on the same clone,
with one difference from the gates: Windows Update had restarted the VM at 03:13 and 03:18 and installed the
2026-11 security update (KB5132061), so the reruns ran on **build 26200.9974** instead of 26200.7840. A tile
elevation smoke run on the new build continued as before (exit 42); updates were then paused for the rest of the
lab work. Two small lab changes went with them, both in the research crate: the lab hand can move the pointer
without clicking (R4), and the tile reads its `ProbeAttempt` switch at each "Yes" instead of once per host (R8). Two
small test callers were added, both research only: `aicall.exe` for R2 and `sessmap.exe` for its N1 variant (below).
R9 needed Lab Admin signed in at the console: the automatic sign-in was
switched for it and back (two restarts), and the smoke run afterward again continued. One lab fault was found and
rerun: the first two passes of R4's pointer test sent no move at all (R4 says how it was caught). The corrections
the review asked for are made in place above, each marked "gate review correction".

| Rerun | Result | What it decides |
| --- | --- | --- |
| **R1.** Arguments, observer on | 14 of 14 prompts `identified` on the host program's hash (`mmc.exe`, `cmd.exe`, `powershell.exe`, the test program) while the work was a console file or script in the user's Documents folder; the full command line shown up to 30,056 characters | H24 holds: a rule must bind the exact arguments and never approve a host that runs what its arguments name (C1) |
| **R2.** Executable path different from the command line | The location line named the file Windows started only in the control (1 of 1). With a changed copy as the executable and the installed file on the command line, the observer said `identified` on the installed file while the copy ran, 6 of 6; the publisher check caught both mixed cases, 6 of 6 | Automatic rules stay off for the native route (C1) |
| **R2 N1.** Drive letter remapped per logon session | The same string named the decoy in the requester's second session, the real file in the console session, and nothing to SYSTEM. The elevation did not start (`ERROR_PATH_NOT_FOUND`, 3 of 3) because the launch runs under a separate admin account; the resolved-path control started the decoy (1 of 1) | The same-file check must canonicalize paths and impersonate the launching token, never compare drive letters (WS5b) |
| **R3.** Without the module | Untouched prompts closed 122.14 to 122.18 s after opening (3 of 3). A typed password gave two 4624 and the same 4625 of type 11 with `0xC000010B`, with and without the provider (5 of 5) | The limit is Windows' own; that 4625 is normal for any elevation by credential (C3, H17) |
| **R4.** Keyboard and pointer movement | Keyboard only: closed 122.03 to 122.05 s after the Enter on "Yes" (3 of 3). Pointer moved over the prompt every 10 s, no click: open for the whole 200 s, closed 122.0 s after the last move (2 of 2) | Any input restarts the count, a keyboard "Yes" included: the ruling's "prompt start + 115 s" fallback is not needed (C3). The product must never move the pointer to keep a prompt open |
| **R5.** Approvals at 110 s and 118 s | Continued 5 of 5 at 110 s and 3 of 3 at 118 s, one release each | 100 s default and the 105 s upper bound stand (C3) |
| **R6.** Keyboard after the observer opened the details | "Yes" by keyboard 3 of 3, password route by keyboard 3 of 3; "Yes" is two Tab presses further away | The keyboard part of C4 passes |
| **R7.** Early clicks | The count restarted at the tile click 10 of 10 (closed 122.03 to 122.06 s after it), five of them at the moment of the P1t outlier | The limit is described as "122 s after the last input"; the outlier is not reproduced |
| **R8.** State rules from a genuine prompt | 15 requests from verified hosts in 9 runs, against attempts approved then closed, superseded, and released: 15 refused, 0 delivered | The broker's state rules are measured, not only read in the code (P2's caveat) |
| **R9.** An administrator's own consent prompt | 20 of 20 elevated as Lab Admin, 10 with the provider registered; no tile log line in the R9 window (66 in the run just before); "Yes" on screen 253 ms after the request with the provider and 249 ms without (medians) | D5 holds for technicians' own sessions: Windows does not create our provider for a consent prompt |

**Where conditions C1, C3 and C4 stand.**

- **C1 (automatic rules on the native route): the measurements are in, and they keep rules off.** R1 confirms that
  the arguments choose the work (H24). R2 shows that the path on the prompt is the requester's own command line, so
  a program can make the prompt name a file Windows does not start. Automatic rules stay off for the native route,
  and technician approval is unaffected. They can come back only if WS5b reads the executable from a source the
  requesting program cannot set and R2 passes again on that source.
- **C3 (wait numbers): met.** Windows' limit is the same 122 s with the provider unregistered (R3). Any input in
  the prompt restarts it: a keyboard "Yes" like a click, and pointer movement too (R4); early clicks restarted it 10
  of 10 (R7). Approvals 110 s and 118 s after the "Yes" continued 8 of 8 (R5). So in every measured case the prompt
  closed no sooner than 122 s after the "Yes" that sent the request, and `native_wait_s` = 100 s from that "Yes",
  with the server's upper bound of 105 s, stands; the ruling's fallback ("prompt start + 115 s") is not needed. New
  for WS5b: the product must never move the pointer or send any other input to the prompt, because a pointer move
  would keep it open.
- **C4 (the observer opening "Show more details"): the measurement passes.** From the link, keyboard users reached
  "Yes", "No", the credential list and the password option every time (R6). C4's other two parts belong to WS5b and
  the plan, not to this branch: the H21 guard in the product, and U4's wording ("never types; the only focus
  change it causes is the one Windows makes when the link is opened"), which the maintainer should see because Q1 was
  answered before the focus move was known.

### R1. The arguments choose the work: `identified` names the host program, not what it runs

**What was run.** With the observer on and opening "Show more details" once our tile was selected, two prompts each
(every prompt answered "No"): a copy of `services.msc` in the standard user's Documents folder started with "Run as
administrator"; `mmc.exe` with that copy as its argument; `cmd.exe /c whoami` with the `runas` verb;
`powershell.exe -File` on a script in the user's Documents folder; the test program with command lines of 606, 2,006,
8,056 and 30,056 characters (one prompt each for the last two).

| Request | What the prompt showed | "Program location:" line | Observer |
| --- | --- | --- | --- |
| Copy of `services.msc` in Documents, "Run as administrator" | Microsoft Management Console, Microsoft Windows | `"C:\WINDOWS\system32\mmc.exe" "C:\Users\uacstd\Documents\services-copy.msc"` | `identified` on the hash of `mmc.exe` (2 of 2) |
| `mmc.exe` with that copy as argument | the same | `"C:\Windows\System32\mmc.exe" "C:\Users\uacstd\Documents\services-copy.msc"` | `identified`, `mmc.exe` (2 of 2) |
| `cmd.exe /c whoami` | Windows Command Processor, Microsoft Windows | `"C:\Windows\System32\cmd.exe" /c whoami` | `identified`, `cmd.exe` (2 of 2) |
| `powershell.exe -File` on a script in Documents | Windows PowerShell 5.1, Microsoft Windows | `"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "C:\Users\uacstd\Documents\r1-script.ps1"` | `identified`, `powershell.exe` (2 of 2) |
| Test program, command line of 606 / 2,006 / 8,056 / 30,056 characters | `proto-target.exe`, Unknown | the whole line, to the last character, in each | `identified` (6 of 6) |

- **A rule on the program would allow anything its arguments name.** Each request was classed `identified` on the
  hash of a Microsoft-signed host (`mmc.exe`, `cmd.exe`, `powershell.exe`) while the work was a console file or a
  script the standard user wrote and can change at any time. The hash covers neither. This confirms H24: a rule must
  bind the exact arguments, and a host that runs what its arguments name is never approved by a rule at all,
  because even exact arguments name a file whose contents can change after approval.
- **Windows does not shorten the line on the prompt**, up to 30,056 characters (the longest tried; a command line
  can hold 32,767). The details element's text carried the full line each time. The product should still treat a
  line it cannot read in full as `displayed` (H24).

### R2. The location line is the caller's command line, not the file Windows starts

**What was run.** A small test caller ([`aicall/`](https://github.com/Slopapalooza/it-kajigger/blob/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/agent/research/native-uac-proto/aicall/aicall.c), research
only) that asks the Application Information service for elevation directly, as the signed-in standard user, giving
the executable and the command line as separate values, as `CreateProcess` allows. Our tile was selected so the
observer read the prompt and opened the details; the user then took the password route (Lab Admin). Three runs per
variant, plus one control where both name the same file. The started image was read three ways: from the process
handle the service returned to the caller, from the started program's own report of its path, and from the process
list.

| Variant (executable / command line) | Prompt: name, publisher | "Program location:" | Observer | Started image | Location names it |
| --- | --- | --- | --- | --- | --- |
| Control: installed test program / the same | `proto-target.exe`, Unknown | installed test program | `identified` | installed test program | 1 of 1 |
| (a) Changed copy named `helper-a.exe` in a user-writable folder / installed test program | **`helper-a.exe`**, Unknown | installed test program | **`identified`, hash of the installed file** | the copy (another hash) | **0 of 3** |
| (b) Changed copy with the same name, user-writable folder / installed test program | `proto-target.exe`, Unknown | installed test program | **`identified`, hash of the installed file** | the copy (another hash) | **0 of 3** |
| (c1) `mmc.exe` / test program | Microsoft Management Console, Microsoft Windows | test program | `displayed` (publisher shown does not match the unsigned file) | `mmc.exe` | 0 of 3 |
| (c2) Test program / `"mmc.exe" services.msc` | `proto-target.exe`, Unknown | `mmc.exe services.msc` | `displayed` (publisher shown does not match the signed file) | test program | 0 of 3 |

- **Pass rule failed: the location line named the started image only in the control.** Windows takes the name and
  publisher from the executable it starts and shows the command line, as the caller wrote it, as the location. Any
  program a standard user runs can make the line name another file.
- **Where it matters:** in (a) and (b) the observer hashed the installed file and classed the request `identified`,
  while Windows started a changed copy from a folder the user can write. In (b) nothing on the prompt differs from a
  genuine request. A rule that allowed the installed file would have elevated the copy. In (a) the name on the prompt
  (`helper-a.exe`) differs from the location's file name; that catches only unsigned files without a product name.
- **What still works:** the publisher check caught both mixed cases (c1, c2), as the review expected.
- **Where else the path could come from.** `consent.exe`'s own command line names the Application Information
  service's process, a size and an address (for example `consent.exe 6276 620 0000026AE8137C10`): the request block
  that `consent.exe` reads. A LocalSystem broker could read the executable path from there instead of from the
  prompt. That interface is undocumented and was not measured here. Short of that, the check after start (H26) would
  have flagged all six runs of (a) and (b), since the started image differs from the observed path, but only after
  the program ran.
- **Decision (C1):** automatic rules stay off for the native route; technician approval is unaffected. They can come
  back only if WS5b takes the executable path from a source the requesting program cannot set, and R2 passes again
  on that source.

#### R2 N1. A drive letter means different files in different logon sessions

**What was run** (from the WS4 verification, finding N1). Drive letters are per logon session, so the same string
can name different files in two sessions of one user. A small test caller
([`aicall/sessmap.c`](https://github.com/Slopapalooza/it-kajigger/blob/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/agent/research/native-uac-proto/aicall/sessmap.c), research only), run as the standard
user, points a spare letter `T:` at a "real" folder in the console (interactive) logon session, then starts a copy
of itself in a **second logon session** of the same user, made with throwaway network-only credentials (as
`runas /netonly` does). That copy points the same `T:` at a "decoy" folder in its own session and asks for elevation
of `T:\app.exe` with `ShellExecuteExW("runas")`; the lab hand approves through our tile. The two folders hold
different copies of the test program. A control elevates the resolved decoy path (no drive letter) from the same
second session. Three runs of the letter case, one control.

| What resolves `T:\app.exe` | Sees |
| --- | --- |
| The requester's second logon session (where the request is made) | the **decoy** (`...\itkj-n1\decoy\app.exe`) |
| The interactive (console) logon session | the **real** file (`...\itkj-n1\real\app.exe`) |
| SYSTEM (the broker and observer) | **nothing**: `T:` is undefined, so the shown path cannot be opened or hashed |

- **The elevation does not start anything: it fails with `ERROR_PATH_NOT_FOUND` (3 of 3).** The prompt appears and
  is approved, but the launch fails, because the elevated process is created under a *different account* (the
  released temporary administrator), whose logon session does not carry the requester's per-session drive map. The
  control, elevating the resolved path from the same second session, started the decoy every time (1 of 1), so the
  drive letter is the only reason the letter case fails.
- **So this remap cannot make Windows start a decoy under our model** — releasing to a separate administrator
  account is what defeats it — but the result must not be leaned on. It also shows the deeper rule: a drive-letter
  path is meaningless outside the session that defined it. The prompt showed `"T:\app.exe"` as the location while
  that string named the decoy to the requester, the real file to the console session, and no file to SYSTEM; the
  observer (SYSTEM) could not hash it at all.
- **Decision — the product's same-file check must pick its token (N1).** The check WS5b runs before release must
  not compare drive-letter paths. It must (1) canonicalize the request to a session-independent form (a volume-GUID
  `\\?\Volume{…}` or `\Device\HarddiskVolumeN\…` path), (2) resolve and compare while impersonating the token that
  will actually open the file — neither SYSTEM nor the interactive user, both of which resolve the letter
  differently or not at all — and (3) treat a path it cannot canonicalize in that token's context as unverifiable
  (show the raw string to the technician as untrusted, and never auto-approve on it). The post-start check (H26)
  must read the started process's image by handle (`QueryFullProcessImageName`), not by reopening the path string,
  since SYSTEM cannot resolve a per-session letter.

### R3. Without the module: the same 122 s, and the same 4625 for a typed password

**What was run.** The provider unregistered (Windows' own prompt, no tile, no observer). (1) Three prompts from a
`runas` caller waiting for the result, left untouched, timed from `consent.exe`'s start to its exit on a process
handle held from the start. (2) Elevations by typed password for Lab Admin, three without the provider and two with
it, each followed by reading the Security log for the account.

| Case | Runs | Result |
| --- | --- | --- |
| Untouched, provider unregistered | 3 | Closed 122.14, 122.15 and 122.18 s after `consent.exe` started; the caller got 1223 9.5 to 11.1 ms later; no tile log line (with the provider, P1t: 122.14 to 122.20 s) |
| Typed password, provider unregistered | 3 | Elevated as Lab Admin, 3 of 3; two 4624 of logon type 2 and one 4625 of type 11 with `0xC000010B`, each time |
| Typed password, provider registered | 2 | The same, 2 of 2 |

- **The limit is Windows' own, measured both ways.** An untouched prompt closes 122.1 to 122.2 s after it opens
  whether or not our provider is registered.
- **The 4625 of type 11 with `0xC000010B` comes with every elevation by credential**, a typed password as much as
  our release. It is Windows' own and normal; alerting must not count it as a failed sign-in (must-know item 3).

### R4. Any input restarts Windows' count: a keyboard "Yes", and moving the pointer too

**What was run.** (1) Three prompts done by keyboard only, with no mouse input at any time and no approval: 20 s
after the prompt opened, Tab (to "More choices"), Enter (opens the list with focus on our tile's entry), Space
(selects it); 40 s after it opened, Tab (to "Yes") and Enter (sends the request). (2) Two prompts where the request
was sent with a mouse click on "Yes", then the pointer moved across the prompt every 10 s for 200 s, between the
title and the credential list, without a click and with no approval. The first two passes of (2) sent no move at
all (a fault in the lab script's point calculation, found because the moves had no timestamps); they are kept as
four more prompts with a mouse "Yes" and nothing after it, and (2) was run a third time with the moves confirmed by
the lab hand.

| Case | Runs | Prompt closed | Caller got |
| --- | --- | --- | --- |
| Keyboard only: keys at 20 s, Enter on "Yes" at 40 s | 3 | 122.03 to 122.05 s after the Enter on "Yes" (162.4 s after it opened; 141.7 s after the Space that selected our tile) | 1223 |
| Request sent by mouse, then the pointer moved every 10 s for 200 s (19 moves), no click | 2 | 122.01 and 122.02 s after the last move: 313.6 s after the click that sent the request | 1223 |
| Request sent by mouse, nothing after (passes 1 and 2) | 4 | 122.04 to 122.07 s after the click that sent the request | 1223 |

- **Pressing "Yes" with the keyboard restarts the count like a click.** Each keyboard-only prompt closed 122.0 s
  after the Enter that sent the request, not after the keys at 20 s and not after the prompt opened. The ruling's
  fallback (end the budget at "prompt start + 115 s" if a keyboard "Yes" did not restart the count) is not needed.
- **Moving the pointer over the prompt restarts it as well.** With a move every 10 s the prompt stayed open for the
  whole 200 s and closed 122.0 s after the last move. So Windows' limit is about 2 minutes without any input in the
  prompt, not 2 minutes without a click, and a user who moves the mouse over the prompt keeps it open.
- **What this means for the product.** The earliest the prompt can close after the request is sent is 122 s after
  the "Yes", for mouse and keyboard users alike, so `native_wait_s` counted from that "Yes" stays the right budget.
  The prompt may live longer when the user moves the mouse; the product must not count on that, and it must never
  move the pointer or send any other input to keep the prompt open (the plan's rule against input becomes concrete:
  a pointer move would work as a keep-alive). Whether the product accepts an approval that arrives after
  `native_wait_s` while the prompt is still open is WS5b's choice; the broker's live-host check keeps either answer
  safe.

### R5. Approvals at 110 s and 118 s: all continued

**What was run.** Automatic continuation off. The technician's approval arrived 110 s after the "Yes" that sent the
request (5 runs) and 118 s after it (3 runs); the lab hand pressed the second "Yes" 1 s after our tile's status
changed to approved.

| Approval after the "Yes" that sent the request | Runs | Continued (exit 42 as the temporary account, one release) | Second "Yes" | Prompt closed (with the release) |
| --- | --- | --- | --- | --- |
| 110.05 to 110.06 s | 5 | 5 of 5 | 111.4 to 111.7 s | 112.3 to 112.5 s |
| 118.06 s | 3 | 3 of 3 | 119.4 to 119.6 s | 120.3 to 120.5 s |

- **An approval is usable until about 2 s before Windows' 122 s.** At 118 s the user's second "Yes" 1.5 s later still
  reached the tile, and Windows used the credential; the prompt closed with the release 120.3 to 120.5 s after the
  first "Yes".
- **The ruling's numbers hold.** A `native_wait_s` of 100 s, with the server's upper bound of 105 s, leaves the user
  at least 15 s after the budget ends to press the second "Yes" for an approval that came just in time, and an
  approval that arrives up to about 118 s after the "Yes" can still be used if the user is quick. The product should
  not count on the last 4 s: past 118 s it is a late approval for the user's next try (U8).

### R6. Keyboard use after the observer opened the details: everything stays reachable

**What was run.** Our tile selected with the mouse; the observer then opened "Show more details", which leaves
keyboard focus on the "Hide details" link. From there, one full Tab cycle was recorded, then: (1) Tab to "Yes", Enter
to send the request, and Enter again after the approval (3 runs); (2) Tab to the credential list, Down twice to Lab
Admin, Space, the password typed, Enter (3 runs). The same two once each without the observer's opening, where focus
stays on our tile's entry in the list.

| Start of focus | Tab order (one cycle) | Tabs to "Yes" / "No" / the list | Route 1: "Yes" by Enter | Route 2: password by keyboard |
| --- | --- | --- | --- | --- |
| "Hide details" (observer opened the details) | More choices, our tile's entry, Yes, No, Hide details | 3 / 4 / 2 (Shift+Tab, in the mapping run: 2 / 1 / 3) | Request sent, then continued: exit 42 as the temporary account, 3 of 3 | Lab Admin selected, focus in its password field; exit 42 as Lab Admin, 3 of 3 |
| Our tile's entry (no opening) | Yes, No, Show more details, More choices, our tile's entry | 1 / 2 / 0 | 1 of 1 | 1 of 1 |

- **Nothing becomes unreachable.** After the opening, a keyboard user needs two more Tab presses to reach "Yes" and
  two more to reach "No"; the order is otherwise Windows' usual one. Both routes worked every time.
- **Key sequences that work**, for the product's help text and tests: from the link, Tab Tab Tab Enter sends the
  request, and Enter continues after approval (focus stays on "Yes"); Tab Tab, then Down to an administrator's
  entry, Space, the password, Enter takes the password route. Space on a password entry selects it and puts focus
  in its password field.

### R7. The early-click outlier: not reproduced

**What was run.** "More choices" and then our tile clicked with the mouse, either as soon as the prompt was usable
(the password field had focus) or 5 s after it; nothing after that, no request sent. Five runs each, timed on a
process handle held from `consent.exe`'s start.

| Clicks | Runs | Tile click after the prompt was usable | Prompt closed after the tile click | After the prompt opened |
| --- | --- | --- | --- | --- |
| At once | 5 | 0.88 to 1.23 s | 122.03 to 122.06 s | 123.2 to 123.6 s |
| 5 s in | 5 | 5.81 to 6.47 s | 122.03 to 122.06 s | 128.1 to 128.8 s |

- **A click restarted the count in 10 of 10**, including five made at the same moment as the P1t run that did not
  (0.9 s in). That run stays unexplained: one of 36 prompts left to reach the limit (14 in P1t, 3 in R3, 9 in R4, 10
  here). The rule is described as measured: Windows closes the prompt about 122 s after the last input in it (a click, a
  key press or a pointer move, R4), or after it opened if there was none.
- **It does not change the budget.** `native_wait_s` counts from the "Yes" that sent the request, and every "Yes" in
  the evidence restarted the count: by mouse 10 of 10 (6 in P1t, 4 in R4), by keyboard 3 of 3 (R4). If a "Yes" ever
  failed to restart it, the prompt would close earlier than planned and the approval would wait for the user's next
  try (U8); the broker releases only to a live prompt either way.

### R8. The broker's state rules, asked from a genuine prompt: 9 of 9 refused, nothing delivered

**What was run.** The tile's lab switch `ProbeAttempt` makes a genuine `consent.exe` ask, at each "Yes", for the
release of an earlier attempt named in the switch (with that attempt's own instance nonce); whatever comes back is
wiped unused. For this rerun the tile reads the switch at each "Yes" instead of once per host, so it can be aimed at
an attempt created earlier in the same host. Three runs of each case; in every run the probing prompt then went on to
its own approval, and its own elevation continued (exit 42).

| Earlier attempt | Asked from | Requests | Delivered | Broker's reason, every time | Earlier attempt afterward |
| --- | --- | --- | --- | --- | --- |
| Approved, then the prompt closed with "No" | A new prompt (another `consent.exe`) | 6 (2 per run: the "Yes" that sent and the "Yes" that continued) | 0 | "host process ... is not the attempt's host ..." | `prompt_closed`, 0 releases |
| Approved, then superseded: a wrong password for Lab Admin made Windows re-create our provider | The new tile instance in the same prompt | 6 | 0 | "attempt is superseded, not approved" | `superseded`, 0 releases |
| Released once with a credential Windows rejected (lab fault) | The new tile instance in the same prompt | 3 (automatic approval: one "Yes" per run) | 0 | "attempt is released, not approved" | `released`, still 1 release |

- **Each rule refused a verified host.** Every request came from a genuine `consent.exe` that the broker had
  verified (`trusted` in each refusal), so these are the state rules at work, not consumer verification.
- **Rule order.** A released attempt is refused by its state before the "already released once" count is reached;
  that count is a second line that only matters if the state were ever wrong. The product's unit tests should cover
  it on its own (H10).

### R9. An administrator's own consent prompt: unchanged, and our provider is never created

**What was run.** Lab Admin signed in at the console (the automatic sign-in was switched for this rerun and back
afterward), with the requester in its session and its ordinary, filtered token. Twenty elevations of the test
program with the `runas` verb, the provider registered and unregistered in turn; the lab hand pressed "Yes" 1 s
after the prompt showed it.

| Provider | Runs | Elevated (exit 42 as Lab Admin, high integrity) | "Yes" on screen after the request (median, range) | Program started after "Yes" (median) | Tile log lines |
| --- | --- | --- | --- | --- | --- |
| Registered | 10 | 10 of 10 | 253 ms (239 to 616) | 92.5 ms | 0 |
| Unregistered | 10 | 10 of 10 | 249 ms (235 to 420) | 93.0 ms | 0 |

- **Windows does not ask credential providers for an administrator's own prompt.** It is the consent prompt
  ("Yes"/"No", focus on "No" both ways), and the tile log has no line at all in the R9 window, against 66 lines
  (two `CreateInstance` calls) in the R4 run just before it. Our tile never exists there.
- **D5 holds for technicians' own sessions.** An administrator elevating on their own computer gets the same prompt
  in the same time with the module installed; the slowest of each set was the first after the restart. The plan's
  WS8 needs no separate test for this beyond a regression check.

## Limits of these results

- One Windows build for the gates (11 Pro 25H2, 26200.7840) and its next monthly update for the reruns
  (26200.9974, installed by Windows Update between the two), workgroup, local accounts, the console session, UAC at
  its defaults. No domain, no remote desktop session, no Windows 10, no Administrator protection in this run.
- A stub broker: no server, no journal, no supervisor. Approvals are scripted (policy after 1.5 s, or a technician
  after a set delay). P5 (failure survival) is not in the prototype by design.
- The lab hand presses buttons with real mouse input and types with real key input on the secure desktop, as
  LocalSystem. Screen readers and real users were not tested.
- Switching user was stood in for by disconnecting the console session.
- The prototype's observer does not yet parse the `.msi` details block or use a language-independent rule for
  unsigned publishers (both noted in P3).
- R2's test caller uses the Application Information service's request interface as published in public research;
  it is not a documented Windows API. It shows what a program can do, not every way to do it.
- Windows' 2-minute limit was measured for mouse clicks, keyboard use and pointer movement over the prompt (P1t, R4,
  R7). Not tested as restarts: touch, pen, a screen reader, pointer movement outside the prompt, and the observer's
  opening of "Show more details" through UI Automation (no input). The opening and movement outside the prompt
  cannot make it close before 122 s after the "Yes" that sent the request; whether a "Yes" by touch or pen restarts
  the count like a click is not known.
- Rejected credentials (P4, P6) were produced by lab faults: the broker left the account disabled or substituted a
  wrong password at release. Other real causes (a password policy, a sign-in restriction) were not reproduced; the
  prompt's behavior should be the same, with a different status in the 4625.
- Closing at sign-in was measured with the four P1 targets. P7's workflows ran with the plan's setting (close at
  first process, or at `auth_s` without a process); P6 showed the closure does not reach a program already running.
- P7's workflows are stand-ins (Q4): a test `.msi`, the prototype's own program as an installer that starts a second
  elevated process, as an updater in the user's profile and as a program with per-user settings, and an inbox printer
  driver package already in the driver store (no first-time driver install). Real products may elevate or store
  settings differently, and one run of each on the password route (two for settings) was the control.

## Evidence

Raw evidence is kept with the lab notes, outside the repository:

- One folder per gate (`p0`, `p1`, `p1t`, `p2`, `p3`, `p4`, `p6`, `p7`), each with `results.jsonl` (one line per
  trial), `progress.log`, and the broker's and tile's logs as they stood after that gate.
- `p1t\life`: P1t's follow-up timing run. Its computed `life_s`, `request_to_exit_s` and
  `caller_returned_after_exit_ms` fields are wrong, because the script did not capture `consent.exe`'s exit time;
  the raw timestamps in the same lines (`consent_start`, the caller's `t0` and `t_return`, the clicks) and the
  broker's `host_exit_seen` give the values quoted in P1t (gate review correction).
- `p7`: the broker and tile logs for P4, P6 and P7, which ran back to back, with the installer logs in `p7\msi`.
  `p4\run1` keeps P4's first run, whose failed sign-in case a lab-script race spoiled.
- `r`: the gate review's reruns. `results.jsonl` has one line per trial, R1 to R9 and the R2 N1 variant; R2's first
  pass, whose caller could not read the service's reply, is kept and marked by `rpc_exception` 1783. N1's per-trial
  JSON (the two logon sessions' resolutions and the started image) is in `r\n1\`. R4's pointer-move lines carry
  `pass`: lines without it and `pass` 2 sent no move (their `moves` are empty timestamps), `pass` 3 is the valid run
  with each reply of the lab hand. Also `progress.log`, the broker and tile logs, and `explore\` with the keyboard
  mapping runs, the test caller's first trial, the pointer-move debugging (`dbg-move.log`, `movetest.log`) and the
  R9 sign-in switch transcripts (no secrets in them).
- `scripts\` with every lab script and the analysis scripts; `shots\` with the screenshots; `uia-dumps\` with two raw
  UI Automation trees of the prompt.

The lab log, with every change made to VM 165 and how to undo it, is `native-uac-proto-lab.md` in the same folder.

Screenshots used here are in [`native-uac-prototype/`](native-uac-prototype/): the password option pre-selected
([r01](native-uac-prototype/r01-password-preselected.png)), our tile selected
([r02](native-uac-prototype/r02-tile-selected.png)), a broker status update while waiting
([r03](native-uac-prototype/r03-status-update.png)), approved ([r04](native-uac-prototype/r04-approved.png)), and
details opened by the observer ([r05](native-uac-prototype/r05-details-opened-by-observer.png)).
