# Native UAC credential release: gate review

Date: 2026-12-08. Status: review of research, not a product change. Gates: S2.5 and S2.6 of
`docs/plans/jit-design-v2.md` (branch `jit-v2`). Reviewed: the interim prototype report
`docs/research/native-uac-prototype.md` and the prototype in `agent/research/native-uac-proto/` at commit `9cb75a9`,
with the raw trial files.

## Verdict

**Go, with conditions.** Build the native route in WS5b. The hand-off fallback is not needed.

**Updated after reruns R1 to R9** (see "Rerun ruling" at the end): the verdict stands. C1 is no longer temporary:
automatic rules stay off for the native route for as long as the prompt is the only source of the program's identity.
C3 is met. The keyboard part of C4 is met. One hard requirement is new (H28), and native prompts are classed
`displayed` at most.

Every hard gate passes on numbers I recomputed from the raw trial files: P0, P1, P1t, P2 and P3 minimum. P3 Full
passes as the plan words it. Four conditions apply:

- **C1. Automatic rules stay off for the native route until two measurements are in** (R1, R2). Technician approval
  can ship without them. The evidence shows that `identified` names a program file, while the arguments choose the
  work (`mmc.exe` with any `.msc` file), and nothing yet shows that the path on the prompt is the file Windows
  starts when a program asks the Application Information service directly.
- **C2. The product must differ from the prototype in the ways listed under "Hard requirements for WS5b"** (H1 to
  H27). The ones that would be security faults if copied as they are: the lab pipe permissions (H8), the timer that
  runs before the tile is selected (H1), and the "selected now" test for automatic continuation (H27).
- **C3. The wait numbers are provisional** until three short reruns (R3, R4, R5): 100 s is accepted as the default,
  but what restarts Windows' count is only measured for mouse clicks.
- **C4. The observer's opening of "Show more details" ships only with the guard in H21**, after the keyboard check
  in R6, and with U4's wording corrected, because the opening does move keyboard focus.

None of the reruns holds up the start of WS5b.

## What was reviewed, and how

- The gate criteria, read from the plan (S2.5 pass rules, S2.6 failure rules, the maintainer's answers to Q1 to Q3, D5).
- The interim report and every source file of the prototype at `9cb75a9`.
- The raw evidence: each gate's `results.jsonl`, the broker and tile logs, and the lab scripts. I recomputed the
  gate numbers with my own scripts instead of trusting the lab's analysis scripts.
- The final report (commit `e62f231`, P4, P6 and P7) appeared while this review ran. I read it and recomputed P4 and
  P6, because the closure ruling depends on them. P7 was not reviewed in depth.
- Nothing was run on any virtual machine. This review read files only.

## Per-gate table

| Gate | Ruling | What the raw data shows | What it does not show |
| --- | --- | --- | --- |
| **P0.** Password elevation unchanged (stop gate) | **Pass** | 360 of 360 elevations by password succeeded (exit code 42, high integrity): provider absent, present, broker stopped, observer killed, provider file missing, and each of the 19 COM methods Windows calls forced to fail (10 of 10 each). The password field had first focus in 360 of 360. Time to a usable prompt: median 272.9 ms without the provider and 282.3 ms with it (+9.4 ms against a limit of +100 ms, n = 20 each; the means are 282.4 and 281.3 ms, so the difference is inside the run-to-run spread). | A broker that runs but does not answer; an administrator's own consent prompt; password entry by keyboard alone. The first is settled by the code (no pipe call before the tile is selected). All three become product tests (H7, R9). |
| **P1.** The original operation continues (hard) | **Pass** | 10 of 10 for each target. `runas` with a waiting caller: the target reported the temporary account's SID, high integrity, the user's session and the requester as parent, and the caller got exit code 42. From Explorer: the same, parent `explorer.exe`. Per-machine `.msi`: installed, `msiexec` exit 0. `services.msc`: `mmc.exe` at high integrity as the account. One prompt, one release and one target instance per run, so no relaunch. The status text changed 5 times without input in 10 of 10. | The lab script marks the `.msi` rows `ok = false` because it looked for a process as the account and an install has none; the install itself is proven by the file, the registry value and the installer log. P1's observation fields came from an older observer build; P3 was rerun in full on the committed build, so no gate depends on them. |
| **P1t.** Wait length (hard) | **Pass.** Limit: about 122 s | Approvals 5, 60 and 110 s after the "Yes" continued (one run each). Left waiting, the prompt closed 122.03 to 122.06 s after the "Yes" in 6 of 6 timed cases, and 122.14 to 122.20 s after it opened when untouched (3 of 3). The broker saw the exit 10 to 13 ms later; the caller got 1223. | Whether keyboard input restarts the count; a control with the provider unregistered; more than one run at 110 s. One of 14 waiting prompts closed 122 s after it opened although it had been clicked 0.9 s in. |
| **P2.** Consumer verification (hard) | **Pass**, one method caveat | 0 credentials delivered in the 21 negative runs. All 23 refusals in the broker log (8 first contacts, 15 release requests) are the lab's impostor processes. No genuine `consent.exe` was refused (562 of 562 connections through P1t). The secure credential dialog (`LogonUI.exe` under `winlogon.exe`) was refused on image path and parent. Program, Windows Installer, COM elevation and packaged-app requests all arrived as `consent.exe` under the Application Information service, and Windows used the credential in each. | The broker's state rules (already released, superseded, other host, wrong nonce, session changed) never refused a request from a verified `consent.exe`: 0 such refusals against 280 releases through the final run. Those cases show the right state and zero deliveries; the refusal itself is proven by reading the code. The secure credential dialog is one run. "Switch user" was replaced by a disconnect. |
| **P3 minimum.** Name and publisher (hard) | **Pass** | Name, publisher and origin read in 20 of 20 program prompts with no control operated, in about 150 ms. | All 20 are the same unsigned test program. `services.msc` and COM elevation prompts have three text blocks instead of four; they were read correctly in 2 runs each. |
| **P3 Full.** Path, hash, publisher | **Pass as worded**; C1 limits its use | With the observer opening "Show more details": path read, file hashed and publisher consistent in 20 of 20 (about 1.1 s). Our tile stayed selected and the window neither moved nor resized in 20 of 20. Afterward the password route worked 10 of 10 and the tile route 10 of 10. Keyboard focus moved to the link in 20 of 20. | That the path line names the file Windows will start, and what the arguments do (C1). Publisher consistency for a signed program rests on 4 observations (`mmc.exe` three times, one packaged app); the 20 runs are an unsigned program, where "consistent" means the prompt says unknown and the file has no signature. |
| Automatic continuation (measured, not a gate) | **Enough to build**, off by default | 10 of 10 continued without a second "Yes", the release 40 to 150 ms after the approval. Withheld 5 of 5 after the user moved to the password option (which then worked) and 5 of 5 when the user never pressed "Yes". | Leaving the tile and coming back before the approval; an approval after the wait budget. The prototype tests "selected now"; the plan says "never left". |
| P4, P6, P7 (not stops; added after the interim report) | Noted | P4: 31 of 31 prompts as claimed, one approval never gave two sign-ins. P6: closing the credential at sign-in broke 0 of 64 runs across the four P1 targets, closing 453 to 695 ms after release and before any process as the account. | P7 not reviewed in depth. |

## Is the method sound?

### Consumer verification (P2): sound against everything short of LocalSystem

The check is hard to forge because its decisive facts come from Windows and not from the client. The broker
impersonates the pipe client and reads its token: user LocalSystem, system integrity, and a session that is the
pipe's session and not session 0. No standard user or administrator process can present that token. The process
facts (image path, signer, parent) are looked up by process ID; the broker takes a process handle first and compares
process ID and creation time before and after, which closes process ID reuse.

The case that matters most is another LocalSystem host of credential providers in the user's session: the secure
credential dialog, which returns the packed credential to the program that asked for it. It matches `consent.exe`
on user, integrity, session and signer. Image path and parent tell them apart, both are checked, and the provider
itself refuses to offer the tile outside `consent.exe`. It was tested once and refused.

Code that already runs as LocalSystem can defeat the check. The plan puts that outside the threat model, and such
code can create administrators without us.

Four things are weaker in the prototype than the product may be:

- The lab pipe lets every signed-in user connect, so that impostors reach the check. The product pipe is for SYSTEM
  only (H8).
- The tile checks only that the pipe's server runs in session 0. It should require LocalSystem and the installed
  broker's image (H5), because the tile shows the server's status text on the secure desktop.
- The Application Information service's process ID must be read at each check, never cached (H9).
- The state rules are untested from a verified host (table above; R8, H10).

### The 122 s limit (P1t): the limit holds, the restart rule is half measured

The value is solid: 14 prompts, all closed 122.0 to 122.2 s after some event, the same with the tile never touched,
and status updates did not extend it. Safety does not depend on it, because the broker releases only to a host
process that is still alive and saw every exit within 13 ms.

What restarts the count is less solid. A "Yes" click restarted it in 6 of 6 cases, a click at 90 s did once, and a
tile click did once. In the idle run "tile selected, no updates", the broker's timestamps put the host exit 121.0 s
after the tile click, which is 122.0 s after the prompt opened: the "More choices" and tile clicks 0.9 s into the
prompt did not restart it. So 13 of 14 prompts fit "122 s after the last click", and one does not. The report's
sentence that this run "agrees" is not what its timestamps say. Keyboard input, mouse movement and a prompt without
the provider registered were not measured (R3, R4, R7).

### Observation (P3): `identified` names a file, not yet the work

The reading itself is sound: the observer checks that the window belongs to the verified process, keeps only
elements owned by that process, and treats the text as untrusted. Three gaps matter before automatic rules may use
the result.

1. **The arguments choose the work.** The prototype classed `"C:\Windows\System32\mmc.exe" services.msc` as
   `identified` on the hash of `mmc.exe`. A rule that allows that file would allow any `.msc` file, including one
   the user wrote. The same holds for command interpreters, script hosts and installers. The plan already binds
   "the same SHA-256 and arguments" for a late approval; rules need the same binding (H24, R1).
2. **The path line is the request's command line.** It carries the arguments, so it is not the image path. Requests
   that go through the shell build it from the file being started, so there it is accurate. A program can also ask
   the Application Information service directly and give the executable and the command line as separate values,
   as `CreateProcess` allows. If the prompt then shows the command line while Windows starts the executable, the
   observer hashes a file that does not run. The name and publisher on the prompt would still come from the real
   executable, which catches a signed file passed off as an unsigned one, but not an unsigned file with the same
   name or another program from the same publisher. This is my reading of the interface, not a measurement (R2).
3. **The file can change between the hash and the start** when the user can write to it or to a folder above it.
   The prototype also opens the file twice, once to hash and once to check the signature (H23).

Smaller faults, all in H22 and H23: the path is picked by a heuristic ("the first details line that holds a drive
path"); the unsigned case is recognized by the English word "unknown"; the name, publisher and origin have no
automation IDs and are found by position; for an `.msi` the whole details block was taken as the path (the class
stayed `displayed`, which is the right result).

## Rulings on the four questions

### (a) Focus moves to "Show more details" when the observer opens it: acceptable; do not restore focus

- **Under Q1:** the maintainer allowed opening the link once the user has selected our tile. Focus landing on the link is
  what Windows does when the link is operated; the observer operates nothing else. In 20 of 20 runs the selection
  did not change and the window did not move.
- **Under D5:** nothing happens on a prompt where the user never selected our tile, so the plain password route is
  untouched. After the opening, the password route still worked 10 of 10 and the tile route 10 of 10. Enter on the
  focused link only hides the details again (3 of 3); it sends nothing.
- **Restoring focus is the wrong fix.** It would be a second action on the prompt, which Q1 does not allow, and it
  is the action that could pull focus out of a password field while someone types.
- **The guard that makes this safe (H21):** the observer opens the link once per prompt, at once after selection,
  and only if at that moment our tile is the selected credential and keyboard focus is on our tile's item. If focus
  is anywhere else it does not open the link and the request stays `displayed`. In all 20 runs focus was on our
  tile's item before the opening.
- **Follow-up:** U4 says the observer "never types or moves focus". That sentence is now wrong and should read
  "never types; the only focus change it causes is the one Windows makes when the link is opened". The maintainer should be
  told, because Q1 was answered before this was known. R6 checks that a keyboard user can still reach "Yes", "No"
  and the password option from the link.

### (b) `native_wait_s` = 100 s from the "Yes" that sent the request: accepted as the default

- 100 s leaves about 22 s for the approval to arrive and, with automatic continuation off, for the user to press
  "Yes" a second time. That is tight but workable, and an approval the user does not use in time stays redeemable
  on the next attempt under the plan's late-approval rule.
- The broker counts it from the moment the tile's request arrives, on a monotonic clock. The server enforces an
  upper bound of 105 s and the plan's default changes from 120 to 100 (U8, and the settings defaults from WS0).
- It is advice to the user and the technician, never a safety control: release still requires the live host (H13).
- Provisional until R3 to R5. If R4 shows that a keyboard "Yes" does not restart Windows' count, the budget must
  end at the earlier of "Yes + `native_wait_s`" and "prompt start + 115 s".

### (c) Automatic continuation (Q2): enough evidence to build, off by default

The plan asked for 10 runs and for it never to fire after the user moved to the password option or never pressed
"Yes". The data is 10 of 10, 0 of 5 and 0 of 5. WS5b may build it behind `native_auto_continue`, with the stricter
rule in H27: once the user leaves our tile after the "Yes", that attempt never continues by itself, even if they
come back. The prototype would continue in that case. P4's "the user leaves and comes back" runs do not test this:
the automatic continuation switch was off in P4 and the user had not pressed "Yes".

### (d) What WS5b carries over

The five items named in the brief, with where they are below: packing format (H3), the old-instance rule after a
wrong password (H11), sign-in detection (H15), the 4625 noise (H17), closure timing (H16). The full list follows.

## Hard requirements for WS5b

**The tile (in `consent.exe`)**

- **H1. Nothing before selection (U3).** No timer, thread, pipe call or field update until `SetSelected`. The
  prototype starts a 200 ms timer in `Advise` and writes the status field about 225 ms after it loads, on every
  prompt, including those where the tile is never chosen. P0 shows that version harmless; the product must not
  copy it, and P0's timing is measured again on the product build.
- **H2. The dialog's thread never waits on the broker without a deadline.** Keep the prototype's helper-thread
  exchange. Test with the broker suspended.
- **H3. Packing.** `KERB_INTERACTIVE_UNLOCK_LOGON` with message type 2 and Negotiate, or
  `CredPackAuthenticationBufferW`. Never message type 0: Windows rejects it (3 of 3). Wipe the password after
  `GetSerialization` returns, and wipe at once whatever `SetSerialization` hands back after a rejected credential
  (it holds our password); use only the account name from it.
- **H4. Offer the tile only for `CPUS_CREDUI` inside `consent.exe`.** No lab switches in the shipped binary
  (`OfferEverywhere`, `FailMethod`, `ProbeAttempt`, `PackMode`, `AutoSubmit`).
- **H5. Trust the pipe only if its server is LocalSystem in session 0 and its image is the installed broker.** Open
  it at identification level, as the prototype does.
- **H6. One "Yes", at most one release request.** Raise `CredentialsChanged` only for an automatic continuation
  that is allowed; never otherwise, because it makes the dialog list its credentials again.
- **H7. Keep the panic guard and module pinning.** P0's forced-failure matrix (19 methods, provider file missing,
  broker stopped, observer killed) runs on every product build.

**The broker**

- **H8. The elevation pipe is for SYSTEM only.** The lab permissions, which let every signed-in user connect, must
  not ship. Keep the refusal of remote clients and the first-instance flag.
- **H9. Verify the consumer on every connection, all checks, fail closed:** token user LocalSystem; system
  integrity; token session equal to the pipe client's session and not 0; image path exactly
  `%SystemRoot%\System32\consent.exe`; signer "Microsoft Windows", with an unreadable image counted as a refusal;
  parent equal to the Application Information service's process ID read at that moment, and older than the client;
  the process handle held from the first check to the end of the attempt; process ID and creation time bound to
  the attempt. Image path and parent are both required: the secure credential dialog matches on everything else.
- **H10. Release only when all of these hold:** the attempt is approved and never released; the request comes from
  the attempt's own host (process ID, creation time, live handle) with the attempt's instance nonce; the session is
  active with the same user; the journal entry is on disk before the password leaves. One release per decision
  (U7). Each rule gets a unit test and a product-lab test from a verified host (R8).
- **H11. A new provider instance in the same host is a new attempt.** Earlier attempts of that host are superseded
  and never released, and an approval never moves to another attempt by itself. Windows creates the provider again
  about 4 s after a wrong password for another account, and after it rejects our own credential.
- **H12. Watch the host by its process handle** (exit seen in 11.5 ms median, 77 ms at most) and void the attempt
  when the session disconnects or its user changes.
- **H13. The wait budget is advice.** No safety rule depends on it or on the 122 s limit.
- **H14. Only where it was measured:** a standard user's credential prompt on the secure desktop. The plan already
  leaves the provider unregistered elsewhere; the broker also checks per prompt, because the setting can change
  after registration.

**Outcome and closure**

- **H15. Learn the outcome from the account's logon session, matched by SID.** Windows never calls `ReportResult`
  (0 calls against 584 `GetSerialization` calls). Good sign-in: a logon session about 400 ms after release (seen
  within 620 ms in 84 of 84). Failure: no logon session by `native_auth_s`, or sooner, a new provider instance
  that receives its own account in `SetSerialization`. Security-log events may confirm but are never the only
  signal: audit policy can turn them off.
- **H16. Close the credential at sign-in** (disable the account and set a new random password), with the first
  process and `native_auth_s` as later triggers. U9 changes accordingly. "First process" alone is wrong: a Windows
  Installer install never has a process as the account, so its credential stayed usable for the whole
  `native_auth_s`, and a 50 ms sweep missed 9 of 10 short-lived programs.
- **H17. One 4625 of logon type 11 with status `0xC000010B` accompanies every good release**, beside two 4624
  events of type 2. Never report it as a failed sign-in, and tell providers about it in the documentation, since
  their alerting will see it. Whether Windows logs the same for a typed password is not in the evidence (R3).
- **H18. Say "finished" only when a process was seen to end.** No process seen means unknown: the normal case for
  Windows Installer and for programs that live a few milliseconds.
- **H19. Closing the credential does not contain the work.** The elevated program keeps its token after the account
  is disabled. Only the end of the lease bounds it.
- **H20. Correlate processes by the account's SID, not by parent.** Windows makes the elevated program a child of
  the original caller.

**The observer and the evidence classes**

- **H21. One guarded action.** The observer acts only after our tile is selected and reads only elements owned by
  the verified host process. It may invoke the element with automation ID `ShowHideDetails`, found by ID and
  control type and never by its text: once per prompt, at once after selection and never later (so it cannot serve
  to keep the prompt open, U8), and only if our tile is the selected credential and keyboard focus is on our tile's
  item at that moment. No retry, no restoring of focus, no other control pattern.
- **H22. Fields found by position fail closed.** If the number or shape of the text blocks before the details link
  is not one of the known layouts, the request is `unidentified`.
- **H23. `identified` requires all of these**, otherwise the request is `displayed`: the path is parsed strictly
  (a quoted first token or a line that is one path; no heuristic); the final path, after links are resolved, is in
  a place the requesting user cannot write, for the file and every folder above it; the file is opened once with a
  handle that denies writing and deletion, hashed and signature-checked through that handle, and the handle is
  held until the first process as the account or the closure; the signer equals the publisher shown, and the
  unsigned case is recognized without matching English text.
- **H24. The evidence record carries the arguments as shown.** A rule that matches `identified` binds hash, path and
  exact arguments. A program that runs what its arguments name (`mmc.exe`, command interpreters, script hosts,
  installers) is never approved by a rule on the program alone. If Windows shortens long command lines on the
  prompt (R1), a shortened line makes the request `displayed`.
- **H25. `.msi` and COM elevation stay `displayed` this round.** The hash of an `.msi` does not cover transforms or
  properties on the command line. A COM elevation hands an elevated object to the requesting program, which the
  prompt does not name; the approval wording must say so, and no rule approves it.
- **H26. The check after start compares the started image with the observed one** (path and hash). On a mismatch it
  ends the lease and raises an alert. It is detection, as the plan says, and it misses programs that end within
  milliseconds unless the product takes a handle or the process creation event at sign-in.

**Automatic continuation**

- **H27. Behind `native_auto_continue`, off by default.** It follows only a "Yes" the user pressed on that attempt.
  Any `SetDeselected` after that "Yes" withholds it for the rest of the attempt; the tile reports selection changes
  and the broker, not the tile, decides. Never after the wait budget. When withheld, the tile raises no event and
  shows "Choose Yes to continue".

## Reruns and extra measurements

For VM 165, in priority order. None needs a release unless it says so.

| # | What to run | Record | Decides |
| --- | --- | --- | --- |
| **R1** | Arguments, no new code. With the observer on and our tile selected, one prompt each: (1) a copy of `services.msc` in the standard user's Documents folder, started elevated; (2) `cmd.exe /c whoami` started with the `runas` verb; (3) `powershell.exe -File` on a script in the user's folder; (4) the test program with a command line of about 600 characters. | The prompt's texts, the details line in full, and the observer's path, hash and class. For (4): whether the line is complete or shortened. | C1, H24 |
| **R2** | Executable path differs from the command line. Needs a small test caller that asks the Application Information service for elevation directly, in the standard user's session, with the executable set to one file and the command line's first token naming another. Three variants, 3 runs each: (a) an unsigned copy of the test program under another name, command line naming the installed test program; (b) the same with the same file name in another folder; (c) `mmc.exe` as the executable and the test program in the command line, and the reverse. Use the password route. | The prompt's name, publisher, origin and "Program location" line; the observer's path, hash and class; the image path of the process that starts. Pass: the location line always names the image that starts. If the caller cannot be built in reasonable time, say so; C1 then stays until WS9. | C1 |
| **R3** | Control without the module. Unregister the provider. (1) Three untouched prompts, timed to the millisecond from `consent.exe` start to exit. (2) One elevation by typed password; read the Security log for the administrator account. | Lifetimes (expected 122.0 to 122.3 s). Whether a 4625 of type 11 with `0xC000010B` appears beside the 4624 events. | C3, H17 |
| **R4** | Keyboard and mouse movement. (1) Three prompts where the tile is selected and the request sent by keyboard only, no mouse click at any time, no approval; note the key sequence that works. (2) Two prompts with the request sent by mouse, then the pointer moved across the prompt every 10 s without a click. | Time from the "Yes" and from prompt start to exit, to the millisecond. | C3, ruling (b) |
| **R5** | Late approvals, automatic continuation off, the lab hand pressing the second "Yes" 1 s after the status changes: approval 110 s after the first "Yes", 5 runs; 118 s after, 3 runs. | Continued (exit 42) or 1223, and the time of the second "Yes". | C3, the upper bound of `native_wait_s` |
| **R6** | Keyboard after the observer opened the details. From focus on "Hide details": (1) Tab to "Yes" and press Enter to send, 3 runs; (2) reach the password option by keyboard, type the administrator's password, Enter, 3 runs. The same two without the observer's opening, once each, for comparison. | Number of Tab presses to "Yes", "No" and the credential list; outcome. | C4, ruling (a) |
| **R7** | The outlier. (1) Five prompts with "More choices" and the tile click both finished within 1 s of the prompt appearing, nothing after. (2) Five with the same two clicks made 5 s after it appears. | Exit time relative to prompt start and to the tile click, to the millisecond. | How the limit is described; not a blocker |
| **R8** | State rules from a verified host, with the existing `ProbeAttempt` switch, 3 runs each: a new prompt's tile asks for release of (1) an attempt that was approved and then closed with "No"; (2) an attempt superseded after a wrong password; (3) an attempt already released, after a rejected credential. | The broker's refusal reason and 0 deliveries in each. May move to the WS8 product lab. | H10 |
| **R9** | An administrator's own consent prompt with the provider registered, 10 elevations as `labadmin` signed in at the console. | Outcome, timing against 10 without the provider, and that the provider was never created. May move to WS8. | D5 for technicians' own sessions |

Product-lab tests for WS8, not reruns (the prototype is known not to implement them): automatic continuation
withheld after the user leaves the tile and returns before the approval; withheld after the wait budget; a real
"switch user"; the secure credential dialog case repeated 10 times.

## Corrections to the prototype report

- P1t: the idle run "tile selected, no updates" closed 121.0 s after the tile click (122.0 s after the prompt
  opened), so it does not agree with "122 s after the last click". "A click restarts the count" holds for 13 of 14.
- P1t follow-up run: the computed lifetimes in `p1t\life` are negative because the script did not capture the
  `consent.exe` exit time; the raw timestamps are good and give the values quoted above.
- P2: I count 105 trusted first contacts and 90 trusted release requests in the P1 and P2 logs against the report's
  98 and 83. The difference is the same 7 prompts in both, probably smoke runs. No genuine prompt was refused in
  either count.
- P4 (final report): "it does not continue by itself when the user comes back (WS0's rule)" is not evidence for
  that rule. The automatic continuation switch was off, and the user had not pressed "Yes".
- "That 4625 is normal": true for every release measured, but no typed-password control is in the evidence (R3).
- "With or without our module" for the 122 s limit: inferred from prompts where the tile was never touched; no run
  had the provider unregistered (R3).

## Limits of this review

- One Windows build (11 Pro 25H2), one clone, local accounts, the console session: the same limits as the report.
- The concern in R2 is a hypothesis from how the launch interface works, not something I observed.
- I did not review P7's workflows, and I did not check screenshots against the UI Automation data.

## Evidence

Raw evidence (one folder per gate, each with `results.jsonl` and `progress.log`) is kept with the lab notes,
outside the repository.

## Rerun ruling

Date: 2026-12-08. Basis: reruns R1 to R9 at commit `0bd2f5e` on `claude/jit2-native-uac-proto-ddcd4f` (section
"Reruns after the gate review" of `docs/research/native-uac-prototype.md`), the trial records in
`native-uac-proto-evidence\r`, and contract 2 at `jit-v2` `dab7469`. Made under delegation while the maintainer is away. The
items under "For the maintainer" change what the maintainer approved and need their confirmation.

### Summary

- **The verdict stands: go.** Technician approval on the native route can ship. What the technician is told changes.
- **C1 changes from temporary to permanent.** Automatic rules stay off for the native route for as long as the
  prompt is the only source of the program's identity. R2 failed its pass rule: the prompt's "Program location" line
  is the requesting program's command line, and a standard user's program can make it name a file Windows does not
  start.
- **C3 is met.** 100 s is the default and 105 s the upper bound. The "prompt start + 115 s" fallback is dropped.
- **C4's keyboard part is met.** The opening of "Show more details" still needs the H21 guard and the contract's two
  remaining measurements.
- **H28 is new:** the product never sends input to the prompt.
- **Native prompts are `displayed` at most.** `identified` leaves the native route until a source the requesting
  program cannot set names the file Windows starts.
- **A mismatch at the first process already ends the account's processes** in the contract. Keep it, but it is not
  prevention and does not bring automatic rules back.
- **Reading the request block in the Application Information service's memory is out of bounds** for the product.
  The plan excludes it, and lifting that is the maintainer's decision.

### What I checked

I recomputed every rerun from the trial records (`r\results.jsonl`, 112 lines) and read the R2 test caller's source.
The report's numbers hold.

| Rerun | Recomputed from the records | Agrees with the report |
| --- | --- | --- |
| R1 | 14 of 14 prompts `identified` on the host program's hash; the two longest location lines (8,056 and 30,056 characters) read to the last character | Yes |
| R2 | Valid pass (the caller read the service's reply): control 1 of 1 names the started image; (a) 3 of 3 and (b) 3 of 3 `identified` on the installed file's hash while the started image was the copy, with another hash; (c1) 3 of 3 and (c2) 3 of 3 `displayed`, publisher not consistent. In the first pass (13 runs, reply unreadable) the started program's own report shows the same images | Yes |
| R3 | Untouched, provider unregistered: 122.14, 122.14 and 122.18 s. Typed password: two 4624 and one type 11 4625 in 5 of 5, three without the provider | Yes |
| R4 | Keyboard only: closed 122.03 to 122.05 s after the Enter on "Yes", 3 of 3. Pointer moved 19 times: closed 122.01 and 122.02 s after the last move, 2 of 2. The four runs whose moves were never sent closed 122.04 to 122.07 s after the click | Yes |
| R5 | Continued 5 of 5 at 110 s and 3 of 3 at 118 s, one release each | Yes |
| R6 | "Yes" by keyboard 3 of 3 and the password route 3 of 3 after the opening; 3, 4 and 2 Tab presses to "Yes", "No" and the list | Yes |
| R7 | Closed 122.03 to 122.06 s after the tile click, 10 of 10 | Yes |
| R8 | 15 release requests from verified hosts in 9 runs, 0 delivered | Yes |
| R9 | 10 of 10 with the provider and 10 of 10 without, no provider instance created, "Yes" shown after 253 and 248.5 ms (medians) | Yes |

Two things about the evidence:

- **The reruns ran on a newer build than the gates.** Windows Update moved VM 165 from 26200.7840 to 26200.9974
  between them. The 122 s limit and the tile's continuation were the same on both. The matrix row must name both
  builds.
- **The test caller does what the report says.** It calls the service's launch interface with the executable and
  the command line as separate values and reads the started image from the process handle the service returns.

### 1. C1, C3 and C4, and the new H28

| Condition | Ruling | Why |
| --- | --- | --- |
| **C1** | **Changed: permanent while the prompt is the only source.** Automatic rules do not apply to the native route. | R1: the arguments choose the work (14 of 14 `identified` on a Microsoft host while the work was the user's own file). R2: the location line is whatever the requesting program says (6 of 6 wrong file examined; in 3 the prompt was identical to a genuine one). |
| **C2** | Unchanged. H1 to H27 stand, with H23 and H24 changed below. | Nothing in the reruns touches them. |
| **C3** | **Met.** `native_wait_s` 100 s from the "Yes" that sent the request; the server refuses more than 105 s. | The limit is Windows' own (R3). A keyboard "Yes" restarts the count like a click (R4). Approvals at 110 s and 118 s continued 8 of 8 (R5). The outlier did not repeat in 10 runs (R7). |
| **C4** | **Keyboard part met.** The rest stands. | From the link, "Yes", "No", the list and the password route were reachable every time (R6). |

**C1 in detail.**

- The matrix can no longer "record R1 and R2" as a step toward `auto_rules: on`. R2 is recorded as failed, and
  `auto_rules` is `off` on every row.
- Automatic rules can return only with a source for the started file that the requesting program cannot set, with
  R2's variants run again on that source, and with a new gate review. WS5b does not attempt this.
- The report says technician approval is "unaffected". It stays allowed. Its wording and the class change (sections
  2 and 3).

**C3 in detail.**

- The second end of the wait budget that ruling (b) kept in reserve is not needed. WS5a's review listed it as drift;
  that item is closed.
- Not measured: a "Yes" by touch or pen. If one does not restart Windows' count, the prompt closes earlier than
  planned and the approval waits for the user's next try (U8). Release still needs the live host (H13), so this is
  not a safety question.
- The prompt can outlive the budget when the user moves the pointer over it. After the budget, the user's own "Yes"
  may still release to a live prompt. Automatic continuation never does (H27).

**C4 in detail.**

- The H21 guard is WS5b's to build. The contract's two other certification measurements for the opening remain: a
  password typed while the observer opens the details arrives intact, and the prompt's close time with and without
  the opening.
- The opening is still worth its focus move after R2. The line it reveals is what the technician needs to judge a
  host program (R1), and it gives the check after start (H26) something to compare. It never decides an approval.

**H28 (new). The product never sends input to the prompt.**

- No pointer movement, click, key, touch, or focus call reaches the prompt's desktop from any part of the product.
  The one exception is the single guarded invoke of H21, which is a UI Automation call, not input.
- Reason: a pointer move every 10 s kept a prompt open for 200 s (R4, 2 of 2). Any input would work as a
  keep-alive, and D5 forbids prolonging a prompt.
- How to hold it: the observer and the provider import no input functions (`SendInput`, `SetCursorPos`,
  `mouse_event`, `keybd_event`, posted window messages, `SetForegroundWindow`, `SetFocus`), checked in the build.
  The lab hand stays in the research crate and never ships.
- WS8 test: with a request waiting and status text changing, the prompt closes 122 s after the "Yes".

**Other hard requirements after the reruns.**

- **H23** no longer defines `identified`. Its steps define the state "the named file passed every check"
  (`location_from_requester`, section 2).
- **H24** stays as written but has nothing to act on while automatic rules are off. R1 confirms it for any later
  source.
- **H26** is unchanged and matters more: it is the only thing that catches R2's variants (a) and (b).
- **H10** is measured for the prototype's stub broker (R8). The product's broker needs its own test of the three
  cases in WS8.

### 2. `identified` on the native route: cap at `displayed`

**Ruling.** A native prompt is `displayed` or `unidentified`. `identified` is not used on the native route.

**Why not keep the word and redefine it.**

- **The requesting program chooses the class.** After R2, any program a standard user runs gets `identified` by
  naming a protected, consistent file on its command line. A class the adversary can pick is not a security class.
- **The word says the opposite of what is known.** The audit trail for R2's variant (b) would read "identified" for
  a request where a changed copy ran as administrator. Section 9's caveat does not travel with the log line.
- **It keeps one meaning on every route.** On the managed route `identified` means the broker starts the file it
  checked. It should not mean less elsewhere.
- **Nothing is lost.** With automatic rules off, the class decided only who may approve under `native_displayed`,
  and the new reason below keeps that distinction.

**What stays the same.** The broker still examines the file the location line names, by the same steps (H23). The
request still carries that file's evidence. Hard denies, the blocklist and the scan still apply to it. The first
process is still compared with it. `native_displayed: deny` lets through the same prompts as before.

**Contract wording.** Section numbers are those of `docs/jit-admin.md` at `dab7469`.

Section 1, D28, the paragraph "Native evidence class" becomes:

> Native evidence class: `displayed` or `unidentified`. `identified` is not used on the native route. The broker
> learns which program a prompt is for only from the prompt, and the prompt's "Program location" line is the command
> line the requesting program supplied, not the file Windows starts (prototype rerun R2: in 6 of 6 runs the prompt
> named an installed file while Windows started a changed copy from a folder the user can write). The name and the
> publisher on the prompt come from the file Windows starts. `displayed` means the observer read the name and
> publisher. `unidentified` means nothing usable was read, or the prompt's text blocks are not a layout the observer
> knows (H22). The broker still examines the file the location line names (section 11.3), carries that file's
> evidence, and compares the first process with it (section 11.5). `class_reason` is never null on the native route:
> it is the first step of section 11.3 that failed, or `location_from_requester` when every step passed. That value
> says the named file is in a protected location, was checked through one held handle, and agrees with the publisher
> Windows showed, and that nothing shows Windows will start that file. A native request that carries `identified` is
> invalid.

Section 1, D28, the start of "What may approve a native prompt" becomes:

> What may approve a native prompt. **Automatic rules do not apply to the native route** (gate review C1 and its
> rerun ruling). Nothing read from a prompt approves it without a person: the requesting program chooses what the
> location line says (rerun R2), and a program's arguments choose its work (rerun R1). `auto_rules` is `off` on every
> configuration (section 12.1). Where a rule would have approved a native prompt, evaluation sends it to a technician
> and records why (trace step `rule`, result `downgraded`, detail `native_auto_rules_off`), and the technician sees
> that reason. Automatic rules can return only in a later contract, with a source for the started file that the
> requesting program cannot set, behind that source's own gate.

The conditions that follow it ("Once `auto_rules` is `on` ...") move to a note for that later contract.

Other places:

| Section | Change |
| --- | --- |
| 5.1 | `class_reason` gains `location_from_requester` and is never null for a native request. `evidence_class` for a native request is `displayed` or `unidentified`. The sample and the vector `manifest-v2-native.json` change with it. |
| 7.2, `native_displayed` | "`technician` lets a technician approve any `displayed` prompt, told what was checked and what was not. `deny` refuses a `displayed` prompt unless the file its location line names passed every check (`class_reason` `location_from_requester`). `deny` makes sure the blocklist and the scan ran on the named file. It does not stop a program that names one file and starts another." |
| 7.3, `program_unexamined` | "Native route: the broker could not examine the file the prompt names, or that file did not pass a check (`class_reason` says which), and the tenant requires it (`native_displayed: deny`)." |
| 9 | Replace the sentence about "identified" with: "The location and command line on the prompt are supplied by the program that asked for elevation. The product never says which file Windows will start: it says what Windows showed, what the requesting program supplied, and what the broker found in the file at that location." |
| 11.3 | The sentence before the six steps becomes: "The prompt is `displayed` with the first reason that applies, or with `location_from_requester` when all of these hold." The last paragraph adds: "Until such a source exists, no native prompt is `identified`." |
| 11.7 | The `auto_rules` sentences follow D28: automatic rules do not apply to the route. |
| 11.8 | "Until the matrix records reruns R1 and R2, the route also runs without automatic rules" becomes "The route runs without automatic rules: every prompt goes to a technician." |
| 12.1 | "`auto_rules` (native route only) is `off`. The server reads any other value as `off`." |

**What the approval dialog says for a native prompt** (section 8). Every native dialog opens with these three
lines, each labeled by its source:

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
- Every other reason keeps its present sentence.

Then: "Any prompt that shows this name, publisher, location, and command line can use this approval until it
expires."

Removed: the `identified` bullet, and "This configuration has not yet confirmed that the prompt names the file
Windows starts." The rule editor says "Automatic rules do not approve prompts on this route; each one goes to a
technician." with no "yet", and loses its `auto_rules: on` variant.

### 3. Technician approval: an acknowledgment in two cases, not in all

**Ruling.** The technician must acknowledge before approving in two more cases, enforced by the server as for
`unidentified`. Every other native approval needs no extra step.

| Case | Why | Acknowledgment text |
| --- | --- | --- |
| Windows shows no verified publisher | The name is only a file name, which anyone can choose, and the location is supplied by the requester. This is R2's variant (b): nothing on the prompt proves which file runs. | "Windows shows no verified publisher, so the name is only a file name. Nothing on this prompt proves which file Windows will start." |
| `publisher_inconsistent` | The prompt contradicts itself: the file at the location is not the program Windows shows. An honest request through the shell did not produce this in 35 of 35 prompts (P3, R1, R2's control). | "The location on this prompt does not name the program Windows will start." |

- **Not on every approval.** A tick the technician must give every time stops meaning anything. Where Windows shows
  a verified publisher and the named file agrees with it, the three opening lines already say what is not known.
- **What a verified publisher does not cover.** The started file can be another program of the same publisher, in a
  folder the user can write, beside files of the user's own. The dialog's third line says so in plain words. A
  typed administrator password at the same prompt has the same limit; the product must not claim to be better.
- **The reuse line matters more now.** An approval covers any prompt that shows the same four things, and a second
  program can show them. One approval still gives one release (P4, R8).

### 4. A mismatch at the first process: end the processes at once, and say what it is

**Ruling.** Keep what the contract already says (sections 1 and 11.5, reason `native_mismatch`): a first process that
is not the held file is ended with the account's other processes, the credential is closed, and a critical alert is
raised. Add three things.

1. **Order, with no grace period.** On the creation notice: confirm the credential is closed, end every process
   running as the account's SID and repeat until a pass finds none, end the lease, raise the alert. Do not wait for
   `native_quiet_s` or the deadline.
2. **The lease never reads as a clean close.** Its workload is `terminated` with `native_mismatch`, and the lease
   and the alert say: "A different program ran as administrator on this device before it was ended. Check the
   device." The alert carries the path and hash of what ran.
3. **The decision is spent.** No later prompt can use that approval.

**Is the process-creation watch fast enough to matter?** Enough to be worth doing. Not enough to count as
prevention.

- A notice of a new process reaches a user-mode service after the process is already running. I expect tens of
  milliseconds up to about a second; that is my estimate and nothing in the product has measured it. The prototype,
  by sweeping, saw the first process 807 ms after release (median).
- A prepared program needs a few milliseconds as administrator to add an account, install a service, or schedule a
  task. Ending its processes undoes none of that.
- So termination cuts short anything long-running or interactive and makes the event loud. It does not make R2's
  variants safe, and it is not a reason to bring automatic rules back. "Detection, not prevention" stays the claim.
- WS8 measures, for R2's variants (a) and (b) against the product, the time from the copy's start to the notice and
  to its end, in at least 10 runs. The numbers go in the docs. There is no pass threshold.

### 5. The request block `consent.exe` reads: out of bounds for the product

**Ruling.** Neither WS5b nor any product code reads the Application Information service's memory.

- **The plan already excludes it.** Its section 4.2 lists "`consent.exe`'s command line and the service memory it
  points to" as "Undocumented layout in another process. Excluded by v2 3.2 point 3 and by the standing rules."
  Delegation does not cover lifting a standing exclusion; that is the maintainer's decision.
- **My own view is the same.** The layout can change in any monthly update (the lab VM took one in the middle of
  these runs). A wrong parse yields a wrong identity, which is worse than none once anything trusts it. A
  third-party service reading a Windows service's memory is also what security products watch for.
- **If the maintainer ever allows it,** it starts as research on a throwaway VM with no product code, like the plan's spike
  R1. Product use would then need its own stop-gate: read-only; password elevation 10 of 10 and no slower with the
  reader running, failing, and missing; the layout certified per build in the matrix; a self-check on every read
  that lowers the prompt to `displayed` when it fails; R2's variants passing on that source; and a gate review.

**Better candidates for a source the requesting program cannot set,** in order:

1. The plan's spike R1 and WS9: the SDK's UAC antimalware provider interface. The maintainer approved the research (Q5), and
   WS9 already has its stop-gate.
2. A rule that lets the temporary account start only the examined file, through Windows' own application control.
   That would be prevention instead of evidence. It is unmeasured and may break installers that start helper
   programs, so it needs its own spike.

### 6. Where each change goes

| Workstream | Change |
| --- | --- |
| **WS0** (contract) | Section 2's wording: D28, 5.1 (`location_from_requester`; native `evidence_class` never `identified`), 7.2, 7.3, 8, 9, 11.3, 11.7, 11.8, 12.1. H28 in sections 3.4 and 11.3. Section 4's three additions in 11.5. Delegation items 17, 27 and 47 updated. The samples and `manifest-v2-native.json`. |
| **WS1, WS2** (server) | Refuse a native request with `evidence_class: identified`; require `class_reason`. `native_displayed: deny` passes only `location_from_requester`. Read `auto_rules` as `off` for the native route whatever a device reports. Enforce the two new acknowledgments in the approve call. Mark the decision spent on `native_mismatch`. |
| **WS3** (broker core) | The mismatch order of section 4: close, end by SID until none remain, end the lease, alert. The lease's closure report carries the mismatch. |
| **WS4** (evidence, matrix) | The classifier never returns `identified` for a native prompt and returns `location_from_requester` when all six steps pass. `docs/jit-capability-matrix.md`: `auto_rules` `off` on every row; R2 recorded as failed; `prompt_limit_s` 122 from R3 and R4; R6 recorded as the first of the opening's three conditions; both builds named. |
| **WS5b** (native route) | H28 with its build check. The H21 guard. The process-creation watch and the first-process comparison. The wait budget without the 115 s rule. |
| **WS6** (per-session UI) | No class wording changes. Help text: the keyboard sequences from R6, and that the prompt appears only when the requesting program is in the foreground. |
| **WS7** (web) | The dialog of section 2, with evidence grouped by source. The two acknowledgments. No "Identified" label on a native request. The rule editor and settings text. The `native_mismatch` alert and lease text. |
| **WS8** (integration lab) | R2's variants against the product: (a) and (b) are `displayed`, and after approval the mismatch is raised and the copy ended, with times; (c1) and (c2) are `publisher_inconsistent`. H28's close-time test. The three R8 cases against the product's broker. One case with an administrator whose own prompts ask for credentials, where the tile must show `unavailable`. A "Yes" by touch, if the lab has a touch device. |

**The drive-letter variant of R2 is moot as a rerun.** It asked whether a path can name one file for the broker and
another for Windows. R2 answered that more directly: the requesting program can name any file it likes. Nothing now
decides on the path, and step 3 of section 11.3 (the path opened again as the session user) already covers drive
letters. Keep one WS8 case: an honest request from a drive letter that exists only in the user's session classes
`file_unreadable` and raises no false `native_mismatch`.

### For the maintainer

These were ruled under delegation. Each changes something he approved or adds behavior.

1. **Automatic rules on the native route are off for good, not "until measured"** (narrows U6 again). They return
   only with a new source and a new gate.
2. **`identified` leaves the native route.** Native prompts are `displayed` at most.
3. **Unsigned programs on the native route.** Ruled: a technician may approve after an acknowledgment. The stricter
   choice is to deny them by default, as `unidentified` prompts are.
4. **A prompt that contradicts itself (`publisher_inconsistent`).** Ruled: a technician may approve after an
   acknowledgment. The stricter choice is to deny it by default.
5. **After a `native_mismatch`,** hold that device's native route until a technician clears the alert. Recommended,
   not ruled: it is new behavior.
6. **The Application Information service's memory stays excluded.** If he wants a source the requester cannot set,
   the antimalware interface spike he already approved is the first candidate.
7. **The focus move** when the observer opens the details (already flagged, delegation item 18). R6 shows keyboard
   users still reach everything.

### Not verified

- I recomputed from the trial records. I did not rebuild the timings from the broker's and tile's logs, check the
  screenshots, or review the other lab changes in `0bd2f5e` (`lab.rs`, `credential.rs`).
- R2 used one interface of the Application Information service, as public research describes it. It shows one way a
  program can do this, not every way.
- My latency estimate for process-creation notices is not a measurement.
- Whether Windows reads the name and publisher from the file at the moment it starts it, or earlier, was not
  measured. A file the user can write could change in between.
- One clone, two builds of Windows 11 25H2, local accounts, the console session, UAC at its defaults.
