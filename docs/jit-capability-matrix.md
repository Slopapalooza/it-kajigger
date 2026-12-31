# JIT admin capability matrix

What each execution route of the JIT admin module can do on each Windows configuration, and the lab evidence behind
it. The broker compiles in the certification table below and reports, per device, what it finds (`docs/jit-admin.md`
D26 and section 12). A row changes only through a code change, recorded here with its lab evidence or with the
statement that there is none yet. The server keeps no copy of this table: it acts on what each broker reports.

Current table revision (`matrix_rev`): `2026.12.2`. **The native route is offered on the Windows releases below and
acceptance tested on none of them.** The maintainer decided on 2026-12-30 to offer it before the end-to-end lab ran, on
workgroup and domain-joined PCs, with a notice: such a device reports the route `certified` with `acceptance_tested`
`false`, and the portal shows "Not acceptance tested yet" beside it. Until then the route was offered nowhere.

## 1. Certification table

| Route | Configuration | State | `adapter_rev` | Evidence |
| --- | --- | --- | --- | --- |
| `fixed_task` | Windows devices the module installs on | `certified` | 1 | The 0.1.25 build and its lab tests |
| `managed_launch` | Windows devices the module installs on, except domain controllers and devices with Administrator protection (D18) | `certified` | 1 | The 0.1.25 build and its lab tests |
| `technician_login` | As `managed_launch` | `certified` | 1 | The 0.1.25 build and its lab tests |
| `native_uac` | Windows 11 25H2 (build 26200); workgroup, domain-joined, or hybrid-joined; a standard user's prompt on the secure desktop, console session | `certified`, `acceptance_tested` `false`; automatic rules `off` for good (rerun R2 failed; gate review C1 and its rerun ruling) | 1 | Prototype gates P0 to P3 passed on build 26200.7840; reruns R1 to R9 on build 26200.9974, both in a workgroup with local accounts; gate review verdict "go, with conditions" (2026-12-08), unchanged by its rerun ruling. Pending: the end-to-end lab on the product (plan S2.7, WS8) |
| `native_uac` | Windows 11 21H2 (22000), 22H2 (22621), 23H2 (22631), 24H2 (26100), and 26H2 (26300); Windows 10 21H2 (19044) and 22H2 (19045); otherwise as above | As above | 1 | None. The values of the 25H2 row are assumed. No technical reason against these releases is known |
| `native_uac` | Everything else | `unsupported` | 1 | Not tested (section 3) |

In this table and in the report, `certified` means that the server sends work for the route. Whether the acceptance
tests ran is `acceptance_tested`, which only the native route reports.

A device's own facts can still take a certified route away: the broker reports `unsupported` with a reason (for
example `uac_setting` when UAC is off) or `off` (`policy`, `override`). The reasons are listed in `docs/jit-admin.md`
section 12.1.

## 2. Native route measurements

Filled in by the end-to-end lab for each configuration it certifies. The prototype's values (plan S2.5, gates P0 to
P7, `docs/research/native-uac-prototype.md`) are recorded on their own row: they guide the product's design and
certify nothing.

- **Prompt wait limit and wait bound** (gate P1t). Windows closes the elevation prompt by itself a fixed time after
  the user's last input in it (a click, a key, or pointer movement; reruns R3, R4), and the caller gets the same
  result as for No. The tile's status updates do not extend it, and the module never sends input to do so (H28). Each
  row records that limit (`prompt_limit_s`). The broker waits the smaller of `native_wait_s` and its row's limit,
  counted on a monotonic clock from the tile's request, before the tile says the request is still with IT
  (`docs/jit-admin.md` section 11.6). The server bounds `native_wait_s` at 105 s (gate review C3), under every limit
  measured so far; a row whose limit is 105 s or less must also record a wait bound under it, and the broker then uses
  that bound instead. The limit is not in the capability report (section 12.1). The wait is advice, never a safety
  control.
- **Automatic rules** (`auto_rules`). `off` on every row, for good (gate review C1 and its rerun ruling). Rerun R2
  **failed**: a program asked the Application Information service directly, with the executable and the command line
  naming different files, and the prompt's location line named the installed file while Windows started a changed
  copy (6 of 6; in 3 the prompt looked the same as a genuine one). The location line is the requesting program's own
  command line. Rerun R1 showed that a program's arguments choose its work (14 of 14 `identified` on a Microsoft
  host program while the work was the user's own file). Every native prompt goes to a technician and evaluation
  records why (`docs/jit-admin.md` D28). The broker reports `off` whatever a row says (`NATIVE_AUTO_RULES` in
  `caps.rs`; rows have no field for it). Automatic rules return only in a later contract, with a source for the
  started file the requesting program cannot set, R2's variants run again on that source, and a new gate review.
- **Evidence class.** A native prompt is `displayed` or `unidentified`, never `identified`. When every check of
  `docs/jit-admin.md` section 11.3 passes for the file the location line names, the prompt is `displayed` with
  `class_reason` `location_from_requester`: that file passed, and nothing shows Windows starts it. The first-process
  comparison (section 11.5) is what catches a program that named one file and started another.
- **Observation** (gate P3) is `path`, `name_publisher`, or `none`. Where the prompt shows the path only after "Show
  more details", the observer may open it (once, at once after the tile's selection, after checking in the prompt that
  our tile is selected and has keyboard focus; gate review H21, `docs/jit-admin.md` section 11.3), and the row says
  `path` only once it records all three certification conditions for that opening:
  1. from the link, a keyboard user reaches Yes, No, and the password option, and sending and typing a password both
     work (rerun R6: **passed** on the prototype, build 26200.9974: "Yes" by keyboard 3 of 3 and the password route 3
     of 3 after the opening; 3, 4 and 2 Tab presses to "Yes", "No" and the list; recorded again by the end-to-end
     lab for certification);
  2. a password typed while the observer opens details arrives intact, 10 of 10 (the prototype measured typing only
     after the opening);
  3. the prompt's close time measured with and without the opening, so that it is known whether the opening restarts
     Windows' count (not tested in the prototype).

  **Since `2026.12.2` the opening is on for every offered row although conditions 2 and 3 are not recorded** (the
  maintainer's decision of 2026-12-30): without it nearly every prompt hides its path and is `unidentified`, which the
  default settings deny, so the route would do nothing. What is not known until the lab records them: whether a
  password typed in the moment the details open arrives intact (the user can type it again), and whether the opening
  restarts Windows' two-minute count. On a row where the opening is off, the observer only reads, `observation` is
  `name_publisher`, and a prompt that hides its path is `unidentified` with `details_not_read` (`docs/jit-admin.md`
  delegation item 107), as is any prompt whose details the observer did not read, the opening's guard failing
  included. Opening details moves keyboard focus to
  the link (P3, 20 of 20), the one focus change Windows makes when the link is opened; the observer does not restore
  it, and the route states that limit (`docs/jit-admin.md` section 11.8).
- **Continuation** is `user_yes` once gate P1 passes, and `auto` only where P1 also measured continuing without a
  second Yes, which never fired when the user had left the tile or never pressed Yes (plan decision U2). Where it is
  `user_yes`, the setting `native_auto_continue` changes nothing.
- **Credential closed at.** The broker closes the released credential at the account's sign-in (its logon session),
  with the first process and `native_auth_s` as later triggers. Closing at the first process alone leaves it open for
  the whole `native_auth_s` where no process runs as the account (Windows Installer) or the process is too short to
  see.
- **Packing.** What the elevation prompt accepts: `KERB_INTERACTIVE_UNLOCK_LOGON` with message type 2
  (`KerbInteractiveLogon`) and the Negotiate package, or `CredPackAuthenticationBufferW` (flags 0, `COMPUTER\user`).
  Message type 0 is rejected (`0xC0000003`). A good release also logs one 4625 of logon type 11 with status
  `0xC000010B`; it is normal and is not a failed sign-in. Rerun R3 measured what Windows logs for a typed password,
  with and without the provider (`docs/research/native-uac-prototype.md`).
- **Checks from the security review's second round** (2026-12-08). The contract rests on these, and a row is
  acceptance tested only once it records them:
  1. The password option is unchanged (N1, D5): a wrong administrator password and then the right one on the
     password tile behave the same with the module on and off (same prefilled name, same error, the right password
     accepted). The provider never touches the serialized credential Windows hands it after a rejected password.
  2. The 4625 fields (N4): which fields a failed sign-in event carries for a rejected release (caller process name
     and ID), so that a 4625 from the verified host can be told from a `runas` or network sign-in with a wrong
     password, which must leave the release alone.
  3. Long command lines (N7): the observer's reading equals the real command line at several lengths up to Windows'
     maximum of 32,767 characters. Until a row records this (row column `long_command_lines`), a reading longer than
     256 characters counts as cut and the prompt is `displayed` at best (`command_line_incomplete`). The capability
     report gains a field for it before any row sets it (`docs/jit-admin.md` section 11.3).
  4. Details collapsed at release (N8): after the observer's opening, Enter or Space on the focused link collapses the
     details again; the release still goes through, with the fields no longer shown counted as unchanged
     (`docs/jit-admin.md` section 11.4).
  5. After a release (N16, from round 3): what the released provider instance and the host process do after a good
     release and after a rejected one, so that "the instance went away, the host lives, and no logon session 5
     seconds later" marks only rejected releases `failed`. The 5 seconds are provisional until this is recorded.

| Configuration | Prompt wait limit (gate P1t) | Observation (gate P3) | Continuation | Sign-in seen within (gate P6) | Credential closed at | Date, `matrix_rev`, evidence |
| --- | --- | --- | --- | --- | --- | --- |
| Every offered release (acceptance tests) | not measured (`native_wait_s` at most 105 s, gate review C3) | not measured | not measured | not measured | | |
| Prototype on the same configuration (builds 26200.7840 for gates P0 to P7 and 26200.9974 for reruns R1 to R9; not a certification) | **122 s** (`prompt_limit_s`; **passed**, R3 and R4): Windows closes the prompt 122.0 to 122.2 s after the user's last input in it. A click, a keyboard "Yes" and pointer movement each restart the count; the same with the provider unregistered; status updates do not extend it. The same on both builds. Late approvals at 110 s (5 of 5) and 118 s (3 of 3) continued (R5); the one outlier did not repeat in 10 runs (R7) | `name_publisher` without opening (20 of 20); `path` with the observer's opening (20 of 20, focus moves to the link); condition 1 passed (R6), conditions 2 and 3 not yet measured | `auto` measured: 10 of 10 continued, 0 of 10 fired when not allowed | 620 ms at most (84 good releases); no false sign-in in 10 rejected ones | Sign-in: safe in 64 of 64 runs, closed 496 ms after release (median) | 2026-12-08, `2026.12.1`, prototype gates P1t, P3, P1, P6 and reruns R1 to R9 |

The gate review's reruns (2026-12-08, build 26200.9974; results in `docs/research/native-uac-prototype.md`, ruling in
the gate review's "Rerun ruling"):

| Rerun | Result | What it decided |
| --- | --- | --- |
| R1 | 14 of 14 prompts `identified` on the host program's hash while the arguments chose the work; location lines of 8,056 and 30,056 characters read to the last character | Automatic rules must bind the exact command line (H24); with R2, they stay off |
| R2 | **Failed.** The location line named the installed file while Windows started a changed copy, 6 of 6; the publisher check caught both mixed-publisher cases, 6 of 6 | `auto_rules` `off` on every row, for good; a native prompt is `displayed` at most (`location_from_requester` when every check passes) |
| R3, R4, R5 | **Passed.** 122 s after the user's last input, with or without the provider; a keyboard "Yes" and pointer movement restart the count; approvals at 110 s and 118 s continued 8 of 8 | C3 met: `prompt_limit_s` 122; `native_wait_s` 100 s by default, at most 105 s (`docs/jit-admin.md` section 11.6) |
| R6 | **Passed.** From the link: "Yes" by keyboard 3 of 3, the password route 3 of 3 | Condition 1 of the opening (above) |
| R7 | Closed 122.03 to 122.06 s after the tile click, 10 of 10 | The limit is "122 s after the user's last input" |
| R8, R9 | 15 release requests from verified hosts in 9 runs, 0 delivered; an administrator's own prompt 10 of 10 with and without the provider | Repeated against the product in the WS8 lab |

## 3. Unsupported (native route)

Reported `unsupported`, with the elevation provider not registered: standard-user requests denied by policy, UAC off,
prompts not on the secure desktop, an administrator's own prompt under Administrator protection, Windows releases not
in section 1, Windows Server, devices joined only to Entra ID, remote desktop sessions, interactive sign-in limited to
smart cards, and local accounts denied local sign-in.

**Other products' sign-in add-ons** (credential providers and filters). Windows loads each one into `consent.exe`,
beside the released credential. The broker checks them in this order (`docs/jit-admin.md` section 11.8):

| Found on the device | Reason |
| --- | --- |
| A credential provider filter | `credential_provider_filters`, whatever the settings say |
| A provider that is not validly signed, that someone other than an administrator can change, or whose file is missing or cannot be read | `credential_providers_unverified`, whatever the settings say |
| Only providers that pass both checks | `credential_providers`, unless the setting `native_other_providers` is on |
| A provider that is turned off (`Disabled` is 1) or, from broker 0.1.53, for which Windows has nothing to load | Not counted |

## 4. Surface table

How each way of asking for administrator rights is handled (`surfaces[]` in the report, `docs/jit-admin.md` section
12.2). Native columns marked "where certified" hold only on configurations where `native_uac` is `certified`; elsewhere
those surfaces fall back to their `alternative`.

| `surface` | What it is | `route` | `detected` | `evidence` | Exact binding | Broker launch | Native continuation | Prevention | Closure verified | `alternative` |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `context_menu` | "Run with IT approval..." on `.exe` and `.msi` | `managed_launch` | `explicit` | `file` | yes | yes | no | no | yes | |
| `session_ui` | The Admin Access app ("Request administrator access") | `managed_launch` | `explicit` | `file` | yes | yes | no | no | yes | |
| `catalog` | Catalog apps and tasks | `managed_launch`, `fixed_task` | `explicit` | `file` | yes | yes | no | no | yes | |
| `manifest_elevation` | Programs that need elevation, and "Run as administrator" | `native_uac` where certified | `prompt_only` | `observed` | no | no | where certified | no | by SID, where certified | `managed_launch` |
| `windows_installer` | Windows Installer packages (prompt kind `installer_package`; arrive as `consent.exe`, prototype P2) | `native_uac` where certified, a technician at most, `displayed` at most this round | `prompt_only` | `observed` | no | no | where certified | no | not for work in the Windows Installer service (completion `no_process`) | `managed_launch` (single-file `.msi`), `fixed_task` (catalog package) |
| `script_host` | Script hosts | none (denied by the default profile) | `prompt_only` | `observed` | no | no | no | no | | `fixed_task` |
| `self_updater` | Application updaters that elevate themselves | `native_uac` where certified | `prompt_only` | `observed` | no | no | where certified; per-user state is lost with the temporary profile | no | by SID, where certified | `fixed_task` (catalog package) |
| `com_elevation` | COM elevation, Settings, Control Panel (prompt kind `com_class`) | none: they arrive as `consent.exe` (prototype P2), but the prompt shows only a class ID and not the program that receives the elevated object, so the native route refuses them (`unsupported_route`) | `prompt_only` | `observed` | no | no | no | no | | `fixed_task`, `technician` |
| `packaged_app` | Packaged apps (prompt kind `packaged_app`; arrive as `consent.exe`, prototype P2) | `native_uac` where certified, a technician at most | `prompt_only` | `observed` | no | no | where certified | no | by SID, where certified | `technician` |
| `task_or_service` | Scheduled tasks and services | `fixed_task` (`service.restart`) | `no` | `none` | n/a | no | no | no | task result | `fixed_task` |
| `remote_desktop` | Remote desktop sessions | none | `no` | `none` | no | no | no | no | | `technician_login` (console QR sign-in) |
| `remote_support` | Remote support tools | none | `no` | `none` | | | | | | A separate privileged route the module does not constrain |

`exact_binding` and `execution_prevention` stay false for every native surface: Windows starts the program, and the
broker sees it only after it exists. No native surface is approved by an automatic rule: `auto_rules` is `off` on
every row (section 2, rerun R2), and a native prompt is never `identified`. Every native prompt goes to a technician.

## 5. How a row changes

1. The lab runs the gates for that configuration on a throwaway machine (plan S2.5 and WS8), including the D5
   regression (gate P0) on that build, and the evidence is stored with the date and build.
2. A code change in the broker's certification table (`agent/crates/jit-broker/src/broker/caps.rs`) sets the row's
   `acceptance_tested`, raises `matrix_rev`, and records the evidence in this file in the same commit. A release can be
   offered before step 1, as all of them are today: its row then has `acceptance_tested` false, and this file says so.
3. Certification is per Windows feature release (for example 25H2), not per monthly build. After a bad monthly
   update, `route_overrides` in the policy bundle turn the route off for a build range at once, without a new module
   (`docs/jit-admin.md` D26).

Lab certification builds were needed for step 1 while the shipped table offered no native row. Since `2026.12.2` they
use the shipped table and differ only in what they report, so the lab can run the gates on a release build. Every
capability report from a broker built with the Cargo feature `lab-certification` (`cargo build --release -p
kajigger-jit-broker --features lab-certification`) carries `matrix_rev` with `-lab` (`2026.12.2-lab`), so the
server shows it is a lab build, and refuses it unless the server runs with `KAJIGGER_JIT_ALLOW_LAB_BROKERS=1` (`1` or
`true` turns it on; empty, `0`, or `false` leaves it off; any other value stops the server at startup), which only the
lab server sets (`docs/api/jit.md`, "Lab builds"; review B1). On a server started by Docker Compose, set it under the
server service's `environment`: a compose file that passes each variable by name, as `deploy/docker-compose.yml` does,
does not hand a line in `.env` to the container by itself. Lab builds are published only to the lab server and never
share a version number with a release. A lab result certifies nothing by itself: a row changes for real only through the
code change in step 2, citing the lab evidence.
