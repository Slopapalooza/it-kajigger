# Native UAC prototype (research only)

Prototype for the P-phase gates of plan S2.5 (`docs/plans/jit-design-v2.md` on branch `jit-v2`). It asks one
question: can our tile in the standard user's own UAC prompt wait for IT, then give Windows a temporary
administrator's credential so the original elevation continues, without ever making password elevation worse?

Results are in `docs/research/native-uac-prototype.md`. This crate is never part of the agent build, its tests or a
release (it is its own Cargo workspace). Install it only on a throwaway test machine.

## What is here

| Part | Where | What it does |
| --- | --- | --- |
| Credential provider | `src/lib.rs`, `src/provider.rs`, `src/credential.rs` | The "Request access from IT" tile. Offered only in the credential-dialog scenario inside `%SystemRoot%\System32\consent.exe`; no broker contact until the user selects it. Shows the broker's status live, returns a packed credential only after approval and "Yes". Lab switches under `HKLM\SOFTWARE\ITKJ-NativeUacProto` force failures (`FailMethod`), offer the tile in any host (`OfferEverywhere`), pick the packing (`PackMode`) and more. |
| Packing | `src/pack.rs` | `KERB_INTERACTIVE_UNLOCK_LOGON` with message type 2 (`KerbInteractiveLogon`) and the Negotiate package, the default and what the elevation prompt accepts; also `CredPackAuthenticationBufferW`, the password wrapped with `CredProtectW`, and message type 0 (the SDK sample's form, which the prompt rejects), chosen with `PackMode`. |
| Consumer verification | `src/verify.rs`, `src/facts.rs` | Who is on the other end of the pipe, from kernel facts only: image path, token, session, Authenticode signer, parent is the Application Information service. |
| Stub broker | `src/bin/native-uac-proto/broker.rs`, `accounts.rs`, `lsa.rs` | Attempts, approvals (automatic, technician or deny), real temporary administrator accounts (disabled until release), one release per approval, host-exit and session watch, sign-in detection, credential closure (`close_at`: first process, sign-in or never; `close_how`: new password, disabled or both) and completion tracking (work ends after `quiet_s` with no process as the account), cleanup. Lab faults for P4 and P6 (`release_fault`): the account left disabled, or a wrong password released. |
| Observer | `observe.rs`, `uia.rs`, `spawn.rs` | A short-lived LocalSystem process on the prompt's desktop that reads the reported window with UI Automation. With `--open-details` (broker setting `observe_details`) it opens "Show more details" once our tile is selected and records whether that moved focus, the selection or the window; it operates no other control. |
| Lab hand | `lab.rs` | Stands in for the user's hand on the secure desktop: waits for the prompt, reads it, clicks, moves the pointer without clicking, types an account's password from a file, takes screenshots. Lab only. |
| Requester | `user.rs` | Runs as the signed-in standard user and starts what needs elevation, recording what the caller gets back. Lab only. |
| Direct elevation request (rerun R2) | `aicall/` | Two small C programs. `aicall.exe` asks the Application Information service for elevation itself, with the executable and the command line given separately (`aicall.exe --exe <file> --cmd <line> --out <json>`), and records the image that starts. `sessmap.exe` (R2 variant N1) remaps a drive letter in a second logon session and elevates a path on it, to measure how the same path resolves across logon sessions. Both built with `aicall/build.cmd` (MIDL and the MSVC compiler); not part of the Cargo build. Lab only. |
| Elevation target | `src/bin/proto-target.rs` | A program with a `requireAdministrator` manifest that records who it runs as, then exits with a chosen code. Work flags for P6 and P7 run after an optional delay: a child process, an administrator-only write, a second elevated instance, per-user settings, and an updater's writes beside itself and under `%LOCALAPPDATA%`. |

## Install and remove (throwaway machine only)

Build with `cargo build --release`, copy `itkj_native_uac_proto.dll`, `native-uac-proto.exe`, `proto-target.exe` and
the two scripts to one folder on the test machine, then from an elevated PowerShell:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\install.ps1 -User <standard user>
```

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\uninstall.ps1
```

`uninstall.ps1` removes the provider registration, the three scheduled tasks, every `itkjp_*` account and the files.
The gate scripts that drove the runs are kept with the raw evidence (see the report).
