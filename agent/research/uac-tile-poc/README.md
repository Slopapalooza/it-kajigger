# UAC credential tile proof of concept (research only)

A minimal Credential Provider and lab tool that answered one question: can ITKJ Admin Access offer "Request access
from IT" inside the Windows UAC credential prompt that standard users see? The findings and the recommendation are in
[`docs/research/uac-credential-tile.md`](../../../docs/research/uac-credential-tile.md).

This is not part of the agent. It is its own Cargo workspace, it is never built by the agent's workspace, and it must
never be installed on a customer device. Its CLSID, `{d401b973-e803-4a16-8824-296da978f965}`, is separate from the JIT
module's provider.

## What is in it

| Piece | What it does |
| --- | --- |
| `itkj_uac_tile_poc.dll` | Credential Provider. Accepts only `CPUS_CREDUI` (every other scenario gets `E_NOTIMPL`, so the sign-in and lock screens never show it). One tile, "Request access from IT", with no edit fields. Logs what Windows hands it and what its host process looks like to `C:\ProgramData\ITKJ-UacTilePoc\tile.log`. On submit it reports to the stub broker and returns **no credential**, ever. |
| `uac-tile-poc.exe serve` | Stub broker: a named pipe server (`\\.\pipe\itkj-uac-tile-poc`), run as SYSTEM, that decides from kernel facts alone whether the connecting process is Windows' own consent process (`src/verify.rs`), answers "trusted" or "refused" with reasons, and logs to `server.log`. |
| `uac-tile-poc.exe elevate <file>` | Asks Windows to run a file elevated, which opens a UAC prompt. |
| `uac-tile-poc.exe probe-credui [--secure] [--admins]` | Opens a generic Windows credential dialog (not UAC), so the tile can be submitted from a host that is not the consent process. The returned buffer, if any, is wiped unread. |
| `uac-tile-poc.exe probe-impostor` | Connects to the pipe and claims to be `consent.exe` running as SYSTEM. |
| `uac-tile-poc.exe probe-load` | Instantiates the provider in its own process, claims `CPUS_CREDUI` and submits the tile. |
| `uac-tile-poc.exe verify-file <path>` | Prints the Authenticode signer of a file (embedded or catalog signature). |
| `scripts/install.ps1`, `scripts/uninstall.ps1` | Install on a test machine, and remove everything again. |

Every command takes `--out <file>` to write its JSON result there, for runs as a scheduled task in a user's session.

## Switches

DWORD or string values under `HKLM\SOFTWARE\ITKJ-UacTilePoc`, read by the tile each time it is used:

| Value | Effect |
| --- | --- |
| `PreferDefault` (DWORD) | 1: `GetCredentialCount` asks for the tile to be the default (`pdwDefault = 0`). Never asks for auto-submit. |
| `AttachToUserSid` (string) | A SID: the tile also implements `ICredentialProviderCredential2` and reports that SID, so the dialog treats it as one of that account's sign-in options. |
| `SubmitResult` (DWORD) | The "no credential" answer to a submit: 0 `CPGSR_NO_CREDENTIAL_NOT_FINISHED`, 1 `CPGSR_NO_CREDENTIAL_FINISHED` (default), 2 `CPGSR_RETURN_NO_CREDENTIAL_FINISHED`. |

## Build and run

```powershell
cd agent\research\uac-tile-poc
cargo build --release
```

Copy `target\release\itkj_uac_tile_poc.dll`, `target\release\uac-tile-poc.exe` and the two scripts to a test machine,
then from an elevated PowerShell in that folder run `.\install.ps1`. Open a UAC prompt as a standard user (for example
`uac-tile-poc.exe elevate C:\Windows\System32\cmd.exe` from that user's session) and look under "More choices".
Remove it with `.\uninstall.ps1` (add `-KeepEvidence` to keep the logs).
