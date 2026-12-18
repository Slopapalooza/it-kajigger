# A "Request access from IT" tile in the UAC prompt: proof of concept

Date: 2026-12-07. Status: research, not a product change. Code: [`agent/research/uac-tile-poc`](https://github.com/Slopapalooza/it-kajigger/blob/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/agent/research/uac-tile-poc/README.md),
removed from the repository after commit `82c52e6f`; the links to it point at that commit.

Question: can ITKJ Admin Access (the JIT admin module) offer "Request access from IT" inside the Windows elevation
prompt that standard users see, under "More choices" and ideally as the pre-selected option, without intercepting or
changing UAC (design section 3.1, contract D5)?

## Answers

| # | Question | Answer |
| --- | --- | --- |
| 1 | Does a third-party tile appear in the UAC credential prompt for a standard user? | **Yes**, under "More choices", on Windows 11 25H2 (build 26200.7840), also with Administrator protection turned on. Windows 10 was not tested: the lab has no Windows 10 machine or installation media. |
| 2 | Can it be the pre-selected tile? | **No.** The password option was pre-selected in every prompt: when the tile asked to be the default, when the "Assign a default credential provider" policy named it, when it was attached to the administrator's account, and with administrator enumeration turned off. The password option therefore always stays available. |
| 3 | Can the code behind the tile prove its host is Windows' own consent process? | **Yes.** The broker side of the pipe can prove it from kernel facts: the client process's image path, its token (LocalSystem, system integrity, the prompt's session) and the image's Microsoft Windows signature. It passed for every UAC prompt and refused every other host, including two Microsoft-signed hosts that use the same credential-dialog scenario. |
| 4 | Is there a supported way for the tile to learn which program is being elevated? | **No.** Nothing the tile receives names the program, and no documented interface or log provides it before the user approves. |

**Recommendation: don't.** Exact file binding cannot be built on supported interfaces. A "one prompt, reported
afterward" model is technically possible, but it would hand a full administrator token to a program nobody
identified, on an approval given without knowing that program. That fails the design's own gate for any native-UAC
integration (section 12.3: trusted consumer **and** exact operation binding). Details and what would have to change
are at the end.

## Test setup

- Windows 11 Pro 25H2, build 26200.7840, workgroup. A throwaway VM cloned from the agent test device's clean-install
  snapshot, so neither the agent nor the JIT module was on it. One local administrator (`kjadmin`, shown as
  "Kajigger Test Admin") and one standard user (`uactest`), who was signed in at the console.
- UAC at the Windows defaults: `EnableLUA` 1, `ConsentPromptBehaviorUser` 3 (credential prompt on the secure
  desktop), `PromptOnSecureDesktop` 1, `TypeOfAdminApprovalMode` 1 (later 2 for Administrator protection).
- The proof of concept: a Credential Provider with its own CLSID that accepts only `CPUS_CREDUI` and never returns a
  credential, a stub broker (named pipe server running as SYSTEM in session 0), and probe commands
  (see the [crate README](https://github.com/Slopapalooza/it-kajigger/blob/82c52e6ffedb41bdd67ce1025a476ce3fb5a4c87/agent/research/uac-tile-poc/README.md)). The tile logs everything Windows hands it.
- UAC prompts were opened by running `uac-tile-poc.exe elevate C:\Windows\System32\cmd.exe` in the standard user's
  session. Screenshots and clicks on the secure desktop came from a lab-only helper running as SYSTEM in the console
  session; it is not part of the proof of concept.
- Afterward `uninstall.ps1` removed every file, registry key and task it had added (checked one by one), and the VM
  was deleted. The agent test device and the build VM were not touched.

## 1. The tile appears in the standard user's UAC prompt

Before the install, the prompt offers only the administrator's password ([screenshot 1](uac-credential-tile/01-native-prompt-before-install.png)).
After it, the same prompt gains a "More choices" link, and the list holds the administrator and "Request access
from IT" ([screenshot 2](uac-credential-tile/02-more-choices-lists-the-tile.png)). Selecting the tile shows its text
and the stub broker's verdict on the host ([screenshot 3](uac-credential-tile/03-tile-selected-host-trusted.png)).

![More choices lists the tile](uac-credential-tile/02-more-choices-lists-the-tile.png)

What the tile logged when the prompt opened (long values shortened):

```json
{"event":"SetUsageScenario","scenario":"CPUS_CREDUI","flags":"0x100","flag_names":["CREDUIWIN_ENUMERATE_ADMINS"],"accepted":true,
 "host":{"exe":"C:\\Windows\\System32\\consent.exe","command_line":"consent.exe 5956 424 000001DB31123010",
         "user_sid":"S-1-5-18","integrity":"system","session":1,"window_station":"WinSta0","thread_desktop":"Winlogon",
         "parent":{"exe":"svchost.exe","pid":5956}}}
{"event":"SetUserArray","users":[{"user":"kjadmin","qualified":"KJ-UAC-POC\\kjadmin","sid":"S-1-5-21-…-1000","provider":"{a198529b-730f-4089-b646-a12557f5665e}"}]}
{"event":"GetCredentialCount","count":1,"asked_default":false}
{"event":"Credential.Advise","owner_window":{"ok":{"class":"Credential Dialog Xaml Host","title":"User Account Control"}}}
```

So the provider runs inside `consent.exe`, as LocalSystem, in the user's session, on the secure (Winlogon) desktop,
in the ordinary credential-dialog scenario. `consent.exe` does not pass `CREDUIWIN_SECURE_PROMPT` even though it is
already on the secure desktop.

**Administrator protection.** With `TypeOfAdminApprovalMode` set to 2 and a restart, the standard user's prompt looked
the same, the tile was loaded by `consent.exe` with the same flags and identity, and it was listed the same way
([screenshot 11](uac-credential-tile/11-administrator-protection-more-choices.png)). Not tested: the administrator's
own prompt under Administrator protection, because that needs an administrator signed in at the console, so this
test could not confirm whether the build actually enforces the setting for administrators.

**The tile cannot end the prompt by itself.** With no edit fields, the prompt's "Yes" button submits the tile. Of the
three documented "no credential" answers:

- `CPGSR_NO_CREDENTIAL_FINISHED`: the prompt stays open and shows the tile's status text in red, even with a success
  icon ([screenshot 4](uac-credential-tile/04-submit-keeps-prompt-open.png)).
- `CPGSR_RETURN_NO_CREDENTIAL_FINISHED`: `consent.exe` treats it as a failed sign-in, shows "The username or password
  is incorrect", releases the provider and opens the prompt again with the password option selected
  ([screenshot 5](uac-credential-tile/05-return-no-credential-reads-as-wrong-password.png)).
- `CPGSR_NO_CREDENTIAL_NOT_FINISHED`: by definition leaves the prompt open.

`ReportResult` was never called. The only ways out of the prompt are the user's "No" or a real credential from the
tile. A prompt left open stayed on the secure desktop for more than three minutes without timing out (longer waits
were not tested), and the secure desktop blocks the rest of the user's session meanwhile.

## 2. The tile cannot be the pre-selected one

| Attempt | Result |
| --- | --- |
| `GetCredentialCount` reports the tile as the default (`pdwDefault = 0`; auto-submit never requested) | Password option pre-selected ([screenshot 6](uac-credential-tile/06-asked-default-password-still-selected.png)) |
| Policy "Assign a default credential provider" (`DefaultCredentialProvider`) set to the tile's CLSID | Password option pre-selected; policy removed afterward |
| The tile implements `ICredentialProviderCredential2` and reports the administrator's SID, and asks to be the default | Password option pre-selected; "More choices" lists the tile exactly as before |
| Policy "Enumerate administrator accounts on elevation" off (blank user name and password fields, common on hardened PCs) | Blank user name and password fields pre-selected; the tile is listed next to "Use a different account" ([screenshot 7](uac-credential-tile/07-no-admin-enumeration-more-choices.png)); policy removed afterward |

After the user had selected the tile and then answered "No", the next prompt again pre-selected the password option.
A prompt right after a *successful* elevation with the password was not tested, because that needs an administrator's
password typed into the prompt. Since the password option stays first even when the tile and a policy both ask for the
tile, nothing here suggests a successful password use would change that (an inference, not a measurement).

For D5 this is reassuring: the tile cannot push the password option aside. For the product it means one extra click
on a link many users never open.

## 3. The broker can tell the UAC prompt from every other host

The check runs on the broker's side of the pipe (`src/verify.rs`) and uses only facts the client cannot forge:

1. `GetNamedPipeClientProcessId` and `GetNamedPipeClientSessionId`; the process handle stays open for the whole check,
   and the process ID and creation time are compared again at the end, so the ID cannot be reused meanwhile.
2. `QueryFullProcessImageNameW`: the image must be exactly `%SystemRoot%\System32\consent.exe`.
3. `ImpersonateNamedPipeClient` at identification level, then `OpenThreadToken`: the token must be LocalSystem
   (`S-1-5-18`), system integrity, in the same non-zero session as the pipe.
4. `WinVerifyTrust` on the image (embedded or catalog signature): valid, signed by "Microsoft Windows".

What the client says about itself is logged next to the verified facts and ignored.

| Host that submitted the tile | Verified facts | Verdict |
| --- | --- | --- |
| UAC prompt (10 connections across all tests) | `consent.exe`, LocalSystem, system integrity, session 1, signed "Microsoft Windows" | trusted |
| Any app's credential dialog (`CredUIPromptForWindowsCredentials`) | `CredentialUIBroker.exe` (signed "Microsoft Windows"), the standard user, medium integrity | refused: image, user, integrity ([screenshot 8](uac-credential-tile/08-generic-dialog-credentialuibroker-refused.png)) |
| Any app's credential dialog with `CREDUIWIN_SECURE_PROMPT` | `LogonUI.exe` (signed "Microsoft Windows"), **LocalSystem, system integrity, session 1, secure desktop** | refused: image only ([screenshot 10](uac-credential-tile/10-secure-generic-dialog-logonui-refused.png)) |
| Impostor that connects to the pipe and claims to be `consent.exe` as SYSTEM | the probe's own image, the standard user, medium integrity, unsigned | refused: image, user, integrity, signature |
| An app that loads the provider DLL itself and submits the tile (standard user) | the probe's own image, the standard user, medium integrity | refused: image, user, integrity, signature |
| The same as an elevated administrator | the probe's own image, the administrator, high integrity, session 0 | refused: image, user, integrity, session, signature |

```json
{"request_event":"submit","verdict":"trusted","reasons":[],
 "verified_facts":{"image":"C:\\Windows\\System32\\consent.exe","token_user":"S-1-5-18","token_integrity":"system",
   "token_session":1,"pipe_session":1,"signature":{"valid":true,"signer":"Microsoft Windows","found_in":"embedded"}}}
{"request_event":"submit","verdict":"refused","reasons":["image is C:\\Windows\\System32\\LogonUI.exe, not C:\\WINDOWS\\system32\\consent.exe"],
 "verified_facts":{"image":"C:\\Windows\\System32\\LogonUI.exe","token_user":"S-1-5-18","token_integrity":"system",
   "token_session":1,"pipe_session":1,"signature":{"valid":true,"signer":"Microsoft Windows","found_in":"embedded"}}}
```

Two results matter for any future design:

- **"SYSTEM on the secure desktop" does not mean "UAC".** Any program can call `CredUIPromptForWindowsCredentials`
  with `CREDUIWIN_SECURE_PROMPT`. After the user presses Ctrl+Alt+Delete, `LogonUI.exe` hosts the providers as
  LocalSystem on the Winlogon desktop, in the same `CPUS_CREDUI` scenario, under a caption and message the program
  chooses ([screenshot 9](uac-credential-tile/09-secure-generic-dialog-in-logonui.png)), and a credential entered there
  goes back to that program. Only the exact image rule tells it apart from a UAC prompt.
- **A Microsoft signature is not enough either.** `CredentialUIBroker.exe` and `LogonUI.exe` are both signed
  "Microsoft Windows".

This also confirms why the JIT module's own provider refuses `CPUS_CREDUI`: the scenario is shared by every
application that asks for credentials.

## 4. The tile cannot learn which program is being elevated

Everything the tile received during a UAC prompt:

| Input | What it held |
| --- | --- |
| `SetUsageScenario` | `CPUS_CREDUI`, flags `0x100` (`CREDUIWIN_ENUMERATE_ADMINS`) |
| `SetSerialization` | never called (no input credential) |
| `SetUserArray` | the local administrators (name, SID, provider ID); empty with enumeration off |
| `ICredentialProviderCredentialEvents::OnCreatingWindow` | the owner window, class `Credential Dialog Xaml Host`, title "User Account Control" |
| Its host process | `consent.exe`, parent `svchost.exe` (the Application Information service), command line `consent.exe <service process ID> <number> <hexadecimal value>` |

The Credential Provider interfaces have no member that carries the caller's prompt text or the target program, and the
scenario flags and user array do not either. The program's name and path are on the screen inside `consent.exe`'s
window, and its command line points into the Application Information service, but reading either one means relying on
the undocumented internals of `consent.exe` or that service, which the design forbids (section 3.1). Neither was
attempted.

The event logs give nothing before approval. `Microsoft-Windows-UAC/Operational` and
`Microsoft-Windows-UAC-FileVirtualization/Operational` recorded no events during any prompt. Process-creation auditing
(event 4688) is documented but records the program only once it has started, that is, after approval. The channels
`Microsoft-Windows-LUA-ConsentUI/Diagnostic`, `Microsoft-Windows-LUA-CredUI/Elevation` and `Uac/Debug` are analytic or
debug channels: off by default, with no documented content. They were not turned on, and building on them would be
building on internals.

**There is no supported way for the tile, or the broker, to learn the program before the user approves.**

## Recommendation: don't

**Exact file binding** (the broker hashes and scans the very file that will run, and the technician approves that
file) is impossible here, because nothing tells the tile or the broker which file that is.

**"One prompt, reported afterward"** is the only model that could work on supported interfaces (described here, not
built or tested):

1. The user opens "More choices" and submits "Request access from IT".
2. The broker verifies that the host is `consent.exe` (question 3) and asks the server for approval.
3. On approval it creates a temporary account and gives its credential to the tile, which returns it to
   `consent.exe`. Windows signs the account in and starts the program as that account.
4. Afterward the broker finds the processes running as that account and reports their path, hash and scan result.

What speaks for it: the credential would reach only Windows' own consent process (question 3), never an arbitrary
program, so the leak that section 12.3 guards against would not happen. What speaks against it, and decides the
matter:

- The technician approves without knowing the program. Any program can raise a UAC prompt for itself and then needs
  only to persuade the user to press "Request access from IT".
- The program receives a full administrator token before anything has been hashed or scanned. A report afterward
  cannot undo what the program did in its first seconds.
- It fails section 12.3's gate for native-UAC integration, which requires exact operation binding as well as a
  trusted consumer.
- The tile is never pre-selected, sits behind a link, and cannot close the prompt. While IT decides, the secure desktop
  blocks the user's whole session.
- Any provider in `consent.exe` runs inside every elevation on the device. A fault in it would break UAC prompts,
  which D5 promises never to disturb.

Keep D5 as it is, keep native UAC untouched, and keep the existing entry points (Explorer context menu, the
per-session app, the portal), where the broker knows the file and binds approval to its hash. If a UAC-adjacent touch
point is still wanted later, it would take a design decision to accept blind approval for some class of requests, and
the policy for which class, before any of the code above should be productized.

## Limits of this test

- One Windows build (Windows 11 25H2, 26200.7840), workgroup, local accounts only. Not tested: Windows 10, domain or
  Microsoft Entra joined devices, smart card or Windows Hello for administrators.
- Administrator protection: only the standard user's prompt was tested (see question 1).
- Question 2: a prompt after a successful password elevation was not tested (see question 2).
- The stub broker's pipe let authenticated users connect so that the impostor probes could reach its check. A real
  broker would also restrict the pipe to SYSTEM in its DACL, which on its own already turns away every user-level
  impostor above.
