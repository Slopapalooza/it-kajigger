# ITKJ JIT Credential Provider (`itkj_jit_credprov.dll`)

Lets a technician sign in to a Windows device with a temporary administrator account after approving the
sign-in on a phone. The Windows sign-in or lock screen shows a QR code and a match code; the technician scans the QR code
(or opens the address shown under it), signs in to the portal, types the match code from this screen into the portal,
and approves. The broker then creates a temporary account and gives this provider its credential, and Windows signs in
with it. The technician never sees a password.

Contract: `docs/jit-admin.md` D10 and section 3.2. Product design: section 12 of the JIT design.

## What it shows

One tile of its own, "Temporary technician access", in the list of tiles at the lower left of the sign-in and lock
screens, next to the device's user tiles. Selecting it shows:

- the QR code as the large tile picture (the provider's logo until a code is ready);
- the 6-digit match code, the company and device name, and a countdown to the code's expiry;
- the approval address as text, for a phone that cannot scan the code;
- a plain-words status line for each outcome: waiting, approved, denied, expired, offline, turned off, paused, not
  responding, sign-in failed;
- "Get a new code" while a code is shown, while the next one is fetched, and after an outcome.

| Screen | Tile shown | Approval does |
| --- | --- | --- |
| Sign-in screen (`CPUS_LOGON`), default policy and with "Interactive logon: Don't display last signed-in" | Yes | Signs in a new temporary account |
| Lock screen of a user's session (`CPUS_LOGON` with the default policy) | Yes | Signs in a new temporary account in a session of its own; the user's session stays signed in, disconnected |
| Lock screen of a technician session (`CPUS_LOGON`, LogonUI runs in a session of a temporary account) | Yes | Unlocks that session (the broker checks the lease and the technician); never a second account |
| Unlock screen (`CPUS_UNLOCK_WORKSTATION`, used when a policy such as "Don't display last signed-in" is set) | Only when the locked user is a temporary account (`itkjjit_` + 8 hex characters) | Unlocks that session |
| Credential dialogs (`CPUS_CREDUI`), password change, and every other scenario | No: `SetUsageScenario` returns `E_NOTIMPL` | |
| Remote Desktop sessions | No: the temporary account may sign in only at the console | |

The tile is never the default tile and never signs in by itself. Only a credential the broker released for an
approved challenge triggers sign-in.

### Windows behavior this design relies on (lab, Windows 11 24H2, workgroup)

- A credential that implements `ICredentialProviderCredential2` belongs to a Windows user: LogonUI lists it only as a
  sign-in option under that user's tile, or under "Other user" when `GetUserSid` returns no SID. With the default
  policy a workgroup sign-in screen has no "Other user" tile (Microsoft documents it as normally domain-only), so such a
  credential cannot be reached. This credential therefore implements only `ICredentialProviderCredential`, which
  LogonUI lists as a tile of its own; it appeared with the default policy and with "Don't display last signed-in".
- The tile's `CPFT_TILE_IMAGE` field (without the `CPFG_CREDENTIAL_PROVIDER_LOGO` type) is the large tile picture,
  drawn as a square of 192 x 192 logical pixels, not cropped to a circle. With the logo type, or under a user's tile,
  the image is only the small sign-in option icon and the user's account picture stays the large picture. Microsoft
  allows one tile image per provider, so the QR code takes that field.
- Since Windows 10 the lock screen uses `CPUS_LOGON` unless a policy forces `CPUS_UNLOCK_WORKSTATION`. The module hides
  its accounts from the user list, so a locked technician session has no tile of its own there; LogonUI runs inside
  the locked session, and the provider reads that session's user (`WTSQuerySessionInformationW`) to unlock it.
- The lock screen returns to its curtain after about 30 seconds without input and deselects the tile. A challenge
  therefore keeps running when the tile is deselected (until it ends or expires), and selecting the tile again shows
  the same code. An approval that arrives while the curtain is up signed in (or unlocked) without a key press in the
  lab; the credential is kept for at most 30 seconds either way.
- Hiding a field that has the keyboard focus (the "Get a new code" link) made LogonUI leave the tile for the default
  user tile, so the link stays visible while the next code is fetched.

## How it works

1. Selecting the tile starts a worker thread, so LogonUI's thread never waits. The worker connects to
   `\\.\pipe\itkj-jit-logon` with `jit-common`'s pipe client, which opens the pipe for identification only and refuses
   a server outside session 0. It sends `begin` with the surface and LogonUI's own session ID
   (`ProcessIdToSessionId` on the current process).
2. The worker polls every 1.5 seconds on the same connection. A 500 ms timer on LogonUI's thread copies changes to
   the screen; no lock is held while LogonUI is called.
3. When the broker answers `approved`, the provider checks the credential (a temporary account name; on unlock, the
   locked account) and raises `CredentialsChanged`. `GetCredentialCount` then asks for auto-logon with this tile, and
   LogonUI calls `GetSerialization`.
4. `GetSerialization` builds a packed `KERB_INTERACTIVE_UNLOCK_LOGON` for the Negotiate package (strings follow the
   header, each `Buffer` holds an offset), with the password in `CredProtectW` form, and hands it to LogonUI once.
5. "Get a new code", the local expiry, a refused answer, or LogonUI releasing the provider sends `cancel` for the
   challenge. Deselecting the tile does not: the challenge runs until it ends or expires, and selecting the tile again
   shows it. The pipe is closed after an approval.
6. A new challenge starts at most every 2 seconds. "Get a new code" (or selecting the tile after an outcome) sooner
   shows "Getting a sign-in code" and starts the challenge once the 2 seconds have passed, so the selected tile is
   never left idle.

### Credential handling

- The password is never logged, stored, displayed, or put in an error text.
- Every plaintext copy is wiped: the raw pipe frame, the `Credential` (wiped on drop), and the UTF-16 and protected
  copies. The serialization buffer is wiped before it is freed on any error path; after a successful handover LogonUI
  owns it.
- An approved credential that LogonUI does not collect within 30 seconds is wiped. Until then it survives a
  deselect and an `UnAdvise`, because LogonUI may deselect, un-advise, and re-advise the tile while it re-enumerates
  after `CredentialsChanged`. After an `UnAdvise` the provider's timer keeps running only while a challenge runs or a
  credential waits, and `GetCredentialCount` and `GetSerialization` check the 30 seconds themselves too.
- Limit: serde_json copies a JSON string that contains escape sequences through a scratch buffer that is not wiped.
  The broker should generate passwords without `"`, `\`, or control characters so no escape is needed.

### Robustness inside LogonUI

- Every COM method body runs under `catch_unwind` and returns an error HRESULT instead of unwinding into LogonUI. A
  lock poisoned by a panic is recovered by wiping the tile and showing a failure.
- The worker holds no COM pointers, only shared Rust state, so LogonUI may release the provider while a poll is in
  flight. Each worker serves one generation of the tile; results for an older generation are dropped (and wiped).
- Worker threads hold their own reference to the DLL and end with `FreeLibraryAndExitThread`, so the DLL cannot be
  unloaded under a running poll. `DllCanUnloadNow` returns `S_OK` only when no provider, credential, or class factory
  is alive and no `LockServer` lock is held.
- Every exchange on the pipe has a deadline: 25 seconds for `begin` (the broker waits up to 15 seconds for the server)
  and 10 seconds for `poll` and `cancel`. The pipe client does blocking I/O, so a thread-pool timer cancels it with
  `CancelIoEx` when the deadline passes. A broker that accepts and never answers therefore cannot hold a worker
  thread, its pipe handle, or its reference to the DLL. Independently, the tile gives up on a challenge that has not
  arrived after 30 seconds and says the access service did not answer in time.
- Answers from the broker are validated before use: challenge IDs `[A-Za-z0-9_-]{1,128}`; the QR text an `http(s)://`
  printable-ASCII URL of at most 512 bytes; the match code exactly 6 digits; the expiry clamped to 10 to 600 seconds;
  names and messages stripped of control and format characters (Unicode categories Cc and Cf: bidirectional
  controls, zero-width characters, tag characters) and cut to length. Anything else ends the attempt with "The access
  service sent an answer this screen cannot use".
- A refusal shows the broker's own message (cleaned and cut to length), because the broker knows the reason: an update
  in progress, a revoked device key, a technician outside the device's scope. The tile's fixed texts are used only
  when the broker sends no message.
- The QR code (error correction level M or better, Project Nayuki's `qrcodegen`, MIT) is drawn with whole-pixel
  modules and a 4-module quiet zone on a canvas of 192 pixels times the display scale, filling as much of the square
  tile picture as whole modules allow (4-pixel modules at 100% for a typical approval address, about 150 pixels wide).
- Bitmaps pushed with `SetFieldBitmap` are not deleted afterwards, because LogonUI does not document whether it
  copies them; at most one is left per new code until LogonUI exits.

## Registration

The broker's installer registers the provider (`register_credprov` in `jit-broker/src/sys/reg.rs`); this DLL has no
`DllRegisterServer`. `itkj-jit-broker.exe install --qr-login` writes the entries below, in the 64-bit registry view,
unless the device is a domain controller; `install` without `--qr-login`, or on a domain controller, removes them
instead. The DLL path is the expanded absolute path of `%ProgramFiles%\ITKJ\JIT\itkj_jit_credprov.dll` (for example
`C:\Program Files\ITKJ\JIT\itkj_jit_credprov.dll`), and the installer refuses to register if the file is missing.
The class is written first, so the provider entry never names a class that does not exist yet:

```
HKLM\SOFTWARE\Classes\CLSID\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}
    (Default)       REG_SZ  ITKJ JIT Credential Provider

HKLM\SOFTWARE\Classes\CLSID\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}\InprocServer32
    (Default)       REG_SZ  C:\Program Files\ITKJ\JIT\itkj_jit_credprov.dll
    ThreadingModel  REG_SZ  Apartment

HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}
    (Default)       REG_SZ  ITKJ JIT Credential Provider
```

Both keys inherit the default ACLs of their parents (Administrators and SYSTEM write). The installer never writes a
`Disabled` value. Unregistering (QR sign-in turned off, or `uninstall`) deletes the `Credential Providers` key first
(LogonUI stops loading the provider at its next start), then the `CLSID` key with its `InprocServer32` subkey. A loaded
DLL cannot be deleted while LogonUI runs; replace or delete it after LogonUI exits or at the next restart.

## Recovery

The provider adds a tile; it never filters or replaces the Windows providers, so password, PIN, and the other
normal sign-in options stay available. If the tile misbehaves:

- From the RMM (SYSTEM): run `itkj-jit-broker.exe uninstall`, or `itkj-jit-broker.exe install` without
  `--qr-login`; both delete the keys above.
- To turn the tile off by hand without removing anything, add a `Disabled` value of type `REG_DWORD` with data `1` to
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}`:

  ```
  reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}" /v Disabled /t REG_DWORD /d 1 /f
  ```

  This value is not the installer's: running `install --qr-login` again leaves it in place (the tile stays off),
  and unregistering deletes it with the key.
- Offline: from the Windows Recovery Environment command prompt, load the `SOFTWARE` hive with `reg load` and delete
  the `Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}` key.

## Build and test

```
cargo build --release -p kajigger-jit-credprov
cargo test -p kajigger-jit-credprov
cargo test -p kajigger-jit-credprov --features test-seam
cargo clippy -p kajigger-jit-credprov --all-targets
```

The `test-seam` feature exists only for `tests/smoke.rs`: it lets the test replace the logon pipe with a fake broker
and show the tile in a Remote Desktop session. Release builds never enable it, and without it the only transport is
the real pipe client. The smoke test loads the provider through `DllGetClassObject` and drives it like LogonUI: field
descriptors, tile count, selection, the QR and match code pushed through the events interface, `CredentialsChanged`,
auto-logon, the packed serialization, once-only handover, a failed-sign-in report, and `DllCanUnloadNow`.

Do not register or load the DLL on a workstation; test it in a lab virtual machine.

## Not covered

- Scanning the code does not prove that the technician is at the device: anyone who can see the screen, directly or
  through a camera or a remote-support session, can pass on the QR code and the match code (design 12.4). Typing the
  match code ties the approval to this screen's challenge, and the short expiry narrows the window; neither proves
  presence.
- Domain controllers and devices with Administrator protection are refused by the broker, not here (D18).
- A challenge outlives a deselect (see the lock-screen curtain above). If someone picks another tile while a code is
  shown and a technician approves that code before it expires, Windows signs in the technician. The approval still
  needs the match code from this screen, and the code expires within the broker's challenge lifetime (60 seconds by
  default).
