# ITKJ Endpoint Agent

The endpoint agent for IT-Kajigger (Windows first) and its per-user tray helper, written in Rust. On a device it is
installed as **ITKJ Endpoint Agent**: that name, not the product's, is what people see in the services list, in
installed apps, in file properties, and in the firewall rule group.
The contract with the server is `docs/agent-protocol.md`; change both sides together.

| Crate | Binary | What it is |
|---|---|---|
| `crates/common` | (library) | Protocol messages, the policy document, file locations, the status and spool file formats, and validation of untrusted strings. |
| `crates/agent` | `itkj-agent.exe` | The Windows service and its command line. |
| `crates/tray` | `itkj-tray.exe` | The notification-area helper that runs in each user session. |
| `crates/jit-common` | (library) | The JIT admin module's pipe names, pipe framing and messages, and signed statements. |
| `crates/jit-broker` | `itkj-jit-broker.exe` | The JIT admin module's broker and supervisor services and its installer. The agent installs and updates it (see "JIT admin module" below). |
| `crates/jit-ui` | `itkj-jit-ui.exe` | The JIT admin module's per-session user interface. |
| `crates/jit-credprov` | `itkj_jit_credprov.dll` | The JIT admin module's Credential Provider (QR technician sign-in). |
| `crates/jit-elevprov` | `itkj_jit_elevprov.dll` | The JIT admin module's elevation provider (requesting access from the Windows elevation prompt; module 0.1.26 and later). |

## Building

The toolchain is stable Rust for `x86_64-pc-windows-msvc`. The tray's icon and manifest are embedded with the
Windows SDK resource compiler (`rc.exe`), which comes with the MSVC build tools. The icons of the tray helper and
the JIT admin UI are drawn at build time from `build-support/gizmo_icon.rs`; its numbers come from the brand kit
(`design/brand`).

```
cd agent
cargo build --release          # target\release\itkj-agent.exe and itkj-tray.exe
cargo test --workspace
cargo clippy --all-targets
cargo fmt --all                # line width is set in rustfmt.toml
```

The release profile uses `opt-level = "s"`, link-time optimization, and stripped symbols. Unwinding stays
enabled on purpose: the service catches panics in its tasks and restarts them instead of dying.

Both binaries are linked with `/DEPENDENTLOADFLAG:0x800`: Windows loads the DLLs they import from System32 only,
never from the folder a copy of the program sits in. Every DLL they import ships with Windows, and the tray's
version 6 common controls still come through its manifest.

Windows-only code is behind `cfg(windows)`. On other platforms the same modules compile to stubs that answer
"unsupported on this platform"; nothing beyond that has been built or tested there yet.

Third-party code: the tray helper encodes desktop previews with the `jpeg-encoder` crate (MIT or Apache-2.0). Its
forward DCT comes from mozjpeg, so the helper is based in part on the work of the Independent JPEG Group.

## Command line

```
itkj-agent install --server <url> --deploy <deployment ID>     (or --token <kje_...>)
itkj-agent uninstall [--forget]
itkj-agent service
itkj-agent run [--server <url>] [--deploy <ID> | --token <kje_...>] [--data-dir <dir>] [--safe]
itkj-agent status [--data-dir <dir>]
itkj-agent collect <system|software|patches|antivirus|threats|encryption|metrics> [--offline]
```

- `install` (elevated) copies the agent, and `itkj-tray.exe` if it sits beside it, to
  `%ProgramFiles%\ITKJ\Endpoint Agent`; creates `%ProgramData%\ITKJ\Endpoint Agent` with its access rules (moving
  aside one that it did not make, see "Where files live"); enrolls; registers the
  service `ITKJEndpointAgent` ("ITKJ Endpoint Agent", LocalSystem, automatic delayed start, restart after one minute
  on failure); registers the tray under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run`; and starts the
  service. `--deploy` takes the deployment ID of the client or folder the device joins (Add device in the web app);
  `--token` an enrollment token from before deployment IDs. A refused ID or token stops the installation; a server
  that cannot be reached does not (the service keeps trying). Over an installation for the same server it proves with
  that installation's device key that this is the same device; without a proof a technician has to accept the computer
  on the device's page, and `install` says so (protocol section 1.1).
- `uninstall` (elevated) reverses all of it and releases network isolation if it is active. It finishes from a copy
  of the agent in `%ProgramFiles%\ITKJ` (`itkj-uninstall-<random>.exe`, deleted at the next restart). It tells
  the server, which ends the device's key, and leaves the key in `reinstall.json`: for 30 days it proves that a new
  installation is the same device, and the server accepts it for nothing else. The next installation deletes the file;
  without one the file stays, and after 30 days the key in it is worth nothing. If the server does not confirm, no file
  is left. With `--forget` it leaves no file and does not call the server: use that before the computer becomes a disk
  image or goes to someone else.
- `service` is what the service manager runs. It is not meant to be started by hand.
- `run` runs the agent in a terminal until Ctrl+C. `--server` and `--deploy` (or `--token`) are only needed the
  first time for a data directory.
- `status` prints the service state, enrollment, policy version, and the last connection state. It never
  prints secrets.
- `collect` is a developer command: it runs one inventory collector and prints the JSON it would send.
  `metrics` prints the heartbeat metrics. `patches --offline` reads only what Windows Update already knows
  locally instead of asking the update service.

## Publishing builds and updating agents

A server offers agents only the builds published to it; agents fetch nothing from the internet. Each release image
carries the agent, tray, and admin access builds made for it, and the server publishes them when it starts
(`docs/self-update.md`, section 8). A development or lab server started with `KAJIGGER_ALLOW_BUILD_UPLOADS=1` can
publish builds of its own:

- **By hand:** Administration > Agent updates > Upload build. Upload the tray helper of a version before its agent
  build, so agents take both together.
- **From a build machine or pipeline:** `deploy/publish-agent.ps1` uploads both files with an administrator's API
  key (in the `ITKJ_API_KEY` environment variable) and can start a rollout:
  `.\publish-agent.ps1 -Server https://rmm.example.com -BuildDir target\release -Rollout pilot -PilotPercent 10`.

Publishing alone changes nothing on devices. A version reaches a device in one of three ways: a **rollout** (to a
pilot ring first, or to everyone; it stops by itself when updated devices fail to come back or roll back), a policy
that **pins** a version, or **Update now** on a device. Policies also say whether devices update automatically at
all and during which hours. The server makes that decision each time an agent connects and every few minutes
after, so a device that was off when a build was published is offered it when it returns.

A device installs a build only when the build's file version is the version it was offered under, so publish each
build under the version its files carry (`publish-agent.ps1` reads it from the agent's file version). Name
prereleases with a dot (`0.2.0-rc.9`, `0.2.0-rc.10`): without one, `rc10` sorts before `rc9`.

On the device, `selfupdate.rs` downloads the agent and tray builds, checks their SHA-256 against the `update`
message and their file version against the version it names, waits until no job is running, swaps the binaries by renaming, and exits. A helper started from the
previous binary (`itkj-agent.exe.old restart-service`) starts the service again; if the new version does not stay
up it puts the previous agent and tray back and leaves a note that the restored agent reports to the server. A
scheduled task that exists only while an update is being confirmed ("ITKJ Endpoint Agent update recovery") runs
the same check at system start, so a restart or a power cut in the middle cannot leave a build that does not work
in place. The full sequence and what is reported when is in `docs/agent-protocol.md`, section 2.3.

## Where files live

Program files: `%ProgramFiles%\ITKJ\Endpoint Agent\itkj-agent.exe` and `itkj-tray.exe`.

Data: `%ProgramData%\ITKJ\Endpoint Agent` (override with `--data-dir` or the `KAJIGGER_DATA_DIR` environment variable,
which the tray honors too; both are for development).

| Path | Contents | Access |
|---|---|---|
| `agent.json` | Server URL, device id, device key, and the client's deployment ID (or, until the server sends that, an enrollment token), and up to three earlier device keys as proof for a later enrollment. The keys and the token are encrypted with DPAPI in machine scope. | SYSTEM, Administrators |
| `reinstall.json` | Only after `uninstall`: the device's key, encrypted the same way. For 30 days from the uninstall the server takes it as proof that a new installation on this computer is the same device, and for nothing else. The next installation that completes deletes the file; nothing else does. | SYSTEM, Administrators |
| `policy.json` | The last policy the server sent, as received. | SYSTEM, Administrators |
| `state.json` | Bookkeeping: reported threats, triggered conditions, last version, when Defender settings were applied. | SYSTEM, Administrators |
| `runtime-status.json` | Connection state, and the last policy the agent refused, for `status`. | SYSTEM, Administrators |
| `help-quota.json` | When each account sent help requests in the last hour (SIDs and times), so the hourly limit survives a restart. | SYSTEM, Administrators |
| `lockdown-backup.json`, `lockdown-state.json` | Firewall profile state from before isolation, and whether the device is isolated. | SYSTEM, Administrators |
| `remote-state.json` | What the agent remembers about ITKJ Remote (see "ITKJ Remote" below). No secrets. | SYSTEM, Administrators |
| `jit-state.json` | What the agent remembers about the JIT admin module (see "JIT admin module" below). No secrets. | SYSTEM, Administrators |
| `signing.json`, `signing-pin.json`, `signing-trust.json` | The publishers whose signed builds the agent accepts, the pinned key of the signed publisher list with the number of the newest list, and which certificates the agent added to the machine's trust stores (see "Code signing" below). Not secret. | SYSTEM, Administrators |
| `snmp-relay.json` | The SNMP trap relay's settings as the server last sent them, and its firewall rule. Not secret. | SYSTEM, Administrators |
| `update-result.json`, `update-confirmed`, `update-recovery.json` | Exist only around a self-update: what the restart helper found, the version the server welcomed, and what the recovery task needs after a restart (protocol section 2.3). | SYSTEM, Administrators |
| `ghost-ops\` | Ghost Shell change records, so a change is never run twice; removed after 7 days. | SYSTEM, Administrators |
| `logs\agent.log` | One JSON object per line; rotated at 5 MiB, three old files kept. | SYSTEM, Administrators |
| `tmp\` | Script files while a job runs; the ITKJ Remote setup file while it is installed; the JIT admin module's programs while they are downloaded (`jit-staging-*`). | SYSTEM, Administrators |
| `outbox\` | Final job updates and events that have not reached the server yet. | SYSTEM, Administrators |
| `public\status-<seq>.json` | What the tray shows (company contact details, isolation message); the highest number counts. Users cannot lock it. | Users may read |
| `public\status.json` | The same, for tray helpers from 0.1.19 and earlier. | Users may read |
| `spool\tickets\` | Help requests from the tray and their results. | Users may add files; a file belongs to whoever created it |

The folder above, `%ProgramData%\ITKJ`, is readable by Users and changeable by SYSTEM and Administrators only.

The access rules are applied by `install` and again whenever the agent starts as LocalSystem. A developer
running `run` with their own data directory keeps ordinary permissions there.

Any user may create folders under `%ProgramData%`, and a folder made there before the agent would put its files in
that user's hands. So `install` moves a `%ProgramData%\ITKJ` or data folder that is a link or belongs to someone
other than SYSTEM, Administrators, TrustedInstaller, or the installing account aside, to
`<name>.untrusted-<random>`, and makes Administrators the owner of the folders and files it creates. At every
start the service checks its folders and what lies directly in them (help requests aside): a link, or an entry that
belongs to another account, stops the service with an error that names it, and the service manager tries again
every minute. An entry owned by a member of Administrators is accepted when its folder is closed to everyone else,
and becomes SYSTEM's. `uninstall` removes data folders an earlier install moved aside, but not a
`%ProgramData%\ITKJ.untrusted-*`. Protocol section 8 has the details.

## How it is put together

- `config` keeps `agent.json`, and `reinstall` gathers the keys an installation proves with.
- `session` enrolls when there is no device key, connects the WebSocket, and reconnects with backoff
  (2 seconds doubling to 5 minutes, with jitter). The connection is closed when no frame arrives for three
  heartbeat intervals. While approval is pending only heartbeats and `system` inventory are sent, and jobs
  are answered (after approval) with a failure.
- `outbox` makes final job updates and events durable: they are written to disk first and deleted after
  they were written to the connection, in order.
- `jobs` runs every job kind of the protocol. Output is decoded, capped at 1 MiB with one
  `[output truncated]` marker, and sent in frames of at most 64 KiB, at most one `running` frame per second.
- `proc` starts every child process from an absolute path with a quoted argument vector, inside a Job Object,
  so a timeout or cancel removes the whole process tree. A child inherits only its own standard handles. `run_as: "user"` uses the token of the user in the
  console session (or the first active remote session when nobody is at the console).
- `ps` runs the agent's own PowerShell scripts. The script text is a compile-time constant sent over
  standard input; everything variable travels in `KJ_*` environment variables and is read as data. Those scripts
  load modules only from the two administrators-only module folders and find Windows' programs first in `PATH`.
- `inventory`, `updates`, `defender`, and `choco` collect inventory and build the commands for patching,
  antivirus, and software jobs. Windows Update is driven through the Windows Update Agent COM API.
  Defender policy includes attack surface reduction rules: each listed rule is set on its own with
  `Add-MpPreference`, rules that are not listed are never touched, and the machine's current rules are
  reported in the `antivirus` inventory.
- `lockdown` implements network isolation behind a firewall trait: backup, allow and block rules, default
  action Block, verify, and roll back if the server cannot be reached. See "Network isolation" below.
- `conditions` evaluates service, process, and event log conditions once a minute and reports only edges.
- `spool` uploads help requests from the tray; `core` keeps the tray status in `public\` current.
- `selfupdate` downloads a new agent, checks its SHA-256, swaps the binary by renaming, and lets a helper
  process restart the service (and put the previous binary back if the new one does not stay up). The tray
  helper of the same version is fetched too; running helpers are ended and the restarted service starts the
  new one in every session.
- `remote` installs, configures, arms, and reports on ITKJ Remote, the separate remote-control program. See
  "ITKJ Remote" below.
- `signing` checks the signature of downloaded builds against the publishers the server named. See "Code
  signing" below.
- `desktop_preview` takes desktop previews when the policy turns them on. See "Desktop previews" below.
- `jit` installs the JIT admin module and relays frames between the server and its broker. See "JIT admin module"
  below.

### Desktop previews

Protocol section 13. Off unless a policy turns them on. Every `interval_minutes` (and when a technician asks), the
service looks at the console session only: nobody signed in there, a disconnected session, or a locked one is
reported instead of captured. Otherwise it starts `itkj-tray.exe --desktop-preview` in that session with the user's
token (`proc::RunAs::SessionUser`), reads the JPEG from the helper's standard output, checks it, and sends it over the
connection. The helper refuses when the input desktop is not the user's `Default` desktop (lock screen, sign-in
screen, UAC prompt), captures every monitor with GDI, scales to fit 1920 x 720, and encodes with `jpeg-encoder`.
Nothing is written to disk and nothing is queued while offline. With `notify_user` the tray says so once per
sign-in, in its tooltip, and in its About box.

To try the helper by hand from `cmd.exe` (PowerShell 5.1's `>` would mangle the binary output):
`target\debug\itkj-tray.exe --desktop-preview > preview.jpg` captures your own screen.

### ITKJ Remote

ITKJ Remote is a separate program (protocol section 9). The agent never streams or controls a screen itself (the
only pictures it sends are the occasional desktop previews above, when a policy asks for them); it looks after that
program:

- **Install and upgrade.** When the policy's `remote.enabled` is true and the installed package version differs
  from `remote.package.version`, the agent downloads the package from its own server (the same check as for agent
  updates: same origin, SHA-256), saves it as `tmp\ITKJ-Remote-setup.exe`, runs it with
  `--silent-install printer=0 FIREWALLRULES=0`, and deletes it. The setup file's exit code says nothing, what it prints on a good
  run says nothing either, and it can return before its work is done, so the agent then watches the machine (five
  minutes in all): the program file must be a new one and the service must be running. If the files are there but
  the service is not after another minute, the agent creates and starts it and says so in the log. Whether or not
  the install worked, the agent then deletes what the setup file unpacked (about 80 MB in the local application
  data of the account that ran it, `itkj-remote`) and ends anything still running from there. A failed install is
  tried again after 10 minutes, then 20, and so on up to 6 hours. A package older than the installed module is
  installed only when the policy says `allow_downgrade`; otherwise the installed module stays and the refusal is
  reported, but its settings (below) are still kept current, so turning the device token check off still reaches it.
- **No firewall rules.** The module needs none: every session starts with a connection the device itself makes
  (a TCP punch toward the viewer) or goes through the relay, and an inbound rule would only let anyone on any network
  the device joins reach its direct-connection listener. So the installer is told to add none (`FIREWALLRULES=0`, which
  it also keeps for its own upgrades), and once per run of the agent, and after every install, the agent removes the
  rules named `ITKJ-Remote Service` for the installed program from the local firewall store (installers before agent
  0.1.21 added an inbound and an outbound one). Rules of that name for another program, and rules from Group Policy,
  stay. Never in safe mode; a failure is logged and tried again at the next start.
- **Configure.** After every install, and whenever the servers or the clipboard, file transfer, or audio switches
  in the policy change, the agent writes them into the module, turns off direct connections, updates from the
  module's upstream, and settings changes from the far end, reads the server address back, and disarms. The
  module answers a write with silence whether or not it took (a value its build fixes simply stays), so every
  setting the agent depends on is read back: the permissions here, and the approval options on every arm and
  disarm.
- **Disarmed** is the module's normal state: approval by password only, the permanent password only, and no
  password set, so every connection attempt fails. The agent puts the module there after configuring, when a
  session's time limit ends, on a `disarm` message, when it starts, when it stops while a session is armed, after
  an arm that failed halfway, and when the policy turns remote access off. A disarm that fails is tried again
  every minute.
- **Arm.** An `arm` message opens the module for one session: with the one-session password from the server
  (`unattended`), or by letting the signed-in user accept (`prompt`; refused when nobody is signed in). A new
  `arm` replaces the previous one. An arm request never installs anything, and it is answered within 25 seconds
  or refused.
- **Remove.** When the policy turns remote access off, or the agent is uninstalled, the module is disarmed and,
  if the agent installed it, removed with its own uninstaller. The agent waits until the program and its service
  are gone (about twenty seconds) and then deletes the data the uninstaller leaves: the module's ID, key pair,
  server settings, and logs in `%SystemRoot%\ServiceProfiles\LocalService\AppData\Roaming\ITKJ-Remote`. A copy
  that was there before the agent is only disarmed, and its data stays.
- **Report.** The `remote` inventory section says whether the module is installed, which package version the
  agent installed, its ID, the state of its service, whether the agent's configuration is in place, and the last
  failure in plain words. It is sent with the other inventory and whenever one of those changes.

The program is installed by its own installer in `%ProgramFiles%\ITKJ-Remote\ITKJ-Remote.exe`, with the Windows
service `ITKJ-Remote`. The agent runs that program for everything it does with it (`--get-id`, `--config`,
`--option`, `--password`, `--uninstall`), by full path, with each value as its own argument, without a window,
and with a time limit of 30 seconds (2 minutes for the uninstaller, 5 for the setup file). A call normally
returns in a fraction of a second. One that does not is ended together with everything it started: given an
argument it does not know, the program would otherwise sit there with an invisible window for good.

`remote-state.json` in the data folder is what the agent remembers: the package version it installed, whether
it was the agent that installed the module (only then does it remove it), a hash of the configuration it last
applied and read back, and the last failure. Deleting the file is harmless; the agent installs and configures
again.

A session password exists only in the `arm` message and in the argument of the one `--password` call. It is
never written to the log, to a file, or into an error text: the message type prints `***` for it, the log shows
`--password ***`, and what the module prints in reply to `--password` is never repeated. One thing the agent
cannot control: if Windows is set to record command lines of new processes (the audit policy "Include command
line in process creation events"), Windows itself writes that call into the Security log.

The code is in `src/remote/`: `runner.rs` (what the agent needs from the machine, as traits), `windows.rs` and
`download.rs` (the real implementations), `parse.rs` (what the module's command line prints), `state.rs`,
`manager.rs` (the state machine, one operation at a time), and `mod.rs` (the message queue and background tasks).
The tests run the state machine against an in-memory module (`fake.rs`).

### JIT admin module

Just-in-time admin (protocol section 14; `docs/jit-admin.md` is the build contract) runs in its own services. The
agent is their installer and their only connection to the server; it takes part in no decision, and the broker does
not trust it for one (everything that grants something is signed by the server).

- **Install and update.** When the policy's `jit.enabled` is true, the agent downloads the three programs of
  `jit.package` (the broker `itkj-jit-broker.exe`, the user interface `itkj-jit-ui.exe`, the Credential Provider
  `itkj_jit_credprov.dll`) from its own server into `tmp\jit-staging-<id>`, checks each one's SHA-256 and publisher (the
  same checks as agent updates, the DLL included), and installs none of them unless all three pass. It locks
  `%ProgramFiles%\ITKJ\JIT` (SYSTEM and Administrators change it, users read and run), copies the three in, hashes them
  again there, and runs `itkj-jit-broker.exe install` (with `--qr-login` when the policy turns on QR technician
  sign-in). A running program is renamed aside rather than overwritten and deleted once the installer has restarted the
  services. The installer runs again when the build, a program file, or `qr_login` changes, or when a service is missing or
  does not start again (the services are looked at every minute; a stopped one is first started with
  `itkj-jit-broker.exe repair`, which drains nothing). When only the Run entry, the context menu entries, the backstop
  task, the install state, or the Credential Provider registration is missing or changed (looked at every 10 minutes;
  the Credential Provider must be registered exactly when QR sign-in is on), the agent runs `itkj-jit-broker.exe repair`
  instead, which leaves leases and services alone. After three successful repairs in 24 hours it reports
  `registrations keep being removed` and repairs at most once every 6 hours until the policy reinstalls the module.
  Failures are tried again after 10 minutes, doubling up to 6 hours; services that do not keep running after the
  installer, after 90 seconds, doubling up to 10 minutes.
- **Remove.** When the policy turns it off (never before the first policy), and when the agent is uninstalled, the
  agent runs `itkj-jit-broker.exe uninstall` and deletes the program folder, but only once the services, the
  Credential Provider registration, the Run entry, the context menu entries, and the backstop task are gone. If the
  broker program is missing while some of those remain, the build last installed is downloaded and put back so its
  `uninstall` can run. `itkj-agent uninstall` removes the module first and, if that fails, starts the agent service
  again and stops with the reason. The module's data in `%ProgramData%\ITKJ\JIT` is the broker's to keep or remove.
- **Relay.** While the module is installed, the service keeps the pipe `\\.\pipe\itkj-jit-agent` connected: it
  refuses a pipe served by anything but the running `ITKJJitBroker` service's process, as LocalSystem, from
  `%ProgramFiles%\ITKJ\JIT\itkj-jit-broker.exe` in session 0, sends `hello` and `link`, passes `jit_down` payloads
  to the broker and the broker's `up` frames to the server as `jit_up`, keeps at most 256 of those (and 16 MiB)
  while offline, and never reads a payload. The pipe client is overlapped: the relay reads and
  writes at the same time.
- **Report.** The `jit` inventory section: installed, version, the two services, whether the Credential Provider is
  registered, and the last failure.

From module version 0.1.26 a build has a fourth program, the elevation provider `itkj_jit_elevprov.dll`, which lets a
standard user ask IT for access from the Windows elevation prompt; older builds stay complete with three. The policy's
`jit.native_uac` (off by default) turns that route on. The broker registers the provider only where the route is
certified, and the inventory reports it as `elevation_provider`.

`jit-state.json` holds the build the installer last ran with (version, download addresses, and checksums), whether
QR sign-in and the native route were on, and the last failure. Deleting it is harmless; the agent runs the installer again. Safe mode and foreground runs change nothing.

The code is in `src/jit/`: `host.rs` (what the manager needs from the machine, and how files are put in place),
`windows.rs` and `download.rs` (the real implementations, and the pipe connection), `manager.rs` (install, update,
removal), `relay.rs` (the pipe protocol), and `mod.rs` (the background tasks). The tests use an in-memory host
(`fake.rs`) and an in-memory pipe; nothing in them installs or connects to anything.

### Code signing

Each instance signs the builds it hands out (protocol section 10). The server names the publishers it signs
as, in `welcome` and in a `signing` message when they change, and the agent keeps the latest list in
`signing.json`. A download that the server marks as signed (`signed` on `update` and on `remote.package`, the
header `X-Kajigger-Signed: 1` for the tray helper) must then pass a second check after its SHA-256: an agent
update before the binary is swapped, the tray helper before it replaces the old one, and the ITKJ Remote setup
file before it is run.

- The file must carry an Authenticode signature that still fits the file. No signature, or a file changed after
  it was signed, is refused.
- A publisher of kind `certificate` accepts exactly its certificate (by the SHA-256 of the certificate), whether
  or not Windows trusts it and whether or not it has expired. This is how an instance's own self-signed
  certificate works.
- A publisher of kind `subject` accepts a certificate with that subject only if Windows trusts its chain, and an
  expired one only if the signature has a timestamp from when it was valid. The subject is the one the publisher
  names when the SHA-256 of the certificate's encoded subject name equals the publisher's `subject_sha256`; the
  subject text is then only for messages. For a server that sends the text alone, the texts are compared
  attribute by attribute, so the order, the case, and the spelling (`S=` or `ST=`, spaces, quotes or
  backslashes) do not matter.
- A refused file is deleted and nothing is installed. The reason is logged and reported: an `agent_update_failed`
  event for the agent and the tray helper, the `error` of the `remote` inventory section for ITKJ Remote.
- A build that is not marked as signed, and every build while the server names no publishers, is installed on
  its SHA-256 alone, as before.

Windows is asked directly (`WinVerifyTrust`, without revocation checks and at first without going to the
network, so an isolated or offline device decides the same way). Only when the signer has a subject the server
named and all that is missing is the chain to a root does the agent ask once more and let Windows download the
missing certificates, as Windows does on its own for a root it has not needed before. The decision itself is a
pure function in `signing/decide.rs`.

When the server sets `install_trust`, the agent adds each publisher certificate that is marked self-issued to
the machine's Trusted Root Certification Authorities and Trusted Publishers stores, so Windows shows a verified
publisher for the instance's builds. Before it does, it checks that the certificate is the one the list pins,
that it really is its own issuer, and that it is good for code signing only. `signing-trust.json` records what
the agent added, and only that is ever removed: when a certificate leaves the list, when `install_trust` is
turned off, and when the agent is uninstalled. A certificate that was already in a store is left alone and not
recorded. Only the installed service changes the stores; a foreground run and safe mode never do, and neither
does a device that is not approved (its list is kept, but treated as `install_trust: false`). The two stores are
handled one by one: when one refuses a certificate, the other still gets it, and the one that refused is tried
again every time the server sends the list (at every connect, so at the next start at the latest).

### Network isolation

`lockdown/rules.rs` turns the allowed addresses (the server's addresses plus the policy's `allow` list, host
names resolved) into the complete `ITKJ Lockdown` rule group, and `lockdown/ranges.rs` holds the address
arithmetic. Both are pure functions with tests; the Windows code only creates the rules it is handed.

- **Allow** rules: the allowed addresses in both directions, DNS (port 53) and DHCP (ports 67/68, and
  546/547 for IPv6) when the policy says so, and IPv6 neighbor discovery when an allowed address is IPv6.
- **Block** rules for every address outside the allowed set, as address ranges, separately for IPv4 and
  IPv6: TCP and UDP in both directions (with the DNS and DHCP ports left out when allowed), ICMP, GRE, ESP,
  and AH. Windows Firewall evaluates block rules before allow rules, so these stop rules that already exist
  on the machine (Remote Desktop, file sharing, application rules) from bypassing isolation. Loopback is
  never inside a block range. Long address lists are split at 500 addresses per rule; the policy's allow list
  is capped at 500 addresses after resolution (the server's own addresses are always kept).
- All three profiles are then enabled with default action Block in both directions.

The profile state from before is saved first and restored exactly on release, including "not configured".
If the server cannot be reached within 60 seconds after the change, everything is undone. The group is
rebuilt (new rules first, then the old ones removed) when the resolved addresses or the DNS/DHCP switches
change, and again whenever the agent starts while isolated. A lockdown that someone removed from the firewall is
put back at the next refresh or start and reported, never taken for a release. Allow-list entries the agent left
out are named in the isolation event.

### Things learned on real machines

- PowerShell cmdlets that come from script modules (Defender, NetSecurity, Storage) ignore an error
  preference set in the calling script's scope. The script preamble therefore sets it in the global scope;
  without that a failed `Update-MpSignature` or `New-NetFirewallRule` only printed an error and the script
  went on as if it had worked.
- Some network drivers (seen: Intel PRO/1000 in a virtual machine) count packets but report zero bytes.
  The heartbeat then takes its byte counts from the IP layer (`netsh interface ipv4|ipv6 show subinterfaces`).
- `PendingFileRenameOperations` is not used as a restart-pending marker; it is almost never empty.
- On a fresh Windows nothing was ever added to the machine's Trusted Publishers store, and its registry key does
  not exist. Opened with "only if it exists", the store still opens (through its read-only members) but an add
  is refused with "access is denied". A store is therefore opened that way only to look into it; to add or
  remove, Windows is left to create it.
- While Defender updates itself its status provider can fail for a minute. The `antivirus` inventory is
  retried and, if Defender still does not answer, not sent at all (an empty status would wipe what the
  server knows). A failed online Windows Update scan (isolated or offline device) falls back to the results
  Windows Update already has locally for the same reason.
- `.cargo/config.toml` links the C runtime statically so the binaries run on a clean Windows installation.

### Rules the code follows

- Strings from the server are data. They are never spliced into a shell or PowerShell command line; they
  travel as separate arguments, environment variables, or files. Package ids, versions, service names,
  event log names, update ids, and threat keys must match narrow patterns before use. Script variables may not
  use names that decide what an interpreter or Windows loads (`PATH`, `PSModulePath`, `PYTHONPATH`, and the
  families `COR_*`, `CORECLR_*`, `COMPLUS_*`, `DOTNET_*`, `LD_*`, `DYLD_*`, `BASH_FUNC_*`) or the agent's own
  (`KJ_*`, `ITKJ_*`, `KAJIGGER_*`); protocol section 3 has the full list.
- Programs the agent finds rather than ships (Python and bash from `PATH`, Chocolatey under `%ProgramData%`,
  ITKJ Remote) run only from folders that nobody but SYSTEM, Administrators, and TrustedInstaller can change, on a
  fixed drive, with no link or junction on the way; an owner who is a member of the Administrators group counts as
  an administrator. Users may write to many folders on `PATH` and under `%ProgramData%`; a program planted there
  would otherwise run as SYSTEM. Network folders on `PATH` are never searched.
- No user can make the service wait on a file. Any user may take an opportunistic lock on a file they can read,
  which makes an ordinary open by anyone else wait until they let go. Files a user controls (help requests, icon
  files, the tray status) and programs the agent starts are opened so that such a lock costs at most a moment; the
  file is then skipped, or the job fails.
- Every buffer and file read from outside is bounded: frames, job output, script size, spool files,
  downloads, process lists.
- Secrets (device key, enrollment token, script variable values) are never logged. The logger also masks
  anything that looks like `kjd_...` or `kje_...`.
- No task may take the service down: tasks are supervised and restarted after a panic, and a panic inside a
  job becomes that job's failure.

## Safe mode

`itkj-agent run --safe` is for development on a machine you care about. The agent reports
`safe_mode: true` in `hello`, still sends inventory, and still runs `script` jobs (as the user who started
it). It refuses `software_install`, `software_uninstall`, `software_upgrade`, `patch_install`,
`av_threat_action`, `reboot`, `shutdown`, `process_kill`, and `uninstall_agent` with
`refused: agent is in safe mode`; it never changes Defender preferences; and it never touches the firewall
(a lockdown request produces an `isolation_changed` event that says it was skipped).

ITKJ Remote is left alone completely in safe mode: nothing is downloaded, installed, configured, armed,
disarmed, or removed, and the module's program is not even started (so its ID is not read). An `arm` message
(and a `disarm` while the module is installed) is answered with
`status: "failed", error: "refused: agent is in safe mode"`. The `remote` inventory
section still says whether the module is installed and whether its service runs, with `id: null`, and with
`error: "remote access skipped: agent is in safe mode"` whenever the policy asks for something the agent did
not do.

The machine's certificate stores are never changed in safe mode (see "Code signing"). Signatures are still
checked; that only reads.

This is enforced in one place, `safety.rs`. Every function that changes the system takes a `SystemChange`
value as an argument, and the only way to get one is `SafeMode::authorize`, which refuses in safe mode. The
type cannot be constructed anywhere else, so a code path that skips the check does not compile.

Note that safe mode does not make scripts safe: a script job does whatever its text says.
`av_scan`, `av_update`, and `patch_scan` are not on the protocol's refusal list and do run in safe mode.

## Testing

```
cargo test --workspace
```

The tests cover protocol serialization of every message, output chunking and truncation, backoff, safe-mode
refusal, condition edge detection, lockdown ordering and rollback (with a fake firewall), spool validation,
package and service name validation, the ITKJ Remote state machine (with an in-memory module), and a complete
session against an in-process WebSocket server. Tests that start processes use `cmd.exe`, `findstr.exe`, and
`powershell.exe` with harmless commands.

Nothing in the test suite installs software, changes the firewall or Defender, controls services, or
restarts anything. Those paths are exercised only through fakes and by checking the commands that would run.
The ITKJ Remote tests never start the module's program, and the real runner refuses to start anything unless
the agent runs as LocalSystem or elevated.

The code signing tests check real signatures with the real Windows calls: a program that ships with Windows
(for a signer Windows trusts) and copies of the test program that the test signs itself, in memory, with a
certificate it makes on the spot (for a signer Windows does not trust, an expired one, and a file changed after
signing). `signing/testdata/test-signer.pk8` is a throwaway key for that and signs nothing else. No certificate
store is opened by any test: the trust store rules run against a store in memory, and in a test build the real
store type refuses every call.

### Trying collectors

```
target\debug\itkj-agent.exe collect system
target\debug\itkj-agent.exe collect patches --offline
```

Collectors are read-only. Without elevation some details are missing (BitLocker, TPM, Defender exclusions);
the collector then reports them as empty or null instead of failing.

### Running against a development server

```
target\debug\itkj-agent.exe run --safe --data-dir target\devdata --server http://localhost:8080 --deploy <deployment ID>
```

`http://` and `ws://` work for development; production servers use `https://` (TLS 1.2 or newer, trusting
the Windows certificate store and the Mozilla root set).

### Trying the tray helper

Point it at a development data directory so it does not look at `%ProgramData%`:

```
set KAJIGGER_DATA_DIR=C:\path\to\agent\target\devdata
target\debug\itkj-tray.exe
```

The helper needs the tray status in `public\` and `spool\tickets\` in that directory; `itkj-agent run`
creates both. With `KAJIGGER_TRAY_SELFTEST=<directory>` set as well, the helper opens the form with a test pattern
instead of a real screenshot, fills it in, saves pictures of the window into that directory, submits the
request, plays the service's part by writing a result file, and exits. Set `LOCALAPPDATA` to a scratch
directory for that run if the remembered name and email should not be overwritten. With
`KAJIGGER_TRAY_SELFTEST_REAL` set as well, the helper does not write the result itself but waits for a
running agent service to answer, which tests the whole path from the form to a ticket on the server.
