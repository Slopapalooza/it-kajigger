# ITKJ Remote client patches

Source patches that turn RustDesk (AGPL-3.0) into **ITKJ Remote**, the remote-control module and viewer of
IT-Kajigger, and ITKJ Remote Support, the app for remote support with a code. Background: `docs/remote-access.md`, `docs/agent-protocol.md` section 9, `docs/api/rmm.md`
("Remote access").

| | |
|---|---|
| Upstream | `rustdesk/rustdesk` at `104ef2a86505ba4988dd7dca040aa92de49ab139` (1.5.3 + 70 commits), submodule `libs/hbb_common` at `450cc1d` |
| Fork | `https://github.com/Slopapalooza/itkj-remote` (private). Branch `upstream` is the commit above, branch `itkj` is upstream plus these patches, one commit per patch |
| `patches/` | `git format-patch 104ef2a..itkj`, the reviewable record. Applied in name order with `git apply` by `remote/build/build.ps1 -PatchesDir` |
| `assets/` | Icon generator and the two SVG files (copies of the brand kit's) |
| Submodule | `libs/hbb_common` is **not** patched. There is no `patches/hbb_common/` folder |

The series builds on the Windows build machine described in `remote/build/README.md`. Patches 0001-0076 pass the
acceptance test in `docs/remote-access.md`; 0029-0054 (security review pass 1) and 0055-0076 (pass 2) passed it as
release 1.5.3-itkj.7 in the lab run of 2026-12-06. Patches 0077-0080 (the minimal viewer) have passed only the
viewer tests of 2026-12-06, not the full acceptance test: the setup without a page, a link from IT-Kajigger, the main
window, and the settings (see "Installing the viewer"). Patches 0081-0099 (security review pass 3, 2026-12-06) were
released as 1.5.3-itkj.8. Its lab run saw 0077 (declining Windows' prompt), 0081, 0082, 0084, 0087, 0095, and
0097 work with the real viewer; the rest build in both flavors and pass their unit tests. Patch 0100 fixes 0087 from
that run, and all 100 patches were released as 1.5.3-itkj.9, which passed the run's remaining viewer tests (see
`docs/remote-access.md`). Patches 0101-0104 fix findings 1, 2, and 5 of that run, and changed after an independent
review; they build in both flavors and pass their unit tests and the paste tests on the build machine. All 104 were
released as 1.5.3-itkj.10 on 2026-12-07 without a lab run, so 0101-0104 have not been tried with a real device and
viewer. Patches 0105 (the device's name from the launch link as the session's title) and 0106 (keep trying for three
minutes after a connected session drops) were added on 2026-12-15 for 1.5.3-itkj.11; they build in both flavors in
CI and the new retry rule passes its unit test, but they have not been tried with a real device and viewer yet.
Patch 0107 (ITKJ Remote Support, the third flavor) was added on 2026-12-17 for 1.5.3-itkj.12: it builds as
`support` on the build machine, and the `itkj` unit tests pass in the `support` and `host` flavors, but the app has
not run yet. Patches 0108-0120 fix findings C-01, C-02, and C-08 (the device's part of each) and C-13 to C-22 of the
code review of 2026-12-18 (see the patch table and "Code review of 2026-12-18: the forks" in `docs/remote-access.md`).
They were written on 2026-12-18 on branch `review-fixes` without a build: the remote desktop toolchain is not on that
computer, so only a syntax check of the Rust files and an MSVC build of the changed runner code (0116, 0117) were
done there. CI (`.github/workflows/remote.yml`) built them in all three flavors, and they were released as
1.5.3-itkj.13 on 2026-12-19; their unit tests (CI builds but does not test) and the lab checks have not been run yet.
Patches 0121-0123 (the clipboard belongs to the session in front) were written on 2026-12-22 for 1.5.3-itkj.14. The
rules in `src/itkj_clipboard.rs` pass their unit tests in a small stand-in for the client; the client itself has not
been built with them, and the lab checks in `docs/remote-access.md` have not been run yet.
Patch 0124 (a session ended by a technician or the server does not show as an error) was written on 2026-12-23 for
1.5.3-itkj.15. The viewer was built with patches 0001-0124 on the build machine.
The patches apply cleanly to the pinned commit, also on a CRLF checkout. The result is the fork's branch `itkj`
except for one code comment in `flutter/lib/models/chat_model.dart`, where the published patch uses an example name.

Upstream's license and copyright notices are untouched. The product never calls itself RustDesk; the About page
credits it.

## Three flavors from one tree

| | host | viewer | support |
|---|---|---|---|
| Purpose | Module on managed devices | Technician's program | ITKJ Remote Support: remote support with a code, for computers without the agent |
| App name | `ITKJ-Remote` | `ITKJ-Remote-Viewer` | `ITKJ-Remote-Support` |
| Display name | ITKJ Remote | ITKJ Remote Viewer | ITKJ Remote Support |
| Executable | `ITKJ-Remote.exe` | `ITKJ-Remote-Viewer.exe` | `ITKJ-Remote-Support.exe` |
| Install folder, service | `%ProgramFiles%\ITKJ-Remote`, service `ITKJ-Remote` | `%ProgramFiles%\ITKJ-Remote-Viewer`, no service | never installed: runs from its download's unpack folder (`%LOCALAPPDATA%\itkj-remote-support`), as the person who started it |
| Link scheme | none registered | `itkj-remote-viewer://` | none |
| Connections | incoming only | outgoing only (never registers with a rendezvous server) | incoming only, after a code, for that one request |
| Started without arguments | exits (patch 0037) | installs itself when needed, then opens the connection box (patches 0077, 0079) | opens its window (name and code); a second instance does not start |
| Settings | locked; command-line settings allowed | viewing settings only (patch 0080) | locked; no command line at all; the request's settings come from IT-Kajigger after the code |
| Shortcuts on `--silent-install` | none, no toast | Start menu only | (does not install) |

All three: no tray icon, no address book, no account or login, no update check, no auto-update, no direct IP access,
no "powered by" text, no compiled-in servers or keys. The different app names are deliberate: one PC can have all
three without them sharing pipes, configuration folders, or the scheme. App names cannot contain spaces (the installer
rejects them and the link scheme would be invalid), which is why the names are hyphenated.

The host's fixed settings (see `src/itkj.rs`): hard `conn-type=incoming`, `disable-settings`, `disable-ab`,
`disable-account`; built-in `hide-tray`, `hide-stop-service`, `hide-powered-by-me`,
`allow-command-line-settings-when-settings-disabled`; overrides (cannot be changed) `direct-server=N`,
`allow-auto-update=N`, `allow-remote-config-modification=N`, `enable-lan-discovery=N`, `enable-privacy-mode=N`,
`access-mode=custom`, `verification-method=use-permanent-password` and `allow-insecure-tls-fallback=N` (patches 0039, 0088),
`allow-websocket=N` (patch 0054, both flavors), local `enable-check-update=N` and `allow-remote-cm-modification=N`
(patch 0034), `allow-hide-cm=N` (patch 0066); defaults (the agent can change them) `approve-mode=password`, and `N` for `enable-terminal`,
`enable-tunnel`, `enable-camera`,
`enable-remote-printer`, `enable-remote-restart`, `enable-record-session`, and `enable-block-input` (patch 0028;
upstream treats these as on while unset). `allow-hide-cm` is not set, so the connection window is always shown
to the device's user. `enable-lan-discovery=N` was not in the original list of decisions: it stops a managed device
from answering discovery broadcasts with its ID, host name, and user name.

The viewer's fixed settings: hard `conn-type=outgoing`; like the host, hard `disable-ab` and `disable-account`,
built-in `hide-tray` and `hide-powered-by-me`, overrides `direct-server=N`, `allow-auto-update=N`, and
`allow-websocket=N`, and local `enable-check-update=N`. Patch 0088 adds overrides `allow-insecure-tls-fallback=N`,
`enable-udp-punch=N`, `enable-ipv6-punch=N`, and `enable-webrtc=N`: patch 0080 hid those switches, and a hidden switch
must not keep deciding by a stored "on". Patch 0080 hides the settings that have no use in viewing sessions; hiding a
setting leaves its stored or fixed value as it was, so nothing fixed above becomes changeable.

ITKJ Remote Support's fixed settings: everything the host has (it is a host: `itkj::is_host` is true, so every
protection of a device against its viewer applies), plus hard `disable-installation` and `disable-tcp-listen`
(patch 0118: it opens no listener, so the local-address answer and the TCP punch go through the relay) and override
`approve-mode=click` (the person always accepts, after the viewer presented the request's one-session password). The
session token check cannot be off: until a code gave it the token key, every rendezvous request is dropped. It offers
no elevation: the technician's request for one is refused and the connection window shows none. Its only server is
the one in `support.json` beside the program, which the IT-Kajigger server writes into the setup's payload before it
signs it. That ties the signed setup file to the company, not the folder it unpacks: someone who unpacks it can change
`support.json` or a library and hand out the folder (patch 0120). People should get the setup file from the support
page, never a folder or a loose program. See patch 0107 and `docs/remote-access.md` ("Remote support").

## Build-time variables

Environment variables, read when the build runs. Set them for the whole build (cargo, CMake, and `build.py` all
read `ITKJ_FLAVOR`).

| Variable | Values | Read by |
|---|---|---|
| `ITKJ_FLAVOR` | `host` (default when unset or empty), `viewer`, or `support`. Anything else fails the build | `option_env!` in `src/itkj.rs`; `flutter/windows/runner/CMakeLists.txt` (file name, version resource); `build.py` (output check, installer name) |
| `ITKJ_SOURCE_URL` | URL where the source of this build can be obtained. Default empty | `option_env!` in `src/itkj.rs`; shown as a link on the About page, which hides the link when empty |
| `ITKJ_VERSION` | The release label, for example `1.5.3-itkj.2`. Letters, digits, `.`, `-`, `+`, `_`; anything else fails the build. Default empty, which shows upstream's version | `option_env!` in `src/itkj.rs`; shown by `--version`, the About page, and `DisplayVersion` in the uninstall entry. `build.ps1 -Version` sets it |

What changes for the build scripts:

- The output executable is `ITKJ-Remote.exe` or `ITKJ-Remote-Viewer.exe`, not `rustdesk.exe`.
  `remote/build/build.ps1` checks for and hashes `rustdesk.exe` in three places and needs the new name.
- The core library is installed as `itkj_remote_core.dll` (cargo still builds `target/release/librustdesk.dll`).
- Both flavors can be built one after the other in the same source tree: cargo rebuilds what depends on
  `ITKJ_FLAVOR` by itself, and `build.py` removes an executable left in the Flutter output folder by the other
  flavor. Give each flavor its own `-OutputDir` in `build.ps1`.
- Without `--skip-portable-pack` the installer is `ITKJ-Remote-<version>-install.exe` or
  `ITKJ-Remote-Viewer-<version>-install.exe`.
- The bridge files (`flutter_rust_bridge_codegen`) come out the same: no FFI signature changed.

## Patches

| # | Patch | What and why | Flavor |
|---|---|---|---|
| 0001 | Select the flavor at build time | New `src/itkj.rs`. `load_custom_client()` sets the app name and the fixed settings in code and never reads `custom.txt`; `read_custom_client()` ignores its input, so no configuration signed with upstream's key is accepted | both |
| 0002 | Executable name cannot choose servers | `get_license_from_exe_name()` always fails, so `host=...,key=...` in a file name (or the `RUSTDESK_APPNAME` variable) cannot redirect a build. `--config` is unaffected | both |
| 0003 | No fallback to public servers and key | Callers go through `itkj::rendezvous_server(s)()`, which drop any `rustdesk.com` server; no default key; no default API server (`admin.rustdesk.com`); `<id>@public` is refused; an unconfigured viewer fails at once with "No rendezvous server is configured" | both |
| 0004 | No upstream updates | The auto-updater is not started and `do_check_software_update()` no longer contacts `api.rustdesk.com`, so a manual check finds nothing either | both |
| 0005 | Per-launch rendezvous token | `?token=` in the link or `--token` reaches `PunchHoleRequest.token` and `RequestRelay.token`; the launch link, password, and token are no longer printed | viewer |
| 0006 | Quiet installs | Host: no shortcuts, no toast, no window after service install. Viewer: Start menu shortcut only. Both: no Startup link for the hidden tray icon | both |
| 0007 | No link scheme for the host | The host installer registers neither a URL protocol nor a file-type open command | host |
| 0008 | No privacy-mode helper, no privacy mode | Nothing copies, starts, or stops a copy of Windows' `RuntimeBroker.exe`; no implementation of privacy mode is registered or advertised; host override `enable-privacy-mode=N`. (Replaces the earlier 0008, which only renamed the helper) | host |
| 0009 | Executable name and version resource | File name by flavor; `Runner.rc`: CompanyName "ITKJ", FileDescription and ProductName "ITKJ Remote" / "ITKJ Remote Viewer"; `install_me()` renames the copied executable to `<app name>.exe` when needed | both |
| 0010 | Core library name | `itkj_remote_core.dll`. Independent: leave this patch out to keep `librustdesk.dll` | both |
| 0011 | Names and links in the UI | Display name in translated text, the title bar, the uninstall entry; About page with attribution and source offer; `rustdesk.com` links removed or replaced | both |
| 0012 | Never "using the public server" | Otherwise the viewer, which has no configured server, is treated as a public-server client (frame-rate cap on relayed sessions) | viewer |
| 0013 | Icons | Original icon set (binary patch) | both |
| 0014 | Self-extracting installer | Version resource and file name of the portable packer's output | both |
| 0015 | Fail closed | No server key, or a device identity that does not verify under it, ends the attempt instead of continuing without end-to-end verification | viewer |
| 0016 | Session ended from IT-Kajigger | When the server ends a session, the viewer reads "The session was ended manually from IT-Kajigger." instead of "Closed manually by web console" | host |
| 0017 | Technician's name | The connection window and the Accept prompt show "`<name>` (IT-Kajigger)", with the name the IT-Kajigger server signed into the session token, instead of the viewer computer's Windows user name and the viewer's ID | host |
| 0018 | Lean viewer install | The viewer's installer adds no firewall rules, does not set the `SoftwareSASGeneration` policy, and registers no file type. It still registers the link scheme | viewer |
| 0019 | Titles without the key | Tab and window titles show the device ID (and host name), not `<id>@<server>?key=<key>` | viewer |
| 0020 | Build version | `ITKJ_VERSION` is shown by `--version`, the About page, and the uninstall entry. The version the two sides exchange stays upstream's | both |
| 0021 | Links reach an elevated viewer's user | The installer starts the viewer through the desktop shell, so it does not run elevated. A viewer started with a link opens it in its own window when the viewer that is already open runs elevated and could not be handed the link | viewer |
| 0022 | Viewer links | `Client::_start` refuses a peer given as an IP address or `host:port` (it would connect directly, unverified), an ID that is not a device ID (digits, 6 to 16), and a rendezvous server or key other than the one the viewer was built for (`ITKJ_PIN_RENDEZVOUS`, `ITKJ_PIN_KEY`) or, without those, the one of the first session it opened. `--forget-server` clears a server set that way. The link handler takes only `connect` links; other actions, bare IDs, relay forms, and `switch_uuid` are ignored. All of these refusals are final | viewer |
| 0023 | Password before the Accept prompt | In click mode, while a password is set, the host checks it before anything else and refuses a login without it; only then is the user asked. The agent sets a one-session password in prompt mode, so a session token seen on the way to the rendezvous server is not enough to put a prompt in front of the user. Without a password (an older agent) click mode works as before | host |
| 0024 | Payload after the program | `generate.py --appended <file>` writes the packed program folder to a file of its own, ended by its length (u64, little endian) and the marker `ITKJPAY1`, and builds the packer with an empty payload inside; the build appends the file to the packer. At startup the packer uses an appended payload when its own file has one, ending before the Authenticode certificate table and the signer's padding, so the setup file's signature covers it. The IT-Kajigger server uses this to sign every program inside the setup file before it signs the file (`server/internal/signing/payload.go`). Without an appended payload nothing changes | both |
| 0025 | Device's connection window | The window the person at the device sees: the technician's name and a small avatar (no "(IT-Kajigger)" ID line), a dot and a timer for the state, the permissions as a list that folds away (icon, name, switch; hovering explains each), the chat always shown once the session is accepted, and plainer buttons. The window stays open after Accept. Changes upstream's keyboard focus rule on purpose: the controls stay out of focus as before, but the chat input on the same page can take the keyboard. See "The viewer's toolbar and the device's window" | host |
| 0026 | Viewer toolbar and docked chat | A dark toolbar of labeled buttons in groups (Pin; Screens, View; Actions, Input; Chat, Call, Record; End), titled panels with section headings, the actions as a grid of tiles with an explanation on hover, the chat floating or docked on the left or right of the window (kept between sessions), and readable chat bubbles. Switching sides is not offered (the viewer takes no incoming connections) | viewer |
| 0027 | Chat reports | The host's server process posts every chat message of a session, in both directions, as an audit report to `<api>/api/audit/chat` (`from`: `technician` or `user`, `name`, `text`, `time`, plus the usual `id`, `conn_id`, and `nonce`), through the connection reports' ordered, retried queue. IT-Kajigger keeps the conversation with the session (`docs/api/rmm.md`, "Remote access"). Nothing is posted without an API server | host |
| 0028 | Tunnels and the terminal off unless allowed | A permission the session token does not set falls back to the host's own option, and upstream reads an unset `enable-*` option as on, so every session could open a TCP tunnel to any address the device reaches and use the terminal. The host now defaults the terminal, tunnels, camera, remote printer, remote restart, recording, and blocking the user's input to `N` (defaults, so the agent's own `N` writes for older builds are accepted), and fixes `access-mode` to `custom` (`full` turns every permission on locally). Since client review pass 1 a token can only narrow: a permission is on only when the token and the host's own option both allow it | host |
| 0029 | No settings from heartbeat replies | Upstream applies a "strategy" (a map of options) from the API server's heartbeat reply. IT-Kajigger sends none, and whoever answered the heartbeat (on the path where IT-Kajigger runs on `http`) could rewrite approve-mode, verification-method, and the `enable-*` permissions. Ignored (`itkj::accepts_server_strategy`) | host |
| 0030 | No reports through the rendezvous TCP proxy | Upstream retries a failed API request through the rendezvous server's TCP proxy, in clear text when the server skips the key exchange: the report credential, chat text, and the heartbeat answer went to whoever answered there. Never (`itkj::api_over_rendezvous_link`); the open-source server has no such proxy | both |
| 0031 | Viewer start after install from the Windows folders | The installer's `cmd /c timeout & explorer.exe` (patch 0021) runs `cmd` by its full path, with `/d`, in System32, and with only the system folders on its path, so nothing next to the setup file or in the user's AutoRun runs elevated | viewer |
| 0032 | Packer checks its payload | Refuses a payload without its program (the empty placeholder used to wipe `%LOCALAPPDATA%\rustdesk` and exit 0), any path outside the unpack folder (`..`, drives, streams), a program name outside it, and an entry that does not decompress or match its MD5 | both |
| 0033 | Packer loads libraries from System32 only | `/DEPENDENTLOADFLAG:0x800` and `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`: a library next to the setup file in a downloads folder is not loaded | both |
| 0034 | Token permissions only narrow | On the host a permission is on only when the token allows it and the device's own option does (`itkj::session_permission`): the token's `ControlPermissions` arrive over unauthenticated UDP. The connection window can switch a permission off, never on beyond that; `allow-remote-cm-modification` is fixed off | host |
| 0035 | Password before Accept, always | Click mode always requires the session password (none set: every login refused); an `Authorize` from the connection window counts only for a connection that presented it; a login without the right password opens no window | host |
| 0036 | Never switch sides | The device would start itself as SYSTEM with a full window on the user's desktop on the viewer's request, and accept a switch-sides login without a password (`itkj::allows_switching_sides`) | both |
| 0037 | Host IPC for SYSTEM and administrators | Peers that are neither SYSTEM nor elevated may only read options (without `api-server`) and what the connection window needs, and set the voice call microphone; writes, the config sync, the key pair, the password verifier, the one-time password, and the unlock PIN are refused. The service pipe refuses them altogether. The host exits when started without arguments (upstream's main window synced the whole config into the user's profile) | host |
| 0038 | No derived API server | An empty `api-server` means no reports and no heartbeat, not `http://<rendezvous host>:21114` (`itkj::derives_api_server`) | both |
| 0039 | Password method and TLS fallback fixed | Overrides `verification-method=use-permanent-password` (any other value turns on the one-time password) and `allow-insecure-tls-fallback=N` | host |
| 0040 | No display registry restore | The server no longer writes the saved `reg_recovery` value to HKLM at start: privacy mode, which saves it, does not exist here | host |
| 0041 | End-to-end encryption required | The host always offers the key exchange and refuses a session without a negotiated key (`secure: false` relay requests, empty or odd replies), or when it has no usable key pair (`itkj::requires_encrypted_sessions`) | host |
| 0042 | Clean technician names | The name drops bidirectional controls, zero-width and separator characters as well as control characters; the viewer's own ID and name, shown when a session has no name, follow the same rules | host |
| 0043 | A link is the whole command | When the first argument is a link of the viewer's scheme (any letter case), later arguments are ignored (a raw quote in a link split it into options such as `--port-forward`), and a link that does not parse opens nothing | viewer |
| 0044 | First server confirmed | The first rendezvous server a link names is pinned only after the technician confirms a native dialog naming it; link servers must be host names or IPv4 addresses; a link without a server must match the pin through the viewer's settings | viewer |
| 0045 | Chat leaves the keyboard alone | An incoming chat message opens the chat without moving the keyboard into it and never raises the window | viewer |
| 0046 | Plain addresses in message boxes | Message boxes no longer turn addresses in their text into links; the text can come from the other side of the session | both |
| 0047 | Clipboard by the token | The viewer ignores the device's clipboard when the token's `perm.clipboard` is false, and its file clipboard when `perm.file_transfer` is false (`itkj::viewer_accepts_from_device`) | viewer |
| 0048 | Connection window pipe authenticated | The server process uses the `_cm` pipe only when it is served from its own Windows session by the same program, so a user in another session cannot stand in for the connection window | host |
| 0049 | No report address in logs | Request errors are logged without the URL, which carries the report credential | both |
| 0050 | Chat report limit | At most 40 chat reports a minute per connection, so a flood cannot crowd out connection reports and the heartbeat | host |
| 0051 | Program Files only | Installs always go to `%ProgramFiles%\<app name>`; the install page no longer offers another folder | both |
| 0052 | Password from standard input | `--password-stdin` reads the one-session password from the first line of standard input (at most 1,024 bytes), so it never appears on a command line that process auditing records. `--password` stays for older agents | host |
| 0053 | Token only over an encrypted rendezvous connection | With a token, the viewer requires the rendezvous server's signed key exchange (`secure_tcp_required`, server patch 0013) before the punch hole or relay request, and refuses to go on in clear text. Against a rendezvous server without that patch, links with a token fail | viewer |
| 0054 | No WebSocket transport | `allow-websocket` fixed `N`: over a WebSocket the rendezvous connection skips its key exchange, also on plain `ws://` | both |
| 0055 | The device checks the session token | With `itkj-token-key` set (the agent writes IT-Kajigger's token public key), a punch hole, local address, or relay request counts only with the token the rendezvous server passes along in field 1001, verified on the device (signature, this device's ID, not expired with 60 s of skew). Permissions, session reference, and name come from that token. Anything else is dropped before any connection, window, or report. Without the option, as before. The rendezvous server must send field 1001 (server patch 0018) before the key is written | host |
| 0056 | Relay ticket | The viewer copies the rendezvous server's pair ticket (field 1002 of `RelayResponse`, server patch 0019) unchanged into the `RequestRelay` it sends the relay server, so the relay server can pair authorized viewers only | viewer |
| 0057 | Rendezvous socket listens to the server only | Datagrams on the rendezvous UDP socket that do not come from the rendezvous server's address are ignored; a forged `UUID_MISMATCH` used to make the module pick a new ID | host |
| 0058 | Signed key exchange where required | `secure_tcp_required` takes only an offer with signed parameters (version 1 or later): a server signature over another 32-byte value (a device's `IdPk`) could stand in for an unsigned offer | both |
| 0059 | Clipboard requests only for offered files | The viewer answers the device's clipboard requests only for the file formats it offered, and only while file transfer is allowed; upstream returned any format, text included, from the technician's clipboard | viewer |
| 0060 | Outbound clipboard by the token | The technician's clipboard and file clipboard go to the device only when the session token allows them | viewer |
| 0061 | IPC deny by default | Unprivileged peers get only what the connection window asks for (online state, options without secrets or the report address, ID, connection count, two permission states, `hide_cm`, last input time, the voice call microphone) | host |
| 0062 | Connection window after the password | The window process starts when the server hands it a login, which needs the session password | host |
| 0063 | No viewer picture | The connection window shows no picture from the viewer (an address it would fetch in the user's session) | host |
| 0064 | No device list for a local delete | A file list from the device counts only for a download or a delete on the device, so a device cannot make the viewer delete files on the technician's computer | viewer |
| 0065 | No virtual monitors on request | The host ignores the technician's request to plug in virtual monitors (out of the user's view); headless devices still get one automatically | host |
| 0066 | Window never hidden | `allow-hide-cm` fixed `N` | host |
| 0067 | TCP punch and relay only | The host does not set up UDP/KCP or IPv6 punches or WebRTC (the viewer never asks for them); no public STUN probes unless IPv6 punch is on | both |
| 0068 | No LAN discovery listener | The host no longer binds UDP 21119 | host |
| 0069 | Plain message boxes from the device | A device's message box keeps its kind only when plain; it cannot open the viewer's password, login, or reconnect dialogs | viewer |
| 0070 | No print jobs unless granted | Print jobs from the device only when the token grants `remote_printer` | viewer |
| 0071 | First server proven | The first-server question shows the key, one question at a time; the pin is kept only after that server completes the signed key exchange under it | viewer |
| 0072 | One token per attempt | The key exchange is required whenever the request carries a token, read once per attempt | viewer |
| 0073 | Session keeps its token | Permissions come from the token the session was set up with; with a token, only an explicit `true` counts | viewer |
| 0074 | Host windows | Only `--cm` and the install page open a window on the host | host |
| 0075 | Whole-line password | `--password-stdin` takes only a complete line of at most 1,024 bytes | host |
| 0076 | Connection window replies only | The host passes on only file responses and file actions from the connection window, which runs as the device's user | host |
| 0077 | Viewer installs without asking | Started with no arguments (or only `--install`) from outside its install folder, as the setup file IT-Kajigger serves is, the viewer installs itself (Start menu entry only, no remote printer) and opens the installed viewer through the desktop shell as the signed-in user. Windows still asks for an administrator's approval; when it is declined, a message says the viewer was not installed. When the same or a newer version is installed (the `DisplayVersion` label, compared as a semantic version), the setup only opens the installed viewer, so an earlier download never downgrades it. `--noinstall` runs it without installing; `--silent-install` is unchanged. It installs only from its setup's own unpack folder (patch 0082) | viewer |
| 0078 | Device ID alone | A device ID typed without `@<server>` goes through the server and key the viewer is set up for (built in, or confirmed with its first link: patches 0022, 0044), as `<id>@<server>?key=<key>` would, instead of the server in the viewer's settings. It still needs the device's session token, which the viewer keeps from the link until it exits (0005), so it reconnects only while a session started in IT-Kajigger is valid | viewer |
| 0079 | Connection box only | The main window is the connection box alone: no left pane and no Recent, Favorites, or Discovered lists with their search, selection, and view buttons. Settings stay in the title bar. The Connect menu keeps "Transfer file" and drops the camera, the terminal, TCP tunneling, and "Request approval". The UI reads the flavor from the built-in option `itkj-flavor`, so the generated bridge does not change | viewer |
| 0080 | Viewing settings only | The settings keep General, Network (proxy only), Display, and About. Gone: the Printer page; the ID/relay server, "Use WebSocket", and "Allow insecure TLS fallback"; recording; update check and auto update; UDP hole punching, IPv6 P2P, and WebRTC; port forwarding reuse; the privacy mode choice and the terminal defaults; the viewer's own ID and key fingerprint on About. Theme, language, hardware codec, TCP hole punching, keyboard shortcuts, and every display, quality, codec, and mouse default stay. Hiding a setting leaves its value as it was | viewer |
| 0081 | Connection window stops asking for the temporary password | The host's connection window no longer asks the server for the temporary password every second (there is none, and 0061 refuses it). The refusal warning is throttled to one line a minute and names a setting by its key only | host |
| 0082 | Viewer installs only from its setup | The viewer installs itself only from its setup's unpack folder. The program alone, started from Downloads, would have copied all of Downloads into Program Files | viewer |
| 0083 | Key mismatch says so | A server key that is not a key, or an offer not signed with it, reads "The rendezvous server's key does not match the server key in this link" instead of "may need an update" | viewer |
| 0084 | No camera, terminal, or tunnel sessions | Gone from the session toolbar, and the viewer refuses to set up such a session from any menu or the command line. No token grants them | viewer |
| 0085 | No online queries or discovery | The viewer sends no online-status queries (plain text, with its own ID and the remembered device IDs) and no LAN discovery broadcasts | viewer |
| 0086 | Session keeps its rendezvous token | Every attempt of a session, reconnects included, sends the token the session was set up with, never the one the last link stored for the device. Before, a link from any web page decided what a live session's reconnects sent | viewer |
| 0087 | Second link asks | A link for a device whose tab is open asks "Close this session and open the new one?" instead of only focusing the tab and dropping the link. It asks rather than replaces, so a web page's link cannot end a live session on its own | viewer |
| 0088 | Hidden switches fixed | UDP punch, IPv6 punch, and WebRTC fixed off on the viewer (WebRTC put every interface address of the technician's computer into an offer); `allow-insecure-tls-fallback` fixed `N` on both flavors | both |
| 0089 | Whiteboard pipe checked | The host checks the whiteboard window's pipe (session and program) as it does the connection window's. Before, a user in another Windows session could receive the technician's cursor positions and labels | host |
| 0090 | Exact window commands | The host opens a window only for exactly `--cm`, `--install`, or `--silent --install`. Before, `--install` anywhere on the command line opened a window of the caller's choosing | host |
| 0091 | Window file clipboard by the session | The host passes the connection window's file clipboard messages only while file transfer is on, and ignores its requests to start the portable service | host |
| 0092 | Unreadable clock expires tokens | A clock before 1970 makes every token expired instead of none | host |
| 0093 | No password or code fields for a device | Login answers asking for a password or a two-factor code end the attempt with a plain message. Before, a device could open the viewer's own password and code fields at any time and receive what the technician typed | viewer |
| 0094 | First server proven by itself | The first server is kept only when that server, not any server, proves the confirmed key | viewer |
| 0095 | Clipboard answers only for a current offer | A device's clipboard request counts only while the clipboard still holds a file list, and gets at most one answer. Before, after copying files and then text or an attachment, the device could still read it. A paste that is running goes on: 0122 | viewer |
| 0096 | Punch diagnostics | The punch loop logs unanswered attempts and unreadable frames, and ends at once if the rendezvous connection closes or fails | viewer |
| 0097 | Mark of the Web | Downloads from a device carry the zone 3 Mark of the Web; device names (`CON`, `COM1`), control characters, and direction-changing characters are refused in download names. Files pasted through the file clipboard are not covered | viewer |
| 0098 | Unreadable rendezvous frames logged | Waiting for a rendezvous answer, a frame that fails to decrypt, a broken connection, or an unparseable message is logged instead of looking like no answer | both |
| 0099 | Tests in both flavors | Two tests from passes 1 and 2 asserted the host's rules in either flavor; each now checks its flavor's own rule. Tests only | both |
| 0100 | Replacing the only session keeps the viewer open | While a launch link replaces a session (0087), the viewer stays open until the new session's window shows, at most five seconds. Before, when the replaced session was its only tab, the viewer quit and the new session never opened (lab run of review pass 3) | viewer |
| 0101 | Pasted files carry the Mark of the Web | Files pasted from the device's clipboard get zone 3, as downloads do (0097). The data object offers `CFSTR_ZONEIDENTIFIER` (Windows marks the first item), and the viewer marks the other files itself, but only a file it can prove the paste wrote: the item's name, written after the paste started, exactly the bytes the device served (size, first and last 2 KiB). The device's list loses its file times and its attributes except folder and archive; each paste is followed under the viewer's own number for the exact bytes of its list, never under the list id the device's bytes hash to, and a paste still going on is never dropped for another list (that list is refused instead); lists of more than 1000 items, naming a file twice, with a name in the form of a short name (`LONGFI~1.EXE`), or changing within one paste are refused with a message; a short answer from the device is a read error. Not covered: more than about ten items pasted into a network folder; a file written after the paste stopped being followed (for example a "Replace or skip" question left open more than 10 minutes); and another program's file with an item's name, size, and first and last 2 KiB, written while a paste is followed, is marked too | viewer |
| 0102 | Left-out file names are named | A device file name a download refuses (direction-changing or control characters, line separators, Windows device names, names Windows does not allow) is left out of the file pane, of folder downloads, and of pastes, and the technician is told which and why; the job line says how many were left out. Names are shown with such characters spelled out (`invoice<U+202E>fdp.exe`). Before, the file was silently missing ("Finished, 0/0 files") | viewer |
| 0103 | File-transfer links | `itkj-remote-viewer://file-transfer/<id>@<server>?key=...&password=...&token=...` (IT-Kajigger's Transfer files on a connected session) opens file transfer for that device with every check a connect link gets; it never touches the remote control tab, and asks before replacing an open file transfer tab of that device. A link's token is stored only once its session opens (not after "Keep") | viewer |
| 0104 | Expired token sends to IT-Kajigger | "Transfer file" in the session toolbar uses that session's token (also in prompt mode); once the token is more than 30 s past its expiry, the viewer does not ask the rendezvous server and says "File transfer for this session has to be opened from IT-Kajigger now. Use Transfer files on the session in IT-Kajigger." A launch link for the device opened meanwhile, with or without a token, is not taken for the toolbar's file transfer | viewer |
| 0107 | ITKJ Remote Support | A third flavor (`ITKJ_FLAVOR=support`, `src/itkj_support.rs`, `flutter/lib/desktop/pages/itkj_support_page.dart`). Runs from its download as the person, with the listening server in its window's process (upstream's portable mode). Its window takes the person's name and a code; IT-Kajigger answers with the request's settings (rendezvous server and key, session token key, one-session password, permissions, report address), the app registers under a new ten-digit ID, says which, and follows the request (`/support/v1/app/{hello,redeem,ready,poll,end}`). The server comes only from `support.json` beside the program, sealed into the signed setup by IT-Kajigger; reports go only there. Requests without the token check are dropped; approval is fixed to click after the password; no elevation in any flavor (the technician's request is refused, the connection window offers none; the module runs as a service and the viewer offers elevation only to a device that is not installed, so neither needed it). Only two command lines: none (`--install` counts as none) and `--cm`; a second instance does not start. When the request ends it stops taking connections; when the window closes it ends the request and deletes its settings, ID, keys, and logs. The window talks to Rust through `main_get_common_sync` with `itkj-support:` keys, so the bridge does not change | support |

| 0108 | Every connection closes when serving stops | ITKJ Remote Support's `stop_serving` closes every live connection (`Connection::alive_conns`, sign-ins still waiting for Accept included) on the channel the heartbeat's `disconnect` answer uses (`hbbs_http::sync::close_locally`), and the mediator repeats it on each pass while `stop-service` is on. Before, `close_connections` reached only remote control and camera, so a file transfer connection outlived the end of a support request, and an Accept clicked afterward started a session (review C-18) | host, support |
| 0109 | A connection closes when its token expires | The verified token's `exp` goes with the connection (an unknown field of the `ControlledContext` the module builds; one that arrives in a request is removed), and the connection closes itself once `exp` plus the 60-second clock allowance has passed, with "Connection not allowed: the session's time is up." Guest and support tokens expire at the session's time limit, so the limit holds on the device whatever IT-Kajigger can reach; a technician's token lasts 12 hours, IT-Kajigger's own limit for a connected session (review C-01) | host, support |
| 0110 | Support ends a request on its own | `watch` finishes the request at the session's `ends_at` plus 60 seconds, and after 90 seconds without an answered call (IT-Kajigger ends a silent app's request after 60), instead of serving on with only a notice (review C-19) | support |
| 0111 | Report budget for the whole device | At most 50 chat and file reports a minute from the device, all connections together (`itkj::device_report_allowed`), so a viewer cannot use up IT-Kajigger's 120 reports a minute per device and keep the heartbeat, which carries "End session", from being answered. File reports go through the connection's ordered queue (review C-02) | host, support |
| 0112 | UUID_MISMATCH only as an answer | The mediator takes UUID_MISMATCH, which makes it pick a new ID, only within 15 seconds of a RegisterPk it sent, once (`itkj::takes_uuid_mismatch`). A rendezvous server could be made to send one to a site's address by a datagram with a forged source (review C-08; server patch 0029 stops that at the source) | host, support |
| 0113 | Link key checked; key exchange always | A link's key must be base64 of 32 bytes and its server no longer than a host name and port, or the link is refused before the first-server question ("This link does not carry a valid server key."). The viewer requires the signed key exchange before every punch and relay request, with or without a token, so a link's host and port get nothing unless they prove the key (review C-13) | viewer |
| 0114 | No password field, no tokenless link | A session with no password ends with "This link has no session password." instead of the viewer's own password field; a launch link without a token clears the token stored for that device, and a session without a token is not started ("This link has no session token from IT-Kajigger"). A device ID typed into the connection box still uses the last link's token (0078). A development rendezvous server without the token check takes no sessions from this viewer (review C-14) | viewer |
| 0115 | Open tabs matched by device ID | The remote control and file transfer windows find an open tab by the bare device ID, so a link for that device asks "keep or replace" however its key part is spelled; before, a second spelling attached a second tab to the live connection and renamed its tabs, or a failed tab swallowed the next real launch (review C-15) | viewer |
| 0116 | Links only to this program's window | The runner hands a link to an open window only when that window's process runs this same program file (`IsWindowOfThisProgram`); otherwise it opens the link itself. A lower-rights program could create a window with the viewer's class and title and receive the session's password and token (review C-16) | viewer |
| 0117 | No `--service-control` in viewer and support | In those two flavors the runner refuses `--service-control` (`create-service` made any program a SYSTEM service), except `remove`, which succeeds without doing anything because the viewer's uninstall script asks for it (review C-20) | viewer, support |
| 0118 | Support listens for nothing | The support flavor sets upstream's hard `disable-tcp-listen`, so the local-address answer and the TCP punch go through the relay and the app opens no listener for Windows Firewall to ask about (review C-22; needs a lab check) | support |
| 0119 | First-server question for guests | The question says what Yes does, asks for it only from someone who opened the link just now (a technician from their IT-Kajigger, a guest from their IT company's link), and shows the key last, for technicians to compare (review C-17) | viewer |
| 0120 | What the support signature protects | Comments only: the signed setup file, not the unpacked folder, ties the app to the company's server (review C-21) | support |
| 0121 | Clipboard for the window in front | With several sessions open, text, images, files, and every other format go only to the session whose window is in front, and only that session changes the technician's clipboard (`src/itkj_clipboard.rs`). A copy made in another program goes to each session that comes to the front, also one only passed through. The session windows report through a key of `main_get_common_sync` | viewer |
| 0122 | A copy stays with the session that closed | When a session that got a copy is closed, no other session gets it until something is copied again (which sessions: 0123). A device reads files only from a list it was given, so a long paste survives other copies. Refused requests are answered at once. Text or a picture beside files goes out too. The owner marker is always the viewer's own | viewer |
| 0123 | Only a session that was used keeps a copy | A closed session keeps a copy only if it was really sent there and the technician pressed a key, clicked, or sent the clipboard as keystrokes in that session since; minimizing a window does not count. After another copy, a paste that is running gets only files that have not changed since (`wf_cliprdr.c`, the module too), and there is no time limit on it. Closing a tab to the right of the selected one leaves the selection where it is | both |
| 0124 | A session that ended is not an error | When a session is ended from the web interface or reaches its limit, the viewer's message has the title "Session ended" instead of "Connection error" | viewer |

Each patch file starts with the full explanation as its commit message.

### Notes on single patches

**0003, why not the submodule.** The public server and key are constants in `libs/hbb_common`
(`RENDEZVOUS_SERVERS`, `RS_PUB_KEY`) and the update URL is in `hbb_common/src/lib.rs`. They are still in the
source but nothing reaches them: every use in this repository is rewired, and the one function that used the update
URL is replaced. The price of not touching the submodule is that a new upstream caller would bring the fallback
back, so check for one on every rebase (see "Refreshing").

**0005, how the token travels.** Dart parses the link, and `handleUriLink` calls the existing
`bind.mainSetEnv(key: 'ITKJ_RDV_TOKEN_<id>', value: token)`. On the Rust side `main_set_env` recognizes that prefix
and stores the token in a map in process memory instead of the environment. Nothing is ever put in the environment,
so there is nothing to clear and child processes cannot inherit it. `<id>` is the bare device ID (no `@server`, no
`?key=`, no `/r`), which is what `_start_inner` and `request_relay` receive as `peer`, also for `<id>@<server>`
peers. The `token` argument of those functions stays empty on purpose: a non-empty one makes the client wait 18
seconds for a key exchange that open-source `hbbs` never sends. A token stays in the map until a newer one for the
same ID replaces it or the viewer exits; the rendezvous server decides how long it is valid.
Since patch 0053 the viewer runs the key exchange that the rendezvous server offers (server patch 0013) before it
sends a token, and refuses to send one in clear text, so a viewer from this series needs that rendezvous server.

**0008, what is gone and what is left.** See "Privacy mode is not offered" below. In the source, the installer no
longer copies the helper (`copy_exe_cmd`), `check_update_broker_process` and `try_kill_broker` do nothing, the two
`taskkill` lines for the helper are gone from the uninstall and service-removal scripts, the portable wrapper's
`copy_runtime_broker` is removed, and `win_topmost_window::PrivacyModeImpl::start` refuses to run. The upstream
code of the implementations and the two constants with the helper's names stay in the tree, unused, so later
upstream changes still merge. Not changed: `res/msi` (`CustomActions.cpp`, `RustDesk.wxs`), which is not built here.

**0017, where the name comes from.** The viewer has no say in it. The IT-Kajigger server puts the technician's
display name in the session token (`name`), the rendezvous server verifies the token and sends the device
`ControlledContext.conn_audit_ref` = `<session reference>|<name>` (it discards any context a viewer sends), and the
device splits the value in `itkj::split_audit_ref`. Reports to the server carry the reference alone. The device
reduces the name to one line of at most 64 characters and shows "IT-Kajigger" where upstream shows the viewer's ID,
which for our viewer is a number registered nowhere. The audit report (`peer`) still carries what the viewer said
about itself. A session without a name (an older rendezvous server, for example) shows upstream's text.

**0021, why a link did nothing.** A viewer started with a link looks for a viewer window that is already open
and hands it the link with a window message (`WM_COPYDATA`; `flutter/windows/runner/main.cpp` for a link,
`send_message_to_hnwd` for `--connect`), then exits. Windows does not deliver that message from a process that is
not elevated to a window of one that is, and reports nothing. Upstream's installer starts the program directly when
it finishes, and the installer is elevated, so the first viewer window after every install from the installer's
window was elevated: a browser's launch found it, sent the message, and exited, and nothing opened until that
window was closed. A silent install starts no window, which is why the automated tests never saw it. Now the
installer starts the viewer with `explorer.exe "<exe>"`, which the desktop shell runs without elevation, and the
runner checks the open window's process first (`CannotReceiveLinkFromThisProcess`): if it is elevated and this
process is not, the link is opened here. A technician who starts the viewer with "Run as administrator" is covered
by the second part.

**0020, why not `Cargo.toml`.** Changing the crate version would change what the two sides send each other
(`crate::VERSION`, compared to decide which protocol features the peer has) and the numeric `Version*` values of the
uninstall entry, which the installer builds by splitting the version at the dots. A separate label touches neither.

**0015, what is and is not detected.** Refused, before anything is sent: a connection through a rendezvous server
with no server key. For `<id>@<server>` the key is the one in the link or on the command line; when that has none,
the key saved with that peer by an earlier session is used, and only if there is none either is the link refused
("This link is missing the server key. Start the session again from IT-Kajigger."). Refused during the handshake
("The remote device could not be verified with the server key..."): the rendezvous server sent no signed identity
for the device; the server key is not a valid key; the signed identity does not verify under the key or names
another ID; the device's own signed reply does not verify under the key the server vouched for, names another ID,
or is not the expected message. In short, any stream that ends the handshake without a negotiated session key.
Upstream asks the user "continue insecurely?" in those cases; that question can no longer come up. These refusals
are not retried automatically.
Not detected, by design of the protocol: the link itself is the trust anchor, so a link that names another server
together with that server's own key verifies fine. And a peer given as an IP address or `host:port` connects
directly, with no rendezvous server and so no signed identity at all; upstream allows that without asking and this
is unchanged (ITKJ Remote hosts do not accept direct connections).

**0101, how its tests run.** The clipboard tests that drive the paste marking use helpers that release builds never
contain; they are compiled only with the clipboard crate's `test-helpers` feature:
`cargo test --locked --release -p clipboard --features clipboard/test-helpers`. Without the feature those tests are
left out, and an ignored test says so.

## Launching the viewer

### Installing the viewer

The setup file IT-Kajigger serves is the packed viewer. Links work only with an installed viewer, because the
installer registers the link scheme, so the setup asks nothing (patch 0077):

| Started | What happens |
|---|---|
| With no arguments, no viewer installed, or an older one, or one whose version label cannot be read | Installs (Windows asks for an administrator's approval), then opens the installed viewer as the signed-in user |
| The same, approval declined | Installs nothing and says so |
| With no arguments, the same or a newer version installed | Opens the installed viewer, or brings the open one forward; changes nothing |
| With a link, `--connect`, or `--noinstall` | Runs the unpacked viewer without installing it |
| With `--silent-install` | Installs without a window, as before |

Versions compare as semantic versions of the `DisplayVersion` label: `1.5.3-itkj.8` is newer than `1.5.3-itkj.7`, and
a test label such as `1.5.3-itkj.7.viewerdev.1` sorts between them, so the next release replaces a test build.

Tested on 2026-12-06 with `1.5.3-itkj.7.viewerdev.1` (viewer) and the host from the same tree: on the build machine,
the upgrade over itkj.7 (no page; link scheme kept; Start menu only; no desktop shortcut or printer; the viewer
opened unelevated), a second start as a normal user, a newer installed label, and `--noinstall`; on a technician's
PC, the administrator prompt and a link from IT-Kajigger, which connected at once; the main window, the Connect
menu, and saving theme, view style, and image quality; and the host's setup, which still shows its install page.
Not tested: declining the administrator prompt, and reconnecting by device ID alone (patch 0078).

### The link

```
itkj-remote-viewer://connect/<id>@<host>[:<port>]?key=<server key>&password=<password>&token=<token>
```

Example:

```
itkj-remote-viewer://connect/123456789@rmm.example.com:21116?key=Zm9vYmFy%2BMTIz%2FYWJj%3D&password=k3Jq8wPz&token=eyJ2IjoxfQ.c2ln
```

- `connect/<id>@<host>:<port>` is taken from the URL path as it is written. Do **not** percent-encode the `@` or
  the `:` there. `<host>` is a host name or an IPv4 address; an IPv6 literal does not work in this position. The
  port defaults to 21116.
- Query values are decoded like form fields, so encode them that way (Go: `url.QueryEscape`). This matters for the
  base64 server key: a literal `+` would be read as a space, so it must be `%2B`. `/` and `=` may be encoded or not.
- `key` is the rendezvous server's public key. It is required: a link without it is refused (patch 0015), and so is
  a session in which the device's identity does not verify under it. Since patch 0113 it must be the base64 text of a 32-byte
  key (the example's is shortened), and the server must prove it in the signed key exchange before the viewer sends
  any request.
- `password` is the one-session password. Leave it out only together with `request-approval=true`: since patch 0114
  the viewer has no password field of its own, and a session without a password ends.
- `token` is the session token for the rendezvous server (base64url with a dot, so it needs no encoding). Since patch
  0114 it is required: a link without one is not opened, and clears any token stored for that device.
- Parameter names are not case-sensitive. Optional extras that upstream already understands: `relay=1` forces a
  relayed connection, `request-approval=true` drops any password and asks the device's user.
- The relay address is not part of the link: the device (its `relay-server` option) or the rendezvous server
  supplies it.

How it is parsed (`urlLinkToCmdArgs` in `flutter/lib/common.dart`): authority `connect` selects the action, the
path without its leading slash is the ID, `key` is appended to it as `?key=...` (and split off again in
`LoginConfigHandler::initialize`, which sets the server and key for this one peer), `password` becomes
`--password`, `token` becomes `--token`. The same code handles a link given to a viewer that is already running.

`file-transfer` in place of `connect` (patch 0103, IT-Kajigger's Transfer files on a connected session) takes the
same form and parameters and gets the same checks; it opens file transfer for that device instead of remote control.
An itkj.9 or older viewer ignores it (0022 takes only `connect` links).

### Command lines

```
ITKJ-Remote-Viewer.exe "itkj-remote-viewer://connect/123456789@rmm.example.com:21116?key=...&password=...&token=..."
ITKJ-Remote-Viewer.exe --connect "123456789@rmm.example.com:21116?key=<key>" --password <password> --token <token>
```

The first is what Windows runs for a link (`HKCR\itkj-remote-viewer\shell\open\command` is `"<exe>" "%1"`, written
by the viewer's installer; the program never registers the scheme itself). The second takes raw values, not
URL-encoded ones; when a viewer is already running they are encoded for you before being handed over. A portable
viewer (not installed) works with both command lines but is not opened by links.

## Driving the host (for the agent)

Run the installed executable (`%ProgramFiles%\ITKJ-Remote\ITKJ-Remote.exe`) elevated or as SYSTEM: since patch
0037 the host refuses setting changes from any other process, and it exits at once when started without
arguments. It is a GUI-subsystem program: give it a pipe or file for standard output, and do not rely on exit
codes. Run `--silent-install` only from a folder that only administrators can change, because its whole content is
copied into Program Files.

| Command | Result |
|---|---|
| `<build folder>\ITKJ-Remote.exe --silent-install [FIREWALLRULES=0\|1]` | Installs or upgrades: files, service `ITKJ-Remote` (started), firewall rules, uninstall entry, `SoftwareSASGeneration` policy. Prints `Failed with error: ...` on failure, nothing on success |
| `--version` | Prints the release label (`1.5.3-itkj.2`), or upstream's version when the build has none |
| `--config "host=<rendezvous>,key=<key>,api=<api url>,relay=<relay>"` | Sets the four server options. Prints nothing. Not blocked by the settings lock, and works whether or not the service is running. Values must not contain commas |
| `--get-id` | Prints the ID |
| `--password <text>` | Sets the permanent password (needs the service running). Prints `Done!`. The password is then on a command line that process auditing can record; prefer `--password-stdin` |
| `--password-stdin` | Patch 0052: sets the password from the first line of standard input (at most 1,024 bytes; the line must end with a line break, which is removed, patch 0075). Prints `Done!`, or `No password on standard input` when there is no complete line |
| `--option itkj-token-key <key>` | Patch 0055: IT-Kajigger's session token public key (as `GET /remote/v1/token-key` serves it). With it set, the host accepts a session only with a valid token for its own ID forwarded by the rendezvous server; `""` removes it. Printed back exactly as written; an invalid key is refused with a message. Set it only once the rendezvous server forwards tokens (server patch 0018), or every session is refused |
| `--option <key>` / `--option <key> <value>` | Reads or writes an option; an empty value removes it (back to the default). For example `approve-mode click` to arm a prompted session and `approve-mode password` to go back |
| `--uninstall` | Removes everything except the configuration folders |

`--install-service` and `--uninstall-service` also exist, but the service control manager (`sc stop` / `sc start
ITKJ-Remote`) is the simpler way to keep the service stopped. Options fixed as overrides (listed above) cannot be
changed with `--option`.

## What still says RustDesk, or was left alone

Visible in places:

- The hyphenated app name (`ITKJ-Remote`, `ITKJ-Remote-Viewer`) wherever something is derived from it or the UI
  prints the app name directly: native window captions and taskbar text, service display name
  (`ITKJ-Remote Service`), firewall rule name, toast title, a few dialogs.
- Two translation keys that upstream never rewrites: `upgrade_rustdesk_server_pro_to_{}_tip` (shown if a feature
  needs RustDesk's paid server) and `powered_by_me` (hidden in both flavors).
- Documentation links for Linux and macOS: `doc_fix_wayland`, `doc_mac_permission`, the Linux cards in
  `desktop_home_page.dart`, `SCRAP_X11_REF_URL` and the login-screen link in `src/client.rs`, `LINK_DOCS_*` in
  `hbb_common`. None is reachable on Windows.
- Bundled third-party pieces with their upstream names: the virtual display driver ("RustDeskIddDriver"), the
  remote printer driver ("RustDesk v4 Printer Driver", folder `drivers\RustDeskPrinterDriver` that `build.ps1`
  downloads), `dylib_virtual_display.dll`.

Internal only (not shown to anyone, changing them buys nothing): crate and library names in `Cargo.toml`
(`librustdesk`, package metadata), exported function names (`rustdesk_core_main_args`), environment names
(`RUSTDESK_APPNAME`, `RUSTDESK_OUTPUT_DIR`), installer script prefix `rustdesk_install_`, the unused privacy-mode
code with its window class and helper names, the two-factor issuer string, the method channel
`org.rustdesk.rustdesk/host`, `%ProgramData%\RustDesk\RustDeskCustomClientStaging` (checked by `--update` only),
CMake project and target names, and the unused constants in `hbb_common`.

Assets not replaced: `res/design.svg`, `res/rustdesk-banner.svg`, `res/mac-tray-*.png`, everything under `res/msi`,
the Android, iOS, macOS, and Linux icon sets under `flutter/`, the web favicon, and the README files under `docs/`.
macOS, Linux, and mobile are not built; their code paths got the flavor settings but no branding work.

## The viewer's toolbar and the device's window

Patches 0025 and 0026 replace upstream's look of the two windows people see during a session, after a design review
on 2026-11-28. Upstream's toolbar was a row of unlabeled icons in bright blue squares, its menus long flat lists,
and its connection window a large gradient card with the viewer's ID, a grid of big blue squares for the
permissions, and the chat hidden behind an unlabeled icon.

**Viewer toolbar** (`flutter/lib/desktop/widgets/remote_toolbar.dart`, `flutter/lib/common/widgets/toolbar.dart`):

| Group | Buttons | Panel |
|---|---|---|
| The bar | Pin / Pinned | none: keeps the bar from hiding |
| What you see | Screens (only with more than one monitor), View | Screens: one tile per monitor and "show displays as individual windows". View: Size (original size, fit to window, custom), Scrolling, Picture (quality, codec, resolution, virtual display), Cursor, Options |
| What you do | Actions, Input | Actions: tiles in Send keys (Ctrl+Alt+Del, lock, clipboard keystrokes, OS password), Device (restart, block input, elevation, refresh, screenshot), Tools (transfer files, terminal, camera, TCP tunneling). Input: Keyboard mode, Input source, Control (view only), Mouse |
| Talking to the user | Chat, Call, Record | Chat opens or hides the chat at once and shows a count of unread messages. Call starts a voice call; while it rings it reads "Calling", while connected "In call" with the microphone choice and "Stop voice call" |
| End | End | none |

- Every button has an icon from the Material set and a one-word label; every panel starts with a title; every action
  tile explains itself on hover and names its keyboard shortcut when it has one. The bar and its panels always use
  the dark theme, so they read the same over any remote screen and in both app themes. Colors and sizes are in
  `_ToolbarTheme`; the states (normal, on, end, recording, call connected, ringing) are `_Tone`.
- `TTextMenu` gained `icon`, `group`, `tip`, and `active`. An action that upstream adds later without a `group`
  still shows, in a "More" list at the end of the Actions panel; give it a group on the next rebase.
- Docking the bar on any edge (upstream's multi-edge option) still works; the labeled buttons stack on the left and
  right edges.
- Switching sides is not offered: it would make the device control the technician's computer, and the viewer takes
  no incoming connections, so it could not work anyway.
- Plainer names for a few upstream labels in the View and Input panels: "Original size", "Fit to window", and
  "Custom size" for "Scale original/adaptive/custom", "Scroll automatically", "Scroll bars", and "Scroll at the
  edges" for "ScrollAuto", "Scrollbar", and "ScrollEdge", and "View only" for "View Mode". In the Actions panel
  Ctrl+Alt+Del, lock, and clipboard keystrokes come first.

**Chat in the viewer** (`flutter/lib/desktop/widgets/itkj_chat_panel.dart`, `flutter/lib/models/chat_model.dart`,
`flutter/lib/desktop/pages/remote_page.dart`):

- The chat's header has a Position menu: Floating (a window over the remote screen, as upstream), Dock on the left,
  or Dock on the right (the default). A docked chat is a panel beside the remote screen whose inner edge can be
  dragged to between 260 and 560 pixels. The position, the width, and whether the docked chat was left open are
  local options (`itkj-chat-dock`, `itkj-chat-width`, `itkj-chat-open`), so a chat left docked and open is there in
  every later session.
- Pointer positions are mapped from window coordinates, so the canvas is told how wide a docked chat is
  (`CanvasModel.setDockInsets`): it shrinks by that much, and a chat on the left moves the canvas origin
  (`InputModel` subtracts it). "Adjust window" counts the chat as well.
- While someone types in the chat, moving the mouse over the remote screen no longer takes the keyboard back; a
  click on the remote screen does.
- Upstream compared each message's sender with an empty ID, so every message, sent or received, looked like the
  other side's. Messages from this side are now blue on the right, the other side's gray on the left.

**The device's connection window** (`flutter/lib/desktop/pages/server_page.dart`, `flutter/lib/consts.dart`):

- Top to bottom: the technician's name with a 36-pixel avatar, a colored dot with "Wants to connect",
  "Connected" and the session time, or "Disconnected"; then Permissions; then the chat (or, before the session is
  accepted, a short explanation of the request); then the buttons.
- Permissions fold away. They are open while the user is asked to accept, so they see what they allow, and fold
  once the session runs. Folded, the header shows a small icon for each permission, blue when it is allowed. Open,
  each permission is a line with an icon, a name, and a switch, and hovering explains it. When the build does not
  let the user change them, the switches are off and the list says they are set by the IT provider.
- The chat is part of the window and shows as soon as the session is accepted, so the window is 340 by 580 pixels
  (upstream: 300 by 490 with a side panel for the chat). The side panel is only used for file transfer logs. When the
  session ends, a chat in which anything was said stays readable (without its input) until the window is closed, so
  the user can reread what the technician wrote; the device also reports the conversation to IT-Kajigger (0027).
- The window no longer minimizes itself after Accept.
- Keyboard focus: upstream kept the whole page out of focus (`ExcludeFocus`) unless remote changes to the window
  are allowed, so a technician's keystrokes cannot press a focused Accept or flip a switch. With the chat on that
  page, the exclusion moved into `buildConnectionCard`: the header, permissions, explanation, and buttons are kept
  out, and the chat input can take the keyboard. Remote pointer input over the window is still blocked as upstream
  does it (`buildRemoteBlock`).

Checks on a rebase: `toolbarControls` (new actions need a group), `_buildToolbar` and the menu classes in
`remote_toolbar.dart`, `ChatModel.showChatPage` and `toggleChatOverlay`, `CanvasModel.getSize` and the pointer
mapping in `InputModel` (a new use of window coordinates must subtract `dockInsetLeft`), and `buildConnectionCard`
in `server_page.dart` (anything new that can take focus goes inside `controls(...)`, or the technician can reach
it with the keyboard). New text is English only; other languages show it in English until it is translated.

Tested on 2026-11-28 with builds `1.5.3-itkj.5-ui.2` (viewer) and `ui.3`, then `ui.4` (host) against the lab device, whose
module was 1.5.3-itkj.5.3 with only its `data` folder (the Flutter UI) swapped for the test and then restored:

- Viewer: every toolbar panel and its hover explanations, Pin, End, the chat floating and docked on either side
  (position, width, and open state kept between sessions), the drag handle, and clicks on the remote screen landing
  where they should with the chat docked on the left.
- Device, prompt mode: the request with the permissions open and a hover explanation, a switch turned off before
  Accept ("6 of 7 allowed", its icon gray once folded), Accept, the chat shown at once with the permissions folded,
  messages both ways (each side's own on the right in blue), Disconnect from the device, End from the viewer (the
  window says the session has ended and Close closes it). The first device build could not take a reply: see the
  keyboard focus point above.
- Chat kept after the session, and reported (host build `ui.4`, with `itkj_remote_core.dll` swapped in as well,
  against a server built from this branch): a prompt session with three messages (technician, user, technician).
  Each reached `remote_session_messages` in order with its sender and name ("Dev Admin" from the session,
  "kjadmin" from the device), capitals and symbols intact, and the session showed `chat_count` 3. After End in the
  viewer, the device's window kept the conversation readable under "The session has ended", and Close closed it.
  The agent did not reinstall or repair the module with the swapped DLL.
- When testing with an automation tool, type one key at a time. Windows SendKeys sends Shift and the key in one
  burst, and Flutter text fields then drop every shifted character ("Hello" arrives as "ello"); key-by-key input
  with scan codes and short pauses types correctly in both chats.

Released as 1.5.3-itkj.6 on 2026-12-01 (see `remote/build/README.md`). Once it was uploaded, the lab device's agent
upgraded the module from itkj.5.3 to itkj.6 by itself within a minute. All 18 installed programs carried valid
signatures, and the installed UI files matched the build. The viewer was then reinstalled from the server's download
link. An unattended session from it showed the docked chat in the viewer and the new connection window on the device.

## Privacy mode is not offered

Privacy mode (blanking the device's screen while a technician works) is deliberately left out of this release.
Upstream's main implementation on Windows copies the system's own `RuntimeBroker.exe` into the install folder
under another name, starts that copy suspended, and injects `WindowInjection.dll` into it so that it owns the
window that covers the screen. A copied system executable with an injected DLL is the kind of behavior security
products rightly flag, and it has no place on a managed device. The host therefore never copies, starts, or stops
such a helper under any name, and never loads that DLL.

Upstream's other implementation uses a virtual display instead of injection. It depends on the bundled display
driver and would make the feature work on some devices and not others, so it is left unavailable too.

What the viewer sees: the device reports privacy mode as unsupported and lists no implementation, so the toolbar
does not offer it; a request sent anyway is answered with "not supported". The host also has
`enable-privacy-mode=N` as an override that `--option` cannot change. The switch is one function,
`itkj::is_privacy_mode_available()`.

For packaging: `WindowInjection.dll` is not in this tree (upstream's CI adds it from a separate project) and must
not be added to the output folder. A privacy mode for a later release needs its own design, not this helper (one is sketched under "To do" in
`docs/remote-access.md`).

## Where a build is most likely to fail first

The series builds as written at the pinned commit. After a rebase on a newer upstream commit, look at these first:

1. `src/itkj.rs`: needs Rust 1.65 or newer (`let ... else`, `const` assertions). Uses `lazy_static`, `base::config::keys::*`.
2. `src/client.rs` in `_start`: one arm of the server selection is now `bail!(...)`; the import list lost
   `RENDEZVOUS_SERVERS`. In `_start_inner` and `request_relay` the token fields call `crate::itkj::rendezvous_token`.
3. `src/core_main.rs`: `url::form_urlencoded::byte_serialize` (the `url` crate is a direct dependency) in the new
   `encode_link_value`, and the early returns before the two toasts.
4. `src/platform/windows.rs`: the batch scripts are `format!` strings with many escapes. Changed ones:
   `get_after_install` (new `{open_handlers}`), `install_me` (`{rename_exe}`, `{display_name}`),
   `get_install_service_commands` (tray link), `message_box` caption, `get_before_uninstall` and
   `uninstall_service` (a line and a named argument removed), `copy_exe_cmd` (now returns the plain copy command).
5. `flutter/windows/runner/CMakeLists.txt`: `OUTPUT_NAME` differs from the target name `rustdesk`. If the Flutter
   tool insists on `rustdesk.exe` existing after the build, that is where it shows. `Runner.rc` uses `#ifdef
   ITKJ_VIEWER`, passed with `target_compile_definitions` like the existing `FLUTTER_VERSION` values.
6. Dart: `handleUriLink` (new `case '--token'` and the block before `if (type != null && id != null)`), the About
   page children list in `desktop_setting_page.dart`, `tabbar_widget.dart` (a `const` was removed).
7. `src/privacy_mode.rs` (four small guards and `map.clear()`), and `libs/portable/src/main.rs`, where
   `mod win` lost its `use` line together with `copy_runtime_broker`.
8. `src/client.rs` in `secure_connection`: one `match` arm is now `bail!`, and there is a new
   `conn.is_secured()` check before the final `Ok`. `check_if_retry` has one more condition.
9. Patch 0010 if anything outside this tree loads `librustdesk.dll` by name (a Flutter plugin, for example). None
   was found in the tree; if one turns up, drop the patch.
10. The viewer patches 0077-0080: the setup check in `core_main.rs` right after `init_log`, the bare-ID branch of
    `LoginConfigHandler::initialize`, and the `isItkjViewer` checks in `desktop_home_page.dart`,
    `connection_page.dart`, and `desktop_setting_page.dart`. A setting upstream adds later shows on the viewer until
    it gets such a check.

Behavior to test once it runs: `--silent-install` from a SYSTEM process in session 0, `--config` then registration
within about 18 seconds, a link opened with no viewer running and with one running, a relayed session (the token
must arrive in `RequestRelay` too), that the host really shows no window, toast, or shortcut, that a link without
`key` and a link with a wrong `key` are both refused without a retry, and that the install folder holds no
`RuntimeBroker*` file and the viewer's toolbar offers no privacy mode.

## Refreshing on a newer upstream commit

```
cd itkj-remote                      # a clone of the fork with branches upstream and itkj
git fetch https://github.com/rustdesk/rustdesk master
git checkout itkj
git rebase <new commit>             # one commit per patch; fix conflicts patch by patch
git submodule update --init         # the submodule pin usually moves too
```

Then, before exporting:

- Look for new fallbacks that patch 0003 does not cover. Each of these should print nothing outside `src/itkj.rs`:
  `git grep -n "Config::get_rendezvous_server\|RS_PUB_KEY\|RENDEZVOUS_SERVERS" -- src`. Also check
  `git grep -n "rustdesk\.com" -- src flutter/lib flutter/windows libs/hbb_common/src` for new hosts.
- Check that `version_check_request` (hbb_common) still has no caller besides the unused upstream function, and
  that `start_auto_update` is still not called.
- Check `git grep -n "RuntimeBroker\|WindowInjection"`: outside `src/privacy_mode/win_topmost_window.rs` only
  comments may match. Check that `privacy_mode.rs` has no new way to create an implementation that bypasses the
  creator map, and that `secure_connection` has no new branch that returns `Ok` without a negotiated key.
- Read upstream's changes to `load_custom_client`, `read_custom_client`, `core_main_invoke_new_connection`,
  `urlLinkToCmdArgs`, `handleUriLink`, `get_after_install`, and `install_me`: these are where the patches cut
  deepest.
- Upstream's Windows privilege-escalation fix (`3e953e8`, 2026-11-16) is in the pinned commit. Never move to a
  commit that does not contain it.

Export and record:

```
# delete the old patch files first, then:
git format-patch --binary --no-signature --zero-commit -o <IT-Kajigger>/remote/client/patches <new commit>..itkj
```

Update the commit in the table at the top of this file and the default `-Commit` in `remote/build/build.ps1`, and
push `upstream` and `itkj` to the fork.

## Icons

One design for both flavors, from the brand kit in `design/brand`: the IT-Kajigger gizmo wearing a call-center
headset (a violet body, a sky-blue headset with a microphone) on a transparent background. `assets/icon.svg` and
`assets/logo-header.svg` are copies of the kit's `products/itkj-remote.svg` and `products/itkj-remote-lockup.svg`.
`assets/make_icons.py` (Python standard library only) draws the same shapes from the kit's numbers and writes every
raster file (16 and 32 pixels use the kit's small-size drawing), then copies the SVG files into place:

```
python remote/client/assets/make_icons.py <path to the rustdesk checkout>
```

It writes `res/icon.ico`, `res/tray-icon.ico`, and `flutter/windows/runner/resources/app_icon.ico` (PNG entries at
16, 32, 48, 64, 128, 256), `res/32x32.png`, `res/64x64.png`, `res/128x128.png`, `res/128x128@2x.png`,
`res/icon.png`, `res/mac-icon.png`, and copies `res/logo.svg`, `res/scalable.svg`, `flutter/assets/icon.svg`,
`res/logo-header.svg`. It takes about a minute. The optional override files upstream looks for
(`flutter/assets/logo*.png`, `icon.png`, `icon.ico`) are not added: with the icons above replaced they are not
needed, and without a `logo.png` the UI simply shows no banner logo.
