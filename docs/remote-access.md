# Remote access: building on a RustDesk fork

Status: phase 1 is built and passes its acceptance test (2026-11-27); see "What is built" at the end.
Originally a proposal, also dated 2026-11-27. Based on a read of RustDesk master (`104ef2a`), release 1.5.3, and rustdesk-server
1.1.16/1.1.17. Nothing here is built yet.

## Recommendation

Run a forked, rebranded, host-only RustDesk as a **module the IT-Kajigger agent installs and controls**, with our own
rendezvous and relay servers and IT-Kajigger brokering every session. Do not try to compile RustDesk's host code into
the agent process, and do not start with a browser viewer.

In practice the technician clicks **Remote control** on a device page, IT-Kajigger authorizes that technician for
that device, the agent arms the remote module for one session, and a rebranded desktop viewer opens already
connected. No shared or permanent passwords exist anywhere.

## Why not link RustDesk into the agent

"Integrate it into the endpoint agent" can mean one binary or one managed product. One binary is the wrong target:

- RustDesk's host is not a library. In `src/` there are 132 global `lazy_static` blocks, 69 functions that create
  their own Tokio runtime, 45 `process::exit` calls, and `panic = 'abort'` in release builds. A panic or exit in
  screen capture would take down the whole agent, which also runs patching, scripts, and lockdown.
- It decides what it is from its command line (`--service`, `--server`, `--cm`, `--tray`) and relaunches itself into
  the user's session. Its local IPC only trusts its own executable.
- Capture cannot run from session 0. RustDesk solves the logon screen, lock screen, and UAC secure desktop by running
  a SYSTEM child in the interactive session with the winlogon token and following the input desktop. That process
  model is proven and has to stay a separate process either way.
- It is built to run as its own program, and the deployments we know of run it that way.

Only the capture and input crates (`scrap`, `enigo`, both MIT) are separable. They are the basis for a later
browser viewer, not for phase 1.

## Phase 1: managed remote module (recommended first build)

| Piece | What it is | Work |
|---|---|---|
| Remote module | Fork of rustdesk/rustdesk, rebranded (name, icons, service name, URI scheme, config paths), built host-only. Server address and server public key compiled in. Settings locked in code (no tray, no settings UI, incoming only, no self-update, direct IP access off). | Fork, rebrand, set the built-in and hard options in code (the upstream "custom client" blob only accepts RustDesk's own signature), replace upstream's key, CI for Windows (Rust, Flutter or the no-UI path, vcpkg codecs), code signing. |
| Agent | Installs, updates, and removes the module through the existing agent release channel; reports its ID; arms it per session; applies policy. | New `remote` section in the agent protocol and policy: `unattended` or `ask the signed-in user`, clipboard and file transfer on or off, privacy mode, session recording. A job kind `remote_arm` sets a random one-session password and returns the module's ID. |
| Rendezvous and relay | rustdesk-server (`hbbs`, `hbbr`), AGPL, about 4,000 lines of Rust. Runs beside IT-Kajigger in Docker. | Small fork so `hbbs` validates a short-lived token issued by IT-Kajigger and attaches per-technician permissions (the protocol already has `token` and `ControlPermissions` fields that open-source `hbbs` ignores). Ports 21115-21117 TCP and 21116 UDP. |
| IT-Kajigger server | Authorizes sessions, issues tokens, records the audit trail. | `POST /rmm/devices/{id}/remote` checks the technician's role, queues `remote_arm`, returns a one-time launch link. Implement the HTTP endpoints the RustDesk client already calls (`/api/heartbeat`, `/api/audit/conn`, `/api/audit/file`, `/api/record`) so connections, file transfers, and optional recordings land in the device's activity feed. |
| Technician viewer | The same fork built as a viewer, installed on technicians' machines. Opened by an `itkj-remote-viewer://` link from the device page. | Rebrand; the device page shows "Install the viewer" the first time. |

What this gives on day one, because RustDesk already has it: unattended access as SYSTEM including the logon screen
and UAC prompts, attended sessions with an accept prompt, multi-monitor, clipboard, file transfer, audio, a remote
terminal, privacy mode, end-to-end encryption between viewer and host even through the relay, and NAT traversal.

Effort: roughly 4 to 8 weeks to a first working release, most of it the build pipeline and rebrand, then a standing
duty to rebase on upstream security fixes (upstream shipped three stable releases in the last ten weeks).

## Phase 2 (only if needed): browser viewer

The open-source tree has no usable web client; RustDesk's current one ships only with their paid server. A
browser-only technician experience therefore means building our own: reuse `scrap` and `enigo` in a small capture
helper, carry signaling over the agent's existing WebSocket, and stream to the browser over WebRTC. Expect 3 to 6
months to match the basics, and everything RustDesk gives for free in phase 1 (logon screen, UAC, clipboard, file
transfer, multi-monitor) has to be rebuilt. Worth it only if "no viewer install" is a hard requirement.

## Risks and things to settle first

- **Security track record.** RustDesk had a batch of CVEs in March 2026 (unauthenticated broker, weak login proof,
  URI scheme abuse, TLS fallback) and a Windows local privilege escalation to SYSTEM (CVE-2026-131827) whose fix landed
  on master on 2026-11-16, after the 1.5.3 release. The fork must be built from a commit that contains it, with
  auto-update off, direct IP access off, our own server keys, key enforcement on both `hbbs` and `hbbr`, and the
  per-session token so the open rendezvous server is not usable by anyone who learns an ID.
- **A second SYSTEM service on every endpoint.** It is installed only where the policy enables remote access, and the
  agent keeps it stopped until a session is requested where the policy asks for that.
- **Licensing and branding.** RustDesk and rustdesk-server are AGPL-3.0, which matches IT-Kajigger. The shared
  `hbb_common` repository has no license file (it is only ever used inside the two AGPL repositories), which is worth
  a question upstream. No trademark policy was found, so the fork should not use the RustDesk name or logo anywhere.
  This is not legal advice.
- **Lockdown.** A locked-down device can still be reached remotely as long as the relay runs on the IT-Kajigger
  server's address, which lockdown always allows.
- **Build cost.** Upstream pins Rust 1.75 for its legacy UI and needs Flutter, LLVM, and vcpkg-built codecs. A
  host-only build without a UI needs a patch that replaces the connection-manager window (our tray helper can show
  the accept prompt instead).
- **Code signing.** An unsigned remote-control binary will be flagged by SmartScreen and antivirus products. Each
  instance signs its own builds; see "Code signing" below for what that does and does not achieve.

## Decisions (2026-11-27)

1. **Approach.** Go with the managed remote module described above (phase 1), and adjust if it proves wrong.
2. **Names.** The module and viewer are **ITKJ Remote**. The endpoint agent's installed display name becomes
   **ITKJ Endpoint Agent** (the product stays IT-Kajigger).
3. **Viewer.** A desktop viewer for the first release. A browser viewer is wanted later, not now, so nothing in
   phase 1 should rule it out: keep session brokering, tokens, and the audit trail in IT-Kajigger rather than in the
   viewer.
4. **Relay placement.** Rendezvous and relay run on the IT-Kajigger host by default. Larger installs must be able to
   move them to their own servers, so the relay address is a setting (not derived from the public URL), the agent
   receives it in policy, session tokens are validated by the relay against IT-Kajigger over HTTP (no shared
   database). One relay address is configurable today; listing several is a later step.
5. **Risk.** A second SYSTEM service is accepted. The fork gets our own code review and audit before it reaches real
   endpoints, and again on each upstream rebase.
6. **Lockdown.** Remote access stays reachable on a locked-down device so a technician can investigate. Lockdown's
   allow list therefore includes every configured relay address, not only the IT-Kajigger server.

## Code signing: each instance signs for itself

Decision (2026-11-27): IT-Kajigger is open source, so there is no project-wide certificate that every operator's
endpoints could trust. Each instance signs what it distributes. It starts with a self-signed certificate that the
server creates, and the administration settings let the operator replace that with a certificate their endpoints
(or the public) already trust. This covers the endpoint agent, its tray helper, the admin access module, the ITKJ
Remote module and viewer, and ITKJ Remote Support.

### How it works

- **The server signs at publish time.** When a build is published to an instance, the server adds an Authenticode
  signature with the instance's signing identity and serves the signed file from then on. A file is signed once
  per release, never per download. A build that arrives already signed is left alone and served as it is. For the
  ITKJ Remote module and viewer the server first signs every program inside the setup file (the `.exe` and `.dll`
  files it installs; files that arrive signed by their own publisher, such as the drivers, keep that signature),
  packs it again, and then signs the setup file (client patch 0024, `server/internal/signing/payload.go`).
- **The agent checks the publisher.** The server sends each agent the publishers it accepts when the agent
  connects, and later changes over the same authenticated connection. Before the agent installs an agent update or
  an ITKJ Remote package that is marked as signed, it checks the file's signature against that list, in addition
  to the SHA-256 it already checks. A publisher is the certificate for a self-signed or uploaded certificate and
  the publisher identity (subject) for services whose certificates rotate. The list is signed with a key of the
  server's own and pinned: the agent takes the key at installation (or once, after upgrading from an agent that did
  not know about it) and from then on accepts only newer lists that key signed, never an empty one, and only signed
  builds. Replacing the certificate is a new list under the same key. If the key is lost, each device is brought
  back by running the install command over the agent (section 10.1 of `docs/agent-protocol.md`).
- **Windows shows a verified publisher.** For a self-signed or private certificate the agent adds it to the
  machine's trusted root and trusted publishers stores (policy can turn this off), and removes it again when the
  agent is uninstalled. It adds only a certificate that cannot issue other certificates and has an RSA key of at
  least 2048 bits or an EC key of at least 256, and removes one it added earlier that no longer passes; builds
  still verify against the pinned certificate either way. The self-signed certificate is an RSA end-entity certificate that is valid for code
  signing only, as Microsoft documents for this purpose. Adding a certificate to a machine store is a sensitive
  change, so the installer and the settings page say that it happens.
- **Signatures are timestamped** when the server can reach a public timestamp service, so files that are already
  deployed keep verifying after the certificate is replaced or expires. With Azure Artifact Signing a timestamp is
  required: a build is refused rather than signed without one.

### What an operator can choose

Publicly trusted code-signing certificates have had to keep their private keys in certified hardware (a token, an
HSM, or a cloud signing service) since June 2023; no certificate authority issues one as a file anymore, and the
last file-based ones expired in 2026. So "upload your certificate" only works for certificates that are not
publicly trusted, and the realistic routes to a legitimate signature are a cloud signing service or signing on the
operator's own workstation.

| Option | What it is | First release |
|---|---|---|
| Built-in self-signed certificate | Created by the server on first use. | Yes (default) |
| Uploaded certificate (PFX or PEM) | For a private or enterprise certificate authority, for example one that group policy already distributes to the operator's managed computers. | Yes |
| Builds signed by the operator | The operator signs the published files on their own workstation with their token (SignTool) and uploads the signed files. The server checks the signature and pins that publisher. | Yes |
| Azure Artifact Signing | Microsoft's managed signing service: a publicly trusted certificate in the operator's validated name, with the key kept by Microsoft. The server sends only each file's digest. The cheapest route to a publicly trusted signature, for eligible organizations and developers (below). | Yes (2026-12-04) |
| Other cloud signing services | Azure Key Vault, Google or AWS key management with a certificate from a certificate authority, SSL.com eSigner, DigiCert. | Later |
| Hardware module reachable from the server (PKCS#11) | A network HSM or a token passed into the server's container. | Later |

### Azure Artifact Signing

Artifact Signing (formerly Trusted Signing) validates the identity of an organization or an individual developer and
then issues code-signing certificates in that name, keeping the private key itself. The server signs through it like
this (`server/internal/signing/azure.go`, `server/internal/rmm/signing_azure.go`):

- The operator creates an Artifact Signing account and a Public Trust certificate profile in Azure, an app
  registration with a client secret in Microsoft Entra ID, and gives the app registration the Artifact Signing
  Certificate Profile Signer role. On the Code signing page they enter the account's endpoint (its region), the
  account and profile names, the tenant and client IDs, and the secret, then use Test signing.
- For each Windows program the server computes the Authenticode digest, sends it to the service, and gets back the
  signature with the certificate it was made with. The server only learns the certificate from that answer, which is
  enough: Authenticode does not sign the certificate itself, so the server fills it in afterward and checks that the
  signature matches it. One request per file, and no race with the daily renewal.
- The certificate is renewed every day and valid for 72 hours, so every signature carries a timestamp
  (Microsoft's service first). Without one, the build is refused.
- Agents accept the publisher by its subject, which stays the same from day to day, and only when the chain leads to
  a root Windows trusts (Microsoft's Identity Verification root). Nothing is added to the devices' certificate stores.
  Builds signed on earlier days keep verifying through their timestamps.
- Each program is one signature against the account's monthly quota: an agent build is one, an ITKJ Remote package
  about seventeen.

Who can use it, as Microsoft Learn states it (checked 2026-12-04): Public Trust certificates are offered to
organizations in the United States, Canada, the European Union, the United Kingdom, Australia, New Zealand, Japan,
South Korea, Singapore, Switzerland, Norway, and Israel, and to individual developers in the United States and
Canada. Free, trial, and sponsored Azure subscriptions are not supported. Azure's retail price list showed the Basic
tier at 9.99 USD a month with 5,000 signatures and Premium at 99.99 USD with 100,000; Microsoft sets these terms and
may change them.

### What each option does and does not get you

| | Self-signed or private certificate | Publicly trusted certificate |
|---|---|---|
| Agent refuses tampered or foreign updates | Yes | Yes |
| Verified publisher name in Windows prompts on managed devices | Yes, once the agent has installed the certificate | Yes |
| SmartScreen reputation for an installer someone downloads and double-clicks | No. Microsoft treats self-signed as unsigned. | Not at first: reputation builds with use, and an extended validation certificate no longer skips that. |
| Antivirus reputation | No | Helps, with no guarantee for a remote-control tool |
| Smart App Control (Windows 11 consumer feature) | Blocked; it is off on managed business devices | Accepted, if every file including DLLs is signed |
| App Control for Business and AppLocker publisher rules | Possible; the operator's policy names the certificate | Possible |
| Defender's attack surface reduction rule "Block executable files from running unless they meet a prevalence, age, or trusted list criterion" | No: it goes by how widely Microsoft has seen each file, and blocks a new build signed this way like an unsigned one (tested) | Not tested; reputation is earned per file and over time, so expect new builds to be blocked at first |

Two consequences worth stating plainly in the product:

- SmartScreen only checks files that were downloaded by a browser and started by a person. What the agent
  downloads and installs itself (updates, the ITKJ Remote module) is never checked by it. The two files people do
  download and start by hand are the agent installer, when it is not deployed by script, and the viewer.
- If antivirus flags the remote-control module, the answer is an allow entry made openly through policy (for
  Microsoft Defender, through the agent's Defender management), never hiding the module. For the prevalence rule
  above that entry exists: while a policy blocks with that rule, the agent exempts its own folders and ITKJ
  Remote's from it, and from no other rule (policy setting "Exempt the agent from the prevalence rule", section
  4.2 of `docs/agent-protocol.md`).

### The first install

The agent installer runs before anything is pinned, so it is only as trusted as the way it was delivered: the
enrollment command over TLS, a deployment script, or group policy. Only a publicly trusted signature removes the
"unknown publisher" prompt for someone who downloads the installer and double-clicks it.

Background research with sources: CA/Browser Forum Code Signing Baseline Requirements 3.11 (section 6.2.7.4),
Microsoft's SmartScreen reputation and Smart App Control documentation, and the signing tools' own documentation,
collected on 2026-11-27.

## Later phases

- **Ghost Shell (background workspace).** A technician works on the device without touching the signed-in user's
  screen or session. Planned in [ghost-shell.md](ghost-shell.md): Host tools (typed operations and a terminal,
  shown as panels in the web UI) on every device, and an ordinary Remote Desktop session on Windows Server after
  its reviews. Nothing creates a desktop on the device or captures its windows.
- **Browser viewer.** As described under phase 2 above.
- **Scaled-out relays.** Several relays with a choice by region or load.

## To do

Features asked for on 2026-11-28 that the module and viewer do not have yet, with what each needs.


- **Blank the user's screen.** Upstream's privacy mode was removed from the module because it copies a Windows
  system executable and injects a library into it (see "Privacy mode is not offered" in `remote/client/README.md`).
  A replacement needs its own design. The likely one: the module opens a topmost, borderless window on each of the
  device's monitors that it excludes from screen capture (`SetWindowDisplayAffinity` with
  `WDA_EXCLUDEFROMCAPTURE`, Windows 10 2004 and later), so the person at the device sees a covered screen while the
  technician still sees the desktop, together with the existing "block user input". The covering window names who is
  working and says how to end the session; Ctrl+Alt+Del must still reach the device's user. It needs a policy switch
  in IT-Kajigger (off by default), an audit entry each time it starts and stops, a test on several graphics drivers
  and multi-monitor layouts, and a check that remote access policies and security products accept it. Once the
  module reports an implementation, the viewer's View panel and the "Privacy mode" permission in the device's
  connection window show up again without further UI work.
- **Restart in Safe Mode with Networking, and reconnect.** A new tile next to "Restart remote device" in the
  viewer's Actions panel, with a confirmation. The work is mostly outside the viewer:
  - The agent (as SYSTEM) registers its own service and the `ITKJ-Remote` service under
    `HKLM\SYSTEM\CurrentControlSet\Control\SafeBoot\Network\<service name>` (value `Service`), so both start in Safe
    Mode with Networking, then runs `bcdedit /set {current} safeboot network` and restarts the device.
  - On the first start in Safe Mode the agent removes the flag again at once (`bcdedit /deletevalue {current}
    safeboot`), so the next restart is a normal one and a device can never be left stuck in Safe Mode. A
    "Restart normally" tile does the same on demand. The registry entries stay, so
    a later Safe Mode restart works too, and are removed when the module is uninstalled.
  - The session survives the restart: IT-Kajigger keeps it open in a "restarting" state, the agent reports in after
    the restart and arms the module for the same session again with a new one-session password and token, and the
    viewer waits ("Restarting the device...") and reconnects without a new launch link. The same mechanism turns
    today's "Restart remote device", which ends the session, into a restart that reconnects.
  - To check: the module's capture in Safe Mode (basic display driver, no hardware encoder; software VP9 is
    expected to work), BitLocker devices (the recovery prompt cannot be reached remotely before Windows starts), a
    device whose policy is "ask the signed-in user" (nobody may be signed in after the restart), and lockdown, whose
    firewall rules must also apply in Safe Mode.

## What is built (2026-11-27)

Phase 1 works end to end on the development setup: a technician starts a session from a device page, the agent
arms the module for that one session, and the viewer opens connected.

| Piece | Where | State |
|---|---|---|
| Device module and viewer | `remote/client` (104 patches on upstream `104ef2a`), private repository `itkj-remote` | Built for Windows x64 as two installers. `ITKJ-Remote` (device, incoming only, driven by the agent) and `ITKJ-Remote-Viewer` (technician, registers `itkj-remote-viewer://`). |
| Build | `remote/build` | Scripts and notes for a Windows build machine; a clean build takes about an hour, a patched rebuild about ten minutes. |
| Rendezvous and relay | `remote/server` (28 patches on upstream `680b603`), private repository `itkj-remote-server` | Docker image with both servers. Refuses connection requests without a valid session token and sets each session's permissions itself. |
| Server | `server/internal/rmm/remote*.go`, `signing.go`, `server/internal/signing` | Settings, sessions, one-time launch links, tokens, audit trail (including each session's chat), policy, lockdown allow list, code signing. |
| UI | `web/src/pages/rmm` (dialog, sessions, chat), `web/src/pages/automation/admin` (Remote access, Code signing), policy section | Complete for phase 1. A session's chat opens from the Chat column of Remote sessions and from the device page. |
| Agent | `agent/crates/agent/src/remote`, `signing` (agent 0.1.10) | Installs, configures, arms, disarms, reports, verifies signatures, manages trusted certificates. Runs the module only from a folder that only administrators can change, gives it an `https` report address only (plain `http` only with a plain-`http` server), and refuses a prompt session whose password cannot be set rather than arming it with the prompt alone (protocol section 9). |

### Setting it up

1. Run the rendezvous and relay servers: `remote/server/README.md` (Docker Compose; set `ITKJ_PUBLIC_HOST` and
   `ITKJ_SERVER_URL`, open 21115-21117 TCP and 21116 UDP).
2. In IT-Kajigger, Administration > Remote access: enable it, enter the rendezvous address, and the server key (the
   content of the rendezvous server's `id_ed25519.pub`), or set `KAJIGGER_REMOTE_KEY_FILE` so it is read from that
   file. The relay address shown there must be the same one the rendezvous server announces.
3. Nothing to build: the server image carries both installers ("ITKJ Remote" and "ITKJ Remote Viewer") and the
   portable ITKJ Remote Support, and the server publishes them when it starts, signed with its own certificate
   (Administration > Code signing). A development server with `KAJIGGER_ALLOW_BUILD_UPLOADS=1` can instead publish
   builds of its own on the same page (`remote/build/README.md`).
4. Devices whose policy allows remote control (Policies > Remote access; on by default) install the module within
   minutes. Technicians install the viewer once from the Remote control dialog: the download installs itself.

### The acceptance test, and how to repeat it

Run on 2026-11-27 against a development server, a Windows 11 device with agent 0.1.9 (a test build of this work,
released as part of 0.1.10), and a second Windows 11 machine with the viewer installed as the technician's
computer.

| Step | Expected | Result |
|---|---|---|
| Publish the module and viewer installers | Signed and timestamped by the server; Windows reads the signature | Passed |
| Publish agent 0.1.8, then 0.1.9, with rollout | The device updates itself; the second update is verified against the pinned certificate | Passed |
| Agent receives the policy | It verifies the signed installer, installs the module silently as SYSTEM, configures and disarms it, and reports its ID; the certificate is in both trusted stores | Passed (the Trusted Publishers store needed the 0.1.9 fix) |
| Remote control on the device page, unattended policy | Session becomes armed within a second or two; the launch link opens the viewer on the device's desktop; the session shows connected with the technician's address | Passed |
| Wait past the session time limit | The agent disarms; the connected session continues | Passed |
| End session in IT-Kajigger | The viewer is disconnected within seconds; session ended | Passed |
| A link with the server key but no token | Refused: "Connection not allowed: this session is not authorized. Start it again from IT-Kajigger." | Passed |
| Remote control with the default policy while someone is signed in | The device shows an Accept prompt with the permissions; after Accept the viewer shows the desktop | Passed |
| Close the viewer | Session ended, from the module's own report | Passed |
| Chat, technician to user and back | Shown on both sides and stored with the session | Passed (added 2026-12-06) |
| File transfer, both ways | The files arrive unchanged | Passed (added 2026-12-06) |
| Clipboard on by policy, then off, both ways | Text crosses; with it off, nothing crosses | Passed (added 2026-12-06) |
| Copy files on one side and paste them on the other, both ways | The files arrive; after copying text instead, nothing more | Passed (added 2026-12-06) |
| Download a file from the device | It carries the Mark of the Web | Passed (added 2026-12-06) |
| Isolate the device (lockdown), then start an unattended session | The session connects through the relay | Passed |
| Under lockdown, 12 sessions in a row | Each connects through the relay | Passed (added 2026-12-07) |
| Past the session time limit, Transfer files on the connected session, unattended and then with the user asked | The device is armed again for the same session; the viewer's file transfer window opens beside the session (in prompt mode after the user accepts); files cross both ways; the session stays connected and its remote desktop tab stays open | Not run yet (added 2026-12-07) |
| Release the isolation | Device back to normal | Passed |
| During an unattended session, sign the device's user out, then sign in as another user | The viewer reconnects by itself within a minute each time; the session shows Reconnecting, then Connected | Not run yet (added 2026-12-15) |
| Close the viewer, then end the session in IT-Kajigger while it shows Reconnecting | The device is disarmed; the old link no longer connects | Not run yet (added 2026-12-15) |
| Open a session with viewer 1.5.3-itkj.11 | The tab and the window title show the device's name from IT-Kajigger, not its ID | Not run yet (added 2026-12-15) |

To repeat it from the UI: open the device, choose Remote control, and follow the dialog; watch Remote sessions for
the status. The same steps can be driven through the API (`docs/api/rmm.md`, "Remote access").

### Known limits of this release

- The viewer opens from a link that carries the one-session password and token. The token crosses the network to
  the rendezvous server unencrypted (the session itself is encrypted end to end and verified with the server key);
  in both modes the device also asks for the password, which only travels inside the encrypted session.
- With a self-signed or private certificate the installed programs are signed but earn no SmartScreen, antivirus,
  or Smart App Control reputation, and Defender's prevalence rule needs the agent's exemption (above).
- Privacy mode (blanking the device's screen) is removed, because upstream implements it with a copied system
  executable and an injected library.
- The session list's "from" column still shows what the viewer says about itself (the Windows user name of the
  technician's computer); the technician is the session's own user column.
- Windows only, x64 only. No session recording, no browser viewer, no background session, one relay address.
- Not yet tested: a device with nobody signed in (the logon screen), an upgrade of the module over a running
  session, removal of the module when a policy turns remote control off, read-only and non-administrator
  technicians, and a server running behind a TLS-terminating proxy.
- The agent upgrades the module as soon as a newer one is published, also while a session is connected. The
  session is then cut off (the server notices within about 15 seconds and ends it with a reason). Publish a new
  module when nobody is connected until the agent learns to wait.
- The viewer is only a connection box with settings for viewing sessions, and its setup installs it without asking
  anything; only Windows asks for an administrator's approval (client patches 0077-0080, released in 1.5.3-itkj.8).
  Typing a device ID into the box connects only while a session started in IT-Kajigger is still valid, and the
  window shows no list of recent devices.
- File transfer opens its own connection. Until 2026-12-15 the device accepted it only within the session time limit
  (120 seconds by default), so the viewer's own "Transfer file" worked only that long; since then the device stays
  armed for a connected session and the token lasts 12 hours (see "Reconnecting after a sign-out" below), so it works
  for the whole session. **Transfer files** on the connected session in IT-Kajigger (the Remote control dialog, the
  session lists) still works too: it arms the device again for the same session and opens the viewer's file transfer
  window for it. That needs
  ITKJ Remote Viewer 1.5.3-itkj.10 or later (an older viewer ignores the link, and no file transfer window opens), and
  in prompt mode the device's user accepts the file transfer connection too (found in the lab run of review pass 3,
  finding 2).

## Release 1.5.3-itkj.2 (2026-11-28)

A polish release of the module and viewer, a fix for the browser launch, and the technician's name in the token.

**The browser launch did nothing.** The Remote control dialog hands the launch link to the browser through a hidden
frame. The server's Content-Security-Policy listed only Stripe's addresses in `frame-src`, and a browser drops a
frame navigation the policy does not allow without any message, so the dialog stayed at "Opening ITKJ Remote
Viewer" until the session expired. Phase 1 missed it because the dialog was developed against the Vite dev server
(no policy) and the acceptance test opened links in the viewer directly. `frame-src` now names
`itkj-remote-viewer:`, a server test pins that, and the dialog has an "Open ITKJ Remote Viewer" button for a browser
that ignores the automatic attempt or a prompt that was dismissed. **A reverse proxy that sets its own
Content-Security-Policy must allow `itkj-remote-viewer:` in `frame-src` too.**

| Change | Where | Checked |
|---|---|---|
| The Accept prompt and connection window name the technician: "Dev Admin (IT-Kajigger)" | token `name` (server), rendezvous patch 0004, client patch 0017 | Seen on the device |
| The viewer says "The session was ended manually from IT-Kajigger." | client patch 0016 | Seen in the viewer after End session |
| Tab and window titles show the device ID, not the server and its key | client patch 0019 | Seen in the viewer |
| The viewer's installer adds no firewall rules, secure-attention policy, or file type | client patch 0018 | Upgrade over itkj.1: two firewall rules before, none after; file type command gone; link scheme kept |
| `--version`, the About page, and "Installed apps" show `1.5.3-itkj.2` | client patch 0020, `build.ps1 -Version` | `--version` and the uninstall entry on both machines |
| Module upgrade by the agent | unchanged code | The device went from itkj.1 to itkj.2 by itself within two minutes of publishing; not tried with a session running |
| Mixed versions | | An itkj.1 module and viewer work with the new rendezvous server and token (the prompt then shows the old text) |

## Release 1.5.3-itkj.3 (2026-11-28)

The first session started from a technician's own computer, in Chrome, found three more faults. All are fixed and
were checked again on the test machines.

| Fault | Cause | Fix | Checked |
|---|---|---|---|
| The browser asked to open the viewer, and then nothing opened | The installer runs elevated and started the viewer directly when it finished, so that viewer window was elevated. A link reaches an open viewer through a window message, and Windows does not deliver it from a process that is not elevated (the browser's) to one that is. Nothing reports it | Client patch 0021: the installer starts the viewer through the desktop shell, without elevation; and a viewer started with a link opens it itself when the open window is elevated | Installed from the installer's window: the viewer it starts is not elevated and a link opens in it. With a viewer started as administrator: the link opens in a window of its own |
| A session stayed "connected" after its connection was gone, and the next session stayed at "launched" although the viewer showed the desktop | A module that restarts (here: the agent upgraded it during a session) never sends the closing report, and it numbers its connections from the start again, so the stale session claimed the next session's reports | Server: the module's heartbeat lists its open connections; a session connected for 20 seconds with none of them is ended with a reason, and a connection number held by another session is released when a new session's opening report brings it | The stale session ended by itself within seconds of the fix going live |
| "Connected" appeared about 40 seconds after the viewer had the desktop | The module counts an audit report as stored only when the 2xx answer has an empty body. Ours was `{}`, so it sent every report three times, 10 and 30 seconds apart, and the sign-in report waited behind the opening one | Server: `audit/conn` and `audit/file` answer 200 with no body; a test pins it | Launched to connected in under 8 seconds, including the time to start the viewer |

Why phase 1 did not see them: its tests installed the viewer silently (which starts no window), never upgraded a
module under a session, and, before the "connected at the sign-in report" fix, did not depend on the second report.

The rendezvous image's unit tests pass (14 in `itkj.rs`). The device module and viewer still exchange upstream's
version (1.5.3) in the session handshake; that is deliberate (see `remote/client/README.md`, patch 0020).

### Open findings from the review of 2026-11-28

A review of the server, the agent, the fork patches, and the build scripts before the merge found no way to reach a
device without a valid session token. These were fixed with the merge: reports from the module no longer move a
session that is only armed; "End" also closes up a session the device reported closed; two requests for one
device at the same moment cannot both stay open; the agent refuses an unattended session when its policy is
`prompt_if_signed_in` and someone is signed in (the server judges that from a heartbeat up to a minute old); a
failed disarm is retried within a minute; refusals and replaced requests are recorded; a database error no longer
makes the server tell agents that remote access is off; and the browser is only ever handed
`itkj-remote-viewer:` links.

Fixed afterwards (2026-11-28, branch `remote-access`), most important first. "Checked" says what was tried on the
test machines; everything here also has unit tests.

| # | Finding | What was built | Checked on the test machines |
|---|---|---|---|
| 1 | The signing trust was not pinned | The server signs every publisher list with an Ed25519 list key of its own (sealed, separate from the code-signing certificate) and numbers each change. The agent pins that key from the enrollment answer at `itkj-agent install`, or, when it was enrolled before, once from the first signed list it receives. It then refuses unsigned lists, other keys, older or reused numbers, an empty list while it holds publishers, and builds not marked signed; a refusal keeps what it holds and is reported once per reason. Only `itkj-agent install` with an enrollment token replaces a pin (also the recovery after a lost list key, `POST /rmm/signing/list-key/replace`). `itkj-agent install` refuses an `http://` server without `--allow-http`. An ITKJ Remote package older than the installed one is refused unless the server says a newer one was withdrawn. Protocol section 10.1 | The test device updated itself to the new agent (checked against the pinned certificate) and adopted the key once (list 1). A held list numbered 99 made it refuse the server's list 1 and report that to the activity feed. A new self-signed certificate reached it as list 2, accepted, with the new certificate added to both stores. `install` against the `http://` server without the flag was refused with nothing changed. Not tried there: an unsigned build, an empty or foreign-key list, and the reinstall that replaces a pin (unit tests only) |
| 3 | The viewer opened any link | Client patch 0022: no IP or `host:port` peers, device IDs only, only `connect` links, and only the rendezvous server and key the viewer was built for (`build.ps1 -PinRendezvous -PinKey`) or that its first session used (`--forget-server` clears that). All refusals are final | With viewer itkj.4 on the technician machine: the first real session set the viewer's server; then links naming an IP address, `host:port`, another server with its own key, the same server with another key, and a name instead of a device ID were each refused with their message, and `file-transfer` and bare-ID links only opened the main window. `--forget-server` cleared the server, and the next real session set it again. Not built or tried: a viewer pinned at build time (`-PinRendezvous`). When only the key differs, the message names the same server twice (wording, not fixed in this build) |
| 2 | Module reports carried no credential | Each device reports to its own address, `/remote/v1/d/<device id>.<HMAC>/api/...`, given to the agent in policy; a report counts only when the HMAC checks out and its module ID is the device's. The old address answers 401. 120 reports a minute per device, 30 refusals a minute per source address, and indexes for the module-ID lookups (migration 0064) | During a connected unattended session, forged close reports to the old address, with a wrong credential, and with another device's number were all refused (401) and the session stayed connected; End then ended it. A report with the right credential but another module ID was answered and ignored. The device's real reports took the session from launched to connected in about 2 seconds |
| 4 | The prompt-mode token could be replayed | Prompt sessions get a one-session password too; the agent sets it with click approval, and the module (client patch 0023) asks the viewer for it before the user is asked. It travels inside the encrypted session, never through the rendezvous server | A prompt link with the token but without the password: the viewer got "Wrong password" and the device showed no prompt. The real link: the device showed the Accept prompt, Accept connected the session |
| 6 | License notices | `build.ps1` refuses to build the module or viewer without `-SourceUrl` and writes `LICENSE.txt` and a dated `NOTICE.txt` (upstream commit, each patch with its date, the source address) into the program folder, which the installer installs next to the program. `remote/NOTICE` | The itkj.4 module installed both files next to `ITKJ-Remote.exe` on the test device |
| 5 | Unpinned build downloads | Flutter SDKs, the engine archive, LLVM, rustup-init (now versioned), and both driver packages are checked against pinned SHA-256 values; the build stops on a mismatch. The Visual Studio bootstrapper must carry a valid Microsoft signature (see `remote/build/README.md`) | The values were taken on the build machine and match what is published now; the itkj.4 build ran with the pinned driver check. `setup-toolchain.ps1` was not run again (the machine is set up), so its pins are untested in a run |
| 9 | The installed programs were not signed, and Defender's prevalence rule blocked them (found while testing) | Client patch 0024 puts the program folder after the setup program instead of compiling it in; on publishing, the server signs every program in it, packs it again, and signs the setup file. Signing alone does not satisfy the rule "Block executable files from running unless they meet a prevalence, age, or trusted list criterion": on the test device a never-seen file signed and timestamped by the server's certificate (trusted in the machine's stores) was blocked like an unsigned one. So while a policy sets that rule to block or warn, the agent also exempts its program folder, its temporary folder, ITKJ Remote's program folder, and the setup file's unpack folder from that rule only (policy setting `asr_allow_own_programs`, on unless turned off; shown on the policy page and each device's Antivirus tab) | On the test device, with the rule on block and a never-seen probe program blocked before and after each step: the server signed 16 programs in the itkj.5 module (the two drivers kept Microsoft's signature) and 15 in the viewer, in about 12 seconds per upload; with the exemption, freshly signed module builds installed with all 18 installed programs carrying valid, timestamped signatures, sessions connected in about 2 seconds, and the agent updated itself, with nothing of the agent's or the module's blocked; without the exemption, Defender blocked the freshly signed module setup file ("Access is denied"). Found and fixed on the way: after several of a rule's exclusions are removed in a row, Defender can stop enforcing the rule until its mode changes, so the agent now renews the rule after changing its exclusions (verified: the probe stayed blocked after the removal). The viewer itkj.5, downloaded from the server and installed on the technician machine, has all 15 programs signed by the server's certificate (valid and timestamped once that certificate is trusted; a technician computer without the agent does not trust a self-signed certificate, so Windows reports an untrusted root there). Through it an unattended session connected, the link refusals of client patch 0022 all showed their messages, a prompt link without its password got "Wrong password" with no prompt on the device, and the real prompt link connected after Accept |
| 7 | Smaller items | Done: the rendezvous server takes the token before the lockout (a valid token is never locked out), refuses `http://` key addresses off the local network unless allowed, and keeps its first key until restarted (server patch 0005); hbbr gets only the public key; both containers run read-only with no capabilities, and the base images are pinned by digest; an uploaded certificate that is a certificate authority or valid for any purpose is refused; re-signing writes a new file and switches the row in one step; a malformed field in a `signing` or `remote` message costs that field, not the message; a stopping agent waits for a busy module before it disarms; a foreground run never installs the module | The new rendezvous image's unit tests pass (34 and 14) and it runs on the development server with hbbr given only the public key; sessions through it work. The rest is covered by unit tests |
| 10 | Every session could open a TCP tunnel through the device and use its terminal (found while planning [Ghost Shell](ghost-shell.md)). The token set three permissions, the agent wrote three options, and the module reads any other unset `enable-*` option as on. A tunnel goes to whatever address the viewer names, so a session to one device reached the client's whole network; the terminal runs as the signed-in user or as SYSTEM | Closed in four places, each enough on its own. The server's token spells out every permission: keyboard and mouse on, clipboard, file transfer, and audio from the policy (all three off when the policy cannot be read), everything else off. The rendezvous server (patch 0006) denies everything except those four unless a token allows it, also for a token without `perm`. The module (client patch 0028) defaults the terminal, tunnels, camera, remote printer, remote restart, recording, and blocking the user's input to `N`, and fixes `access-mode` to `custom`. The agent writes the same seven as `N`, reads each back, and configures every device again after its update (`CONFIG_FORMAT` 2). Technicians lose "restart remote device", recording, and "block user input" in the viewer; the device's Reboot action in IT-Kajigger remains | Before the fix, the test device's itkj.5 module read `enable-tunnel`, `enable-terminal`, `enable-camera`, and `enable-block-input` as unset (on). After: server, agent (352), rendezvous image (34, 14, 1), and module (5, in a host build from all 25 patches) unit tests pass. Not deployed or tried end to end yet: that needs the new server, rendezvous image, agent, and module release together |

Still open:

- **The relay needs no token** (item 7). hbbr pairs two connections by a random pair ID that only hbbs hands out, and
  checks the server key. A token check there needs hbbr to ask IT-Kajigger, or a signed pair ticket from hbbs; left
  for later.
- **A malformed `remote` section in a policy still costs the whole policy** (item 7). Reading it leniently would turn
  a bad section into "remote access off", which removes the module; keeping the last good policy is the safer of the
  two.
- **The development server's IT-Kajigger image** (`deploy/`) is not pinned by digest or hardened like the rendezvous
  image; only the remote access containers were in scope here.

8. A decision to revisit: migration `0060_remote.sql` and the default policies turn remote control on for every
   policy (unattended for servers), so enabling remote access on the server and publishing a package installs the
   module on every device.

## Security review, pass 1 (2026-12-05)

A review of IT-Kajigger's side of the contract (server, agent, UI, deployment) found three faults, now fixed:

| Fault | Fix |
|---|---|
| A technician limited to selected clients could read, read the chat of, and end another client's session by writing its ID in upper case. The access check compared the ID as text, found nothing, and left the request to the handler, which served it. Ghost workspace routes compared integer IDs the same way. | The access check compares IDs as UUIDs and numbers, and the session handlers check the session's client themselves. |
| A device's agent can report any module ID. With its own valid report address, a compromised device that claimed another device's ID could end, connect, or add chat and file entries to that device's sessions, also across clients. | Reports only ever touch sessions of the device whose report address they came to. |
| Signing an uploaded ITKJ Remote package unpacked its payload with no bound on the total or the number of files, and did not check file names, so the server would sign a package whose setup program (run as LocalSystem by the agent) writes outside its folder. | At most 1,024 files and 512 MB unpacked (4,096 and 1 GB in pass 1; lowered in pass 2, when signed programs also moved from memory to disk and are compressed at most four at a time); file names must stay inside the program folder. Such a package is refused before anything is signed. |

Each fix has unit tests and an integration test that fails on the code before it. Two smaller changes came with
them: the technician's name in the token loses characters that change the direction of text (which could make the
device's Accept prompt read as another technician's), and `remote/server/test.sh` checks the lockout the way server
patch 0005 works (a valid token is never locked out).

Still open, all low:

- The agent accepts any module ID in its answer to an arm request, also one another device reports. A launch link for
  that session then points the viewer at the other device, which refuses it: that device does not have this
  session's password.
- The one-session password is an argument of the module's own command for modules before `1.5.3-itkj.7`, and for
  one the agent did not install, so process auditing with command lines and security products that record them see
  it. From `1.5.3-itkj.7` the agent passes it on standard input (`--password-stdin`, client patch 0052; section 9.3
  of `docs/agent-protocol.md`).
- The agent writes `direct-server`, `allow-auto-update`, and `allow-remote-config-modification` as `N` but only logs a
  failure to do so; the module fixes all three in code.

The same pass reviewed both forks. The rendezvous and relay server gained server patches 0007-0014, the device
module and viewer client patches 0029-0054; `remote/server/README.md` and `remote/client/README.md` describe each.
The most important:

| Fault | Fix |
|---|---|
| Any user signed in to a managed device could open `ITKJ-Remote.exe` and get the device's private key, the password verifier, and the report credential copied into their own profile, and could change the module's settings through its local pipe. | Client 0037: only SYSTEM and administrators may change settings or read secrets; the host exits when started without arguments. |
| The device accepts its rendezvous messages over UDP from any sender, so anyone who can send it a datagram could skip the server's token check and ask for any permissions. | Client 0034, 0035, 0041: a session's permissions can only narrow what the device's own settings allow, no window or prompt appears without the session password, and every session must be encrypted end to end. The channel itself is still open (below). |
| A user in another Windows session could serve the connection window's pipe first and accept sessions, also prompted ones, for the device's user. | Client 0035, 0048: Accept counts only after the session password, and the server process talks only to a connection window in its own session. |
| The session token crossed the network to the rendezvous server in clear text, and nothing proved the viewer was talking to the real server. | Server 0013 and client 0053: the rendezvous server offers a key exchange signed with its key, and a viewer with a token requires it. **Deploy the rendezvous image before or with a viewer from this series**: otherwise every launch link fails. |
| A crafted link before the technician's first session could pin the viewer to another server; a device could overwrite the technician's clipboard when the policy denied the clipboard. | Client 0044, 0047. |
| Anyone who answered the module's heartbeat could rewrite its settings ("strategy"), and failed reports fell back to a clear-text channel. | Client 0029, 0030, 0038. |
| The rendezvous server had no per-address connection limits, believed forwarded-for headers from anyone, told anyone which device IDs were online, and fetched its token key over a TLS stack with published advisories, following redirects. | Server 0007, 0009, 0010, 0011, 0012. |

Release this series as `1.5.3-itkj.7` or later: the agent passes the session password on standard input only to
modules from that version on. It passed the acceptance test as 1.5.3-itkj.7 in the lab run of 2026-12-06 (at the
end of this document).

Pass 1 left two items open in the forks, the device's unauthenticated rendezvous channel and the relay that needs no
token. Pass 2 built both (below).

## Security review, pass 2 (2026-12-06)

The second pass attacked pass 1's fixes and looked where pass 1 did not. On IT-Kajigger's side:

| Fault | Fix |
|---|---|
| A module's opening report may carry the session reference the rendezvous server stamps. A device could name its own session that was only armed (no technician had opened the link), and its next report then marked that session connected, so the technician's launch was refused. | A reference may only name a session that was launched or later; a token, and so a real connection, exists only from launch on. |
| The agent's answer to an arm request may name any module ID, and the launch link sends the viewer to the device with that ID. | An answer naming an ID that is not the one the device last reported, but is another device's, fails the session. Several devices reporting the same ID (a cloned machine) put a warning in the activity feed. A compromised agent that also changes its inventory still gets through; the device token check (below) and the session password are what stop it there. |
| Signing an ITKJ Remote package kept every signed program in memory and compressed all of them at once, so a payload of many small programs started hundreds of compressors together. | Signed programs wait on disk and are compressed at most four at a time; the limits are now 1,024 files and 512 MB unpacked. |
| The access check matched body keys with `strings.ToLower`, while the JSON decoder also folds the long s (U+017F) and the Kelvin sign. `client_id` plus a long s reached a `client_ids` field unchecked. Only administrator routes decode that field today. | Keys are folded exactly as the decoder folds them. |
| The access check split the decoded path, the router the escaped one, so an encoded slash made the two see different segments. No route was reachable that way (IDs then fail to parse). | The access check splits where the router does. |

The design agreed by the three pass 2 sessions closes the open rendezvous channel from pass 1: **the device checks the
token.** The rendezvous server forwards every token it verified to the device, the module verifies it with IT-Kajigger's
token public key, and the agent writes that key into the module (`itkj-token-key`) while the new remote access setting
**Devices check session tokens** (`device_token_check`) is on. Deploy in this order, because a module with the key
refuses every request without a valid token:

1. The rendezvous image that forwards tokens (server pass 2).
2. A module release that checks them (client pass 2).
3. Turn on **Devices check session tokens** in IT-Kajigger.
4. Later, once every viewer in use is from client pass 2: `ITKJ_RELAY_REQUIRE_TICKET=1` on the relay (it then pairs
   only connections with a pair ticket the rendezvous server signed after checking a token) and
   `ITKJ_REQUIRE_KEY_EXCHANGE=1` on the rendezvous server (it then refuses a token sent in clear text).

Turn the setting off, and let devices take the new policy, before rolling the rendezvous server back. Roll it back
no further than server pass 1 (patches 0001-0014) while viewers from client pass 2 are in use: they refuse a server
without the key exchange (server patch 0013), so every session would fail. The whole order, for every component, is
in "Rolling back" below. The rendezvous and relay ports are published on IPv4 only; the rendezvous host should have no AAAA record unless Docker
IPv6 is set up (`remote/server/README.md`, "Ports").
`remote/server/README.md` has the same steps; protocol section 9.1 has the policy field and the option.

Looked at and left as they are:

- Every record lookup in the access check compares the ID as the column's type, and PostgreSQL accepts every spelling
  the handlers accept (`007`, `+7`); the reverse (`0x7`, `1_000`, surrounding spaces) the handlers refuse.
- Remote sessions and their chat are read only through the session routes, which check the client; the audit log, the
  activity feed, and the overview pages filter by client; nothing else returns them.
- Changing the rendezvous address and key is an administrator's action and is audited. It points every device and
  every viewer at another server; technicians confirm a new rendezvous server in the viewer once, and with the device
  token check on, that server cannot make tokens of its own. An administrator can already run scripts on every device.
- The remote section of a policy is set only by technicians with every client (`automation.edit`); devices cannot
  override it.
- **The installer's firewall rule is gone (agent 0.1.21).** The module's installer added an inbound allow rule for
  `ITKJ-Remote.exe` on every network profile, so anything on a network the device joined (public Wi-Fi) reached its
  direct-connection listener. The agent now passes `FIREWALLRULES=0` to the module's installer and removes the
  `ITKJ-Remote Service` rules an earlier install added for the module's program. In the lab run, direct sessions (a
  TCP punch the device makes outward) connected without the inbound rule, and relay sessions never needed it.
- **Copies of device secrets in user profiles.** A module from 1.5.3-itkj.6 or earlier whose main window ever ran left
  the device key, the password verifier, and the report address in that user's `%APPDATA%\ITKJ-Remote\config`. Only
  lab devices ran those builds; their copies were deleted before the lab run of 2026-12-06.
- `--password-stdin` is chosen from the version the agent installed. A module of unknown version gets `--password`; an
  older binary given `--password-stdin` (a mislabeled package) times out and is stopped, and the arm fails without the
  password reaching any log or error text.

In the forks, pass 2 added server patches 0015-0023 and client patches 0055-0076 (each described in
`remote/server/README.md` and `remote/client/README.md`). The most important:

| Fault | Fix |
|---|---|
| A compromised device, or any user signed in to it, could read the technician's clipboard: the viewer answered the device's clipboard requests for any format, text included, in every session, whatever the policy said. | Client 0059, 0060, 0076: the viewer answers only for the file formats it offered, only while file transfer is allowed, and sends its own clipboard only when the token allows it; the connection window, which runs as the device's user, can no longer push messages into the session. |
| The rendezvous server signed any registered device key, and a 32-byte signed device key could pass as the server's key exchange offer. Someone who ground a suitable key (about 2^41 tries) and registered it could pose as the rendezvous server to a viewer on the path and read its session token. | Server 0015 signs only 32-byte device keys, so a signed device key is never 32 bytes; client 0058 accepts only an offer with signed parameters. |
| A device could make the viewer delete files on the technician's computer by answering a local folder delete with its own file list. | Client 0064. |
| A device could open the viewer's own password and login dialogs, and send print jobs. | Client 0069, 0070. |
| The device accepted its rendezvous messages from any sender. | Client 0055 and server 0018 (the device checks the token, above); client 0057: the rendezvous socket listens only to the rendezvous server's address. |
| Anyone could use the relay with the public server key, and someone who learned a pair ID could take the viewer's place. | Server 0019 and client 0056: pair tickets, enforced with `ITKJ_RELAY_REQUIRE_TICKET=1`. |
| Pass 1's restriction of the device's local pipe allowed everything it did not list; device answers reached any waiting viewer; a neighbor behind the same NAT could move a live device's registration; the registration tables grew without bound. | Client 0061 (deny by default); server 0017, 0020, 0021, 0022. |

Still open after pass 2, all low or needing a client change: the token crosses the rendezvous-to-device leg in clear
UDP (closing it needs device registration over TCP inside the key exchange); a user in another Windows session can
block sessions by taking the connection window's pipe name first (a denial of service; pass 1 stopped the takeover);
downloads from a device carry no Mark of the Web; the lockout of a source address never decays (upstream).

## Lab run of review passes 1 and 2 (2026-12-06)

Release 1.5.3-itkj.7 (client patches 0001-0076), server patches 0001-0023, and agent 0.1.20 were deployed in the
order above on the development lab, with **Devices check session tokens** on and both strict switches
(`ITKJ_RELAY_REQUIRE_TICKET=1`, `ITKJ_REQUIRE_KEY_EXCHANGE=1`) on. Every step of the acceptance test passed, and so
did chat both ways, file transfer both ways, and the clipboard on and off by policy. Every attack the two passes asked
to try live failed as it should, each beside a positive control that showed the test could see a success:

- Crafted rendezvous datagrams from anywhere but the rendezvous server are ignored; from the server's own address,
  one without a token or with an expired token is dropped by the device's token check.
- A rendezvous server that does not forward tokens fails every session while the device setting is on, and works again
  once it is off.
- A token sent in clear text, and a relay leg without a pair ticket, are refused under the strict switches; both relay
  paths pair with tickets.
- A link naming another rendezvous server is refused; a junk server key from a link is never pinned.

The run removed the installer's firewall rule (agent 0.1.21, above). It found these, all left for review pass 3:

- **Two relay sessions under lockdown failed in a row** and five later ones passed. The device answered the punch
  request but the viewer never got the answer that sends it to the relay, so it gave up with no explanation. Cause
  not found.
- **A launch link is lost while the viewer still shows that device's last tab** (for example the "ended manually"
  dialog): the running viewer only brings the old tab forward, and the one-time link is spent.
- The device's connection window asks the module for something it is refused about once a second for the whole
  session, which fills the module's log.
- A junk server key is reported as an outdated server, and a session the device drops for its token shows only
  "Please try later".

## Security review, pass 3 (2026-12-06): IT-Kajigger's side

| Fault | Fix |
|---|---|
| A module could not be rolled back through IT-Kajigger. Nothing ever marked a build inactive, so the "withdrawn" rule behind `allow_downgrade` never applied: after the newest module build was deleted, every device that had it refused the older one. The agent stopped at that refusal before writing the module's settings, so those devices also kept the session token key after **Devices check session tokens** was turned off, and would have refused every session once the rendezvous server was rolled back. | Deleting the module build in use while another remains withdraws it: the file goes, the entry stays inactive, and devices are told they may go back. `allow_downgrade` is also set when an older build is uploaded after a newer one. Agent 0.1.22 keeps applying the module's settings when it refuses a package. |
| Nothing showed whether devices had taken a change of the remote access settings, which every rollback below server pass 2 has to wait for. | The settings page counts the devices that have not confirmed the current settings (online and offline), and refreshes every 5 seconds while online ones remain. Agent 0.1.23 confirms a change as soon as it has written it into the module; older agents confirm only with their next regular inventory (hourly by default) or when they reconnect (found in the lab run). |
| A session the device drops for its token stayed "launched" with only "Please try later" in the viewer (lab finding 5). | After 30 seconds without any connection reaching the device, the Remote control dialog, the Remote sessions list, and the device's sessions card say the device has not answered and list the likely reasons (`no_answer` in the API). |
| The viewer's help still described a one-time install with its own page; since client patch 0077 the download installs itself. | The help says to run the download, approve the administrator prompt, and choose Try again. |
| `remote/server/test-strict.sh` needed the token key's private half, which IT-Kajigger never hands out. | `--kajigger URL DEVICE` takes the token from a real session started through the API and runs the checks against that device. |

Looked at and left as they are:

- **The agent's removal of the installer's firewall rules (0.1.21).** The rule name is a constant, the program path
  comes from the machine's Program Files folder, both reach PowerShell as environment variables (never as script
  text), only rules in the local store whose program is exactly the module's are removed, and Group Policy rules stay.
  It also removes the installer's outbound rule: on a device whose firewall blocks outbound connections by default,
  ITKJ Remote then needs an allow rule from the administrator.
- **The arm answer's module ID** (pass 2, K8): a compromised agent that also reports another device's ID in its
  inventory can still send the technician's viewer there. With the device token check on, that token reaches only the
  device with that ID, which then asks for a session password that only the compromised device was given. A device
  field in the token would close it; not built.
- **Session tokens are not revoked when a session ends.** A token stays valid for its life (the session time limit
  until 2026-12-15, 12 hours since); ending a session disarms the device and clears its password, which is what stops
  a token from being used again.
- **The token key cannot be rotated** from IT-Kajigger, and hbbs keeps the first key it obtained until it restarts.
  A leaked key lets someone make tokens, which still need a session password. A key changed by hand in the database
  needs an hbbs restart right after it: until then hbbs refuses the new key, every new token fails as a bad signature,
  and each failure counts toward the lockout of the technician's address.
- Changing a remote access setting other than the time limit configures ITKJ Remote on every device again. A session
  that is armed or waiting for the viewer at that moment stops working and has to be started again (it now shows the
  "has not answered" hint). Whether a connected session survives the reconfiguration was not tested.

## Security review, pass 3 (2026-12-06): the forks

Pass 3 added server patches 0024-0026 and client patches 0081-0099 (each described in `remote/server/README.md` and
`remote/client/README.md`). They were released as 1.5.3-itkj.8 and deployed in the lab run below. The most
important:

| Fault | Fix |
|---|---|
| A device could open the viewer's own password and two-factor code fields at any time by answering the login with "Wrong Password" or "2FA Required", and receive what the technician typed. A technician asked for "the 2FA code" by their own viewer may well type their IT-Kajigger code. | Client 0093: those answers end the attempt with a plain message. The session password always comes from the link. |
| The lab's intermittent relay failure: a viewer repeats its punch request, but hbbs let only the first device answer reach it. If that one answer was lost, the answers to the repeats were dropped without a log line and the session failed with no trace. | Server 0024: every repeat can be answered, and hbbs logs where each device answer went. Client 0096 and 0098 log what the viewer sees, so the next failure shows which leg lost the answer. |
| A link from any web page, or a second IT-Kajigger link, replaced the token a live session's reconnects sent (pass 2's latch never reached the requests). A second link for a device whose tab was open was lost. | Client 0086: a session always sends the token it started with. Client 0087: a second link for an open device asks before replacing that session. Client 0100 (from the lab run) keeps the viewer open when that session was its only tab. |
| A relay go-ahead that named no device reached any waiting viewer, which followed the relay and pair ID in it. | Server 0025. |
| Nothing bounded how many requests hbbs forwarded to one device; a leaked token kept a device busy until it expired. | Server 0026: `ITKJ_MAX_FORWARDS_PER_DEVICE` (30 a minute). |
| The viewer's first-start install (client 0077) copied the whole folder it ran from into Program Files, all of Downloads for the bare program. Switches the minimal viewer hid (UDP and IPv6 punch, WebRTC, the TLS fallback) still went by stored values. | Client 0082: installs only from its setup's own unpack folder. Client 0088: those switches are fixed off. |
| The viewer's clipboard offer outlived the file list it was for, so after copying files and then text the device could still read it. | Client 0095, with the message-path test for a modified device asking for text (format 13). |
| Smaller gaps: the first server pinned when another server proved the key; the whiteboard pipe unchecked; `--install` anywhere on the host's command line opened a window; the connection window's file clipboard ignored the session; a clock before 1970 accepted every token. | Client 0094, 0089, 0090, 0091, 0092. |
| Lab findings 4-7: the connection window's refused request once a second, a wrong server key reported as an outdated server, camera, terminal, and tunnel buttons no device allows, the viewer's online queries. | Client 0081, 0083, 0084, 0085. Downloads from a device now carry the Mark of the Web (0097). |

Still open after pass 3:

- **Device registration and the device's leg are UDP.** The session token crosses from hbbs to the device in clear
  text and can be replayed for its life; any host on the device's LAN (not only one on the path) can forge
  registration answers and make the device pick a new ID; a flood of made-up IDs holds off new devices. The fix is
  registration over the encrypted TCP channel. The server and client sessions agreed on a design; it needs hbbs and
  the module together and is not built.
- A user in another Windows session can block sessions into theirs by taking the connection window's pipe name first
  (a denial of service, multi-session machines only; design written, not built).
- The host installer sets `SoftwareSASGeneration=1` for good; dropping it needs a Ctrl+Alt+Del test on a device.
- Accepted: upstream's login proof (only the real device receives it, and it guards a one-session password), and
  1-byte frames that pass decryption unauthenticated in `libs/hbb_common` (every reader ignores them).

## Lab run of review pass 3 (2026-12-06 and 2026-12-07)

Release 1.5.3-itkj.8 (client patches 0001-0099), server patches 0001-0026 with the forward cap at 30, IT-Kajigger
`76aa40b`, and agent 0.1.22 were deployed in the upgrade order, with **Devices check session tokens** and both strict
switches on. The run's fixes then went out as agent 0.1.23 and release 1.5.3-itkj.9 (client patches 0001-0100); the
lab device took the new module by itself in 12 seconds.

Everything tried passed, each attack beside a positive control:

- The acceptance test again, with the rows added above: chat, file transfer, copying files, and the clipboard on and
  off by policy, all both ways, the Mark of the Web on downloads, and 12 sessions in a row under lockdown.
- The intermittent relay failure under lockdown from the first lab run did not come back: 12 of 12 sessions
  connected through the relay, each 4.5 to 4.7 seconds after arming, and hbbs passed every relay answer to its viewer
  (server 0024).
- The forward cap: 30 requests reached the device, the 31st was refused with "too many connection requests for this
  device", and one a minute later went through. The viewer shows that text while the cap is used up, and requests
  without a valid token never count toward it, so a flood of them blocked no one.
- Module rollback through IT-Kajigger (rolling back, step 4), and agent 0.1.22 refusing an older module while still
  removing the token key.
- The "has not answered" hint, through the API; the pages were not looked at.
- Client 0077 (Windows' prompt declined, and the same version already installed), 0081, 0082, 0084, 0087, 0095, and
  0097 with the real viewer.
- `test-strict.sh --kajigger` against the real device, and the crafted-datagram and impostor checks of passes 1 and 2.

It fixed three faults, each checked in the lab:

- `test-strict.sh --kajigger` asked the device for the relay by its Compose name, and a device ignores a relay its
  server did not offer. It now asks for the address hbbs gives devices (`53373ae`).
- An online device stayed "still to confirm" a settings change until its next hourly inventory, so rolling back
  step 2 could wait an hour. Agent 0.1.23 confirms within seconds (`33d65ae`).
- "Open the new session" (client 0087) quit the viewer when the replaced session was its only tab, and the new
  session never opened. Client patch 0100 keeps the viewer open; it passed again with the published itkj.9 viewer.

Found and not fixed:

- Files pasted from the device's clipboard carry no Mark of the Web; 0097 covers file transfer only. Fixed afterwards
  in client 0101 (release itkj.10, below).
- File transfer stops working after the session time limit. Fixed afterwards: **Transfer files** on a connected
  session arms the device again for it (see "Known limits of this release").
- The token of a session ended moments earlier, with a newer session's password, still reaches the device until the
  token expires. IT-Kajigger closes that connection within seconds because it reports the ended session. This is the
  token reuse accepted above: it gives nothing the newer link did not, but for those seconds the connection is filed
  under the wrong session.
- A download name the viewer refuses (0097) is left out without a word: the file is not listed, and a folder download
  says "Finished, 0/0 files". Fixed afterwards: client 0102 names each file left out and why (release itkj.10).
- **Whoever holds a valid session token can keep technicians away from that device until the token expires.** The
  forward cap is one allowance per device, shared by all viewers, so one token holder who keeps sending uses it up,
  and every other technician's new session to that device is refused for up to the session time limit; a new token
  does not help. In the lab, 40 seconds of requests with one token did exactly that. A token holder is someone who
  started a session from IT-Kajigger, or who read a token on the device's clear-text leg (above). An allowance per
  token inside the per-device one would stop it. Low severity. Fixed afterwards: server 0027 gives each session at
  most half of the device's allowance.

Not tested: the first-start install with an administrator's approval (the technician machine's user is a standard
user, so Windows asks for an administrator's password; the decline path passed with itkj.9), and the "has not
answered" hint and the count of devices still to confirm on the web pages (both checked through the API).

## Fixes for the lab run's findings (2026-12-07)

Four of the lab run's findings were fixed and deployed to the development lab on 2026-12-07, without a lab run:

- **One token holder can no longer keep other technicians away.** Server patch 0027 gives each session at most half
  of a device's forward allowance (15 of the default 30 a minute). The rendezvous image from server patches 0001-0027
  passed its 97 unit tests; after the swap, hbbs logs "15 of them with one session's token" at start, and the lab
  device registered again at once.
- **Release 1.5.3-itkj.10** (client patches 0001-0104) was published as module and viewer; the lab device took the
  new module by itself within a minute.
  - 0101: files pasted from the device carry the Mark of the Web. The viewer marks a file only when it can prove the
    paste wrote it, so a device cannot get the technician's own files marked.
  - 0102: the viewer names each file a download leaves out, and says why.
  - 0103 and 0104: file transfer for a connected session, opened from IT-Kajigger.
- **Transfer files on a connected session** (IT-Kajigger, `POST /rmm/remote/sessions/{id}/transfer`): the device is
  armed again for the same session, and the viewer opens file transfer beside the session.

An independent read-only review checked 0101-0104 three times. Its first two rounds found that 0101 could let a
device get the technician's own files marked, flood the viewer's clipboard thread, or make two paste lists share one
record; each was fixed, and the last check found nothing above low.

Not tested with a real device and viewer: Transfer files, the paste marking, the messages for files left out, and the
per-session share. The acceptance row for Transfer files stays "Not run yet".

## Reconnecting after a sign-out, and device names in titles (2026-12-15)

When the device's user signed out or switched users during a session, the viewer lost the session for good: ITKJ
Remote starts again in the new Windows session, which drops the connection, and by then the device had removed the
session's password (two minutes after the launch) and the launch token had expired. A new session started right away
often failed too, apparently because the old session's tab was still open in the viewer, which asks before replacing
it. And a session's tab and window were titled with the device's nine-digit ID.

- **The device stays open to a connected session.** IT-Kajigger arms the device again for the session, with the
  session's own password, as soon as it connects and every 40 minutes after (an hour at a time). Launch tokens last
  12 hours, the longest a session may stay connected. When the connection drops, the session shows Reconnecting for
  3 minutes and is Connected again once the viewer gets back in; after that the device is disarmed and the password
  forgotten. Ending the session in IT-Kajigger disarms the device at once, as before.
- **The viewer keeps trying** (client patch 0106): after a connection error ends a session that had been connected,
  viewer 1.5.3-itkj.11 tries again for about 3 minutes, at most 30 seconds apart, instead of giving up after 30
  seconds or at once. Refusals stay final.
- **Device names in titles** (client patch 0105): launch links carry the device's name, and the viewer shows it on the
  tab and the window instead of the ID.

What this costs: a launch link (password and token) now opens the device for as long as the session is connected or
reconnecting, not only for its first two minutes, so whoever copies a link from the technician's computer during a
session can open a second connection to it. The token alone still needs the password, which only the link carries,
and the rendezvous server limits the requests one token can make the device answer (server patch 0027) for its life,
now 12 hours instead of the session time limit.

Checked: the server's reconnect flow against a database (connect, the connection lost, reconnect, the window closing,
the periodic re-arm, a newer session of the device, End while reconnecting), the links' name parameter, and the web
build. The two client patches apply to the pinned upstream with the other 104, and the module and viewer built in
CI with all 106; the viewer's new retry rule passes its unit test. None of it has been tried with a real device and
viewer yet: see the acceptance test rows added on this date.

## Guest access (2026-12-17)

Someone outside the company, such as a software vendor's support or a trainer, can see or control one device for a
while, without an account: a technician makes a link, the guest opens it, downloads ITKJ Remote Viewer from its page,
and starts a session. The plan, with the reasoning and the later stages, is `docs/plans/guest-remote-access.md`; the
API is "Guest links" in `docs/api/rmm.md`.

### Setting it up

1. **Administration › Remote access › Guest access**: turn it on. It needs **Devices check session tokens**, because a
   guest's token is what limits them to one device and one session. Guest access is off until an administrator turns
   it on.
2. **Guest page address**: where links point. Empty means the server's address. Guests need an https address they
   can reach from the internet; a reverse proxy can publish `/guest/` alone, since the page, its files, and its API
   all live under it. The card lists what would stop guests outside the network: an http address, a private host
   name, a rendezvous address guests cannot reach, a viewer signed with the server's own certificate.
3. **The rendezvous and relay servers** must be reachable from the guest's network (TCP 21115-21117, UDP 21116) under
   the rendezvous address devices are given.
4. **Longest a link may last**: 7 days unless you change it (1 to 30).
5. Technicians need the permission **Invite guests to remote control**. Every role that had Remote control got it
   when the server was updated; take it away where guests should not be invited.
6. Each policy can turn **Guest links** off for its devices (Policies › Remote access). It is on by default.

### Making a link

**Invite a guest** in a device's menu asks for the guest's name, organization, and email, the reason (in the audit
log), a message for the guest, and:

- **When the guest connects**: the person at the computer accepts each session, or the guest connects without asking
  where the device's policy allows that. A link never allows more than the policy: under a policy that asks, every
  guest session asks; under one that asks only while someone is signed in, an "unattended" link still asks while
  someone is.
- **What the guest can do**: see and control, or see only; clipboard, file transfer, and audio where the policy allows
  them (off unless chosen).
- **How long a session lasts**: 3 hours unless you pick otherwise (30 minutes to 12 hours). The guest's page warns 15
  minutes before the end.
- **How long the link works**: 1 day unless you pick otherwise, up to the server's longest.
- **One session only**: on by default for links that connect without asking.

The link is shown once, with Copy, and can be emailed to the guest right away. Only a hash of its secret is kept, so
nobody can read it again: if it gets lost, withdraw it and make another. The secret is after the `#`, which browsers
never send to a server.

### While a guest is connected

- The device's page shows who is connected and until when, the session list marks the session as a guest's, and
  **Guest links** (under Remote sessions) lists every link with its state and session. End the session, or withdraw
  or extend the link, from either.
- The link's maker gets an email when the guest connects, and the alert channels are told unless an administrator
  turned that off.
- The session ends by itself at its time limit, and when the link is withdrawn or expires, guest access is turned off,
  the policy stops allowing guest links, or the device is isolated.
- A guest never replaces another session: while a technician is connected (or reconnecting), the guest is asked to try
  later. A second viewer that connects with the guest's launch link from another address is closed.
- The audit log has every link made, withdrawn, extended, or emailed, and every guest session under the guest's name,
  with the address it came from. The device's activity shows when the link's page was first opened from each address.

### Lab test

Planned against a development server (plain http on a private network, with `KAJIGGER_ALLOW_HTTP_GUEST=1` for the
test only), a Windows 11 device with ITKJ Remote, a freshly installed Windows 11 machine as the guest's computer, and a
second machine with the viewer as someone else holding the guest's launch link.

| Step | Expected | Result |
|---|---|---|
| Turn guest access on with "Devices check session tokens" on | The Guest access card warns about the http address and the private addresses | Not run yet |
| Make a link that asks; open it on the guest's computer | The guest page shows the invitation; its responses carry the guest Content-Security-Policy, `no-store`, and `no-referrer`; the device's activity shows the page opened from the guest's address | Not run yet |
| Download the viewer from the guest page and install it | The file's SHA-256 matches the published viewer; it installs with administrator rights | Not run yet |
| Start session while the device's user is signed in | The device's Accept prompt names "Guest: Pat Smith, Acme Payroll"; after Accept the guest's viewer shows the desktop; the session shows Connected with the guest's address; the link counts one session; the device page shows the guest banner | Not run yet |
| A view-only link, clipboard off | The mouse and keyboard do nothing on the device; copied text does not cross | Not run yet |
| An unattended link, on a device whose policy connects unattended | The viewer connects without a prompt; the link reads Used after the session connects, and a second Start is refused | Not run yet |
| Open the same launch link on a second machine while the guest is connected | The second connection is closed within seconds; the guest's stays; the session keeps the guest's address and name | Not run yet |
| End the guest session from the device page | The guest's viewer is disconnected within seconds; the guest page shows the session ended | Not run yet |
| Withdraw the link during a session | The session ends within seconds; the guest page reads "This link was withdrawn"; Start is refused | Not run yet |
| Turn the policy's Guest links off during a session | The session ends within a minute; the guest page reads paused | Not run yet |
| Start a guest session while a technician is connected | Refused: someone is already working on this computer; the technician's session is untouched | Not run yet |
| Sign the device's user out during a guest session, then back in | The session shows Reconnecting, then Connected, as for technicians | Not run yet |
| Let a 15-minute session run out | The guest page warns from the start (banner, countdown, tab title); at the end the viewer is disconnected, the session reads "The guest session reached its time limit.", and the same launch link no longer connects | Not run yet |
| Turn guest access off during a session | Every guest session ends; links read paused | Not run yet |
| Ten unknown links from one address | That address is refused for 30 minutes; the guest's computer is not | Not run yet |

### Limits of this release

- The guest installs today's viewer (1.5.3-itkj.11), which needs administrator rights on their computer. A per-user
  install, and the warning and end time inside the viewer and on the device, are stage 2 of the plan.
- The device's Accept prompt and connection window show the guest's name ("Guest: Pat Smith, Acme Payroll"), from the
  session token, but no Guest badge yet (stage 2).
- The guest page's rate limits are kept in memory per server process.
- Not tried with a real device and a guest's viewer yet.

## Remote support (2026-12-17)

Someone whose computer IT-Kajigger does not manage, such as a client's home PC, can get help without an agent, an
account, or an install: a technician makes a code, the person downloads ITKJ Remote Support from the support page,
runs it, and enters their name and the code. Their request shows under **Waiting for support** on Remote sessions, and
a technician connects; the person accepts on their screen. The plan, with the reasoning and the stages, is
`docs/plans/remote-support-code.md`; the API is "Remote support" in `docs/api/rmm.md`.

ITKJ Remote Support is a third flavor of the ITKJ Remote client (client patch 0107, from release 1.5.3-itkj.12):
portable, it runs as the signed-in user, installs nothing, and takes a new ID and key pair each run that it deletes on
exit. Until a build of it is published on the server, the support page says the app is not available yet.

The app learns its server only from `support.json` inside its own signed file. Each server writes its support address
there before it signs the app, and signs it again when the address changes, so a copy of a company's signed setup
file can only ever connect people to that company. That is also why the server always signs it itself: a server that
accepts only builds its operator signs cannot offer remote support. The signature covers the setup file, not the
folder it unpacks: someone who unpacks it can change `support.json` (or a library the program loads) and hand out the
folder, and the program in it still shows the company's signature. Tell people to download the setup from the support
page and never to run a program someone sent them in a folder or archive (code review of 2026-12-18, C-21).

### The app

- **Start**: the company's name, "Your name", "Code from your technician", and **Start**, with a warning to enter
  only a code from that company. Wrong or used codes get the server's reason under the fields.
- **Waiting**: "Waiting for <technician>", and how the request shows in IT-Kajigger ("They see you as Pat Smith on
  REC-PC"). **Cancel** ends the request and gives the code back.
- **Accept**: the connection window ITKJ Remote already has, with "<technician> at <company>", the permissions, and
  Accept or Decline. The viewer must present the request's one-session password before the person is asked at all.
- **Connected**: when the session ends at the latest, and **End session**. The connection window has the chat and the permission switches.
- **Over**: the reason, then **Close** or **Enter a code again**. Closing the window while connected asks first.

It refuses every connection whose session token does not verify, and has no command line except its connection
window's. It cannot elevate: User Account Control prompts and windows that run as administrator stay out of the
technician's reach. Closing its window ends the request and deletes its settings,
ID, keys, and logs (`%APPDATA%\ITKJ-Remote-Support`); the unpacked program stays in
`%LOCALAPPDATA%\itkj-remote-support`, as any download would, and is replaced by the next download.

### Setting it up

1. **Administration › Remote access › Remote support**: turn it on. It needs **Devices check session tokens**, because
   the session's token is what limits a technician to the computer that entered the code. It is off until an
   administrator turns it on, and turning it off ends every code and support session at once.
2. **Support page address**: where people download the app, and the address the app talks to. Empty means the guest
   page address, else the server's. People need an https address they can reach from the internet; a reverse proxy
   can publish `/support/` alone. The card lists what would stop people outside the network.
3. **The rendezvous and relay servers** must be reachable from the person's network (TCP 21115-21117, UDP 21116).
4. **Codes**: a new code works for 24 hours unless you change it, and for at most 3 days (settable from 1 to 7).
   A request waits 30 minutes for a technician; a session lasts at most 4 hours. Clipboard and file transfer are on,
   audio off.
5. Technicians need the permission **Give remote support with a code**. Every role that had Remote control got it
   when the server was updated.

### Codes

- **Support code** on Remote sessions, or **Remote support code** on a ticket, makes one. It asks who it is for, an
  optional email to send it to, a note, and how long it works: 1 hour, 4 hours, 24 hours, or 3 days.
- A code that works for an hour or less has **6 digits**, easy to read out on the phone; a longer one has **9 digits**,
  because a code that waits in an inbox for a day is easier to guess with 6. At most 5 short codes per technician and
  30 per server can be waiting at once.
- The code is shown once. Only an HMAC of it is stored, so nobody can read it again; cancel a lost code and make
  another.
- A request nobody connected to (the person closed the app, it stopped answering, or nobody connected in time) gives
  the code back: it works again until it expires. Once a technician has connected, the code is used up.
- Someone entering a used code is told so, and the request is flagged ("entered again from ...") in case they entered
  it first. A name that does not match the one the code was made for is flagged too.

### Guessing codes

Five wrong codes from one address in 15 minutes block it from entering codes for an hour; an app already serving
someone behind that address goes on. Once 30 wrong codes from all addresses came within a minute, everyone waits a
minute before a code is tried. More than 10 wrong codes in an hour from at least 3 addresses pause six-digit codes for
an hour: they are refused, new codes get nine digits, and the alert channels are told. When only one or two addresses
sent them, those addresses are blocked instead, so one address cannot keep six-digit codes paused. An IPv6 address
counts as its /64 network. The limits are kept in memory per server process.

### Connecting

- **Connect** on a waiting request starts the session and opens ITKJ Remote Viewer; **View only** keeps the keyboard
  and mouse off. Any technician with the permission and access to the request's client can connect, one at a time.
- The person always accepts: the app has no unattended mode.
- The code's maker gets an email when someone is waiting, and the alert channels are told if the setting is on.
- Either side's **End** ends the request. When a request on a ticket ends after someone connected, the ticket gets a
  system note with who connected to which computer, when, and for how long.
- Support sessions show in the session list with the person and their computer in place of a device; filter them with
  **Remote support only**. The audit log has every code made, emailed, canceled, entered, and every session, under
  the technician's name or "Support: <person>".

### Lab test

Planned for stage 2, against a development server with the new image (plain http on a private network, with
`KAJIGGER_ALLOW_HTTP_GUEST=1` for the test only), a freshly installed Windows 11 machine without the agent as the
person's computer (signed in as a standard user), the technician's machine with ITKJ Remote Viewer, and a third
machine as someone else who has the code.

| Step | Expected | Result |
|---|---|---|
| Turn remote support on; open the settings card | The card warns about the http address and the private addresses; the package shows the version and its sealed address | Not run yet |
| Open the support page on the person's computer; download the app | The page carries the support Content-Security-Policy and `no-store`; the file's SHA-256 matches the page; its signature and the program inside it are this server's; `support.json` in it names the support address | Not run yet |
| Run it as a standard user | No elevation prompt; nothing is installed; the window shows the company and asks for a name and a code | Not run yet |
| Make a 24-hour code with a ticket; enter it with a name | Nine digits; the app waits; the request shows under Waiting for support with the computer, Windows version, and address; the sidebar count goes up; the maker gets an email | Not run yet |
| Connect | The viewer opens; the app shows the Accept prompt with the technician's name; after Accept the session shows Connected and the request Connected | Not run yet |
| Control, chat, file transfer, clipboard; then View only; then clipboard and file transfer off in the settings | Each works or is refused as set | Not run yet |
| End from the technician's side; then a new code and End from the app | Each closes the viewer within seconds; the app shows the reason; the ticket gets a system note | Not run yet |
| Close the app while connected | The session ends; the request ends | Not run yet |
| Pull the person's network for a minute while connected | The viewer reconnects within 3 minutes, as for devices | Not run yet |
| A session limit of 60 minutes, and a session left running | The viewer is disconnected at the limit; the request reads "reached its time limit" | Not run yet |
| Close the app before anyone connects; enter the code again | The code works again; a new request waits | Not run yet |
| Enter the used code on the third machine | Refused as used; the request is flagged "entered again from" that address | Not run yet |
| A wrong code five times from one machine, then the right one | Refused for an hour from that address only | Not run yet |
| More than 10 wrong codes from several addresses | Six-digit codes are refused; a new short code has nine digits; the alert channels are told once | Not run yet |
| Change the support page address | The package is signed again with the new address; the page offers it only then | Not run yet |
| After the app closes | No process, no `%APPDATA%\ITKJ-Remote-Support`, no registry key, no firewall rule left on the person's computer; only the unpacked program in `%LOCALAPPDATA%\itkj-remote-support` | Not run yet |
| Start the app a second time while it is open; start the unpacked program with `--option`, `--config`, or `--elevate` | "Already open"; the others exit without doing anything | Not run yet |
| From the viewer, ask to elevate during a session | Refused: "Elevation is not available in this build"; no User Account Control prompt on the person's computer | Not run yet |

### Limits of this release

- Not tried end to end yet. The server side is covered by an integration test with a scripted app; the app (client
  patch 0107, release 1.5.3-itkj.12) builds and passes its unit tests, and the server seals and signs a real build of
  it, but it has not run against a server. The lab test above comes first.
- No administrator access: the technician cannot answer User Account Control prompts or work in windows that run as
  administrator. That is stage 3 of the plan, with its own security review.

## Code review of 2026-12-18: server fixes

The review's file is `C-remote.md` (findings C-01 to C-22) in the review folder. What the server does now:

| Finding | What changed |
|---|---|
| C-01, C-03: a session remembered at most 32 connections, and only those were closed when it ended; a guest session's list of second viewers to close filled up the same way | The heartbeat answer names every connection the module lists that has belonged to no live session for 60 seconds, for as long as the module lists it: a connection no report tied to a session, one left over after a session ended, one a full list left out. A connection of a live session is never named, even if an earlier session had the same number. A session that already has 32 connections closes the next one rather than leaving it out. A closed second viewer's number leaves the session's list once the module no longer lists it, so the list holds only connections that are still open. |
| C-02: the heartbeat shared one limit of 120 reports a minute with every other report, and a session's connections were named for only a minute after it ended | Heartbeats (40 a minute), connection reports (120), and file transfer and chat reports (120) each have their own count per device, so a flood of one kind cannot crowd out another. A connection that outlives the first minute is named under the rule above. A support request's heartbeats are answered for an hour after it ends. |
| A2-16 (technician API review): support sessions were visible, and could be ended, through the remote session routes without the remote support permission | A support session's routes under `/rmm/remote/sessions` need **Give remote support with a code** too, and the session list leaves support sessions out for technicians without it. |
| C-04: nine-digit codes had no limit across addresses, and each IPv6 address had an allowance of its own | Once 30 wrong codes from all addresses came within a minute, every redeem waits, whatever the code's length, and an IPv6 address counts as its /64. That bounds guessing at 43,200 codes a day however many addresses an attacker has: with ten nine-digit codes out, about one chance in 2,300 a day. Twelve-digit codes for long-lived codes would bring that to about one in two million, but ITKJ Remote Support itkj.12 takes only 6 or 9 digits. |
| C-05: a blocked or busy address cut off live support requests behind it | A call with a live request's secret is limited per request (60 a minute), not per address, and the block for wrong codes applies to entering a code only. |
| C-06: ITKJ Remote Support could register under any remote ID, a managed device's included | `ready` refuses an ID that a managed device reports or that another live request uses (409 `id_taken`). The app picks ten random digits, which no module ID has. |
| C-07: one address could keep six-digit codes paused | The pause needs wrong codes from at least 3 addresses; one or two addresses that send more than 10 in an hour are blocked instead. |

What administrators notice: a technician session still connected when the server closes it at 12 hours is now
disconnected on the device as well, a minute later; before, the record ended but the connection could stay.

The device-side fixes the review suggests (closing a connection when its token expires, ITKJ Remote Support closing
every connection when it stops serving) belong to the ITKJ Remote client; the next section covers them.

## Code review of 2026-12-18: the forks

The code review of 2026-12-18 found sessions that did not end where IT-Kajigger expected and a set of smaller gaps in
both forks. Client patches 0108-0120 and server patches 0029-0033 fix them; the IT-Kajigger server's own part (each
heartbeat answer naming every connection that belongs to no live session) is in the section above. All of it works with
an IT-Kajigger server at 0.1.23, and with older modules and viewers. Written without a build of the client (the
toolchain is not on the computer it was written on): CI builds it before a release, and the lab checks below are not
run yet.

What changes for people:

- **Sessions end on the device too.** Every connection a session token admitted closes when the token expires (60
  seconds of clock allowance), whatever IT-Kajigger can reach: a guest session or a support request at its end time,
  a technician's session after 12 hours, IT-Kajigger's own limit for a connected session. The viewer says "the
  session's time is up" and does not retry (client 0109). ITKJ Remote Support closes every connection, file transfer
  included, when its request ends, and ends the request itself at its end time or when IT-Kajigger has not answered
  for 90 seconds (0108, 0110).
- **Viewer links must be complete.** A link without a token, or one whose key is not a 32-byte key, is refused, and
  the viewer has no password field of its own: a session without a password ends instead of asking for one (0113,
  0114). IT-Kajigger's links always carry all three. A link for a device that already has a tab asks "keep or
  replace" however its ID is spelled (0115), and a link is handed only to a window of the same program file (0116).
- **The first-server question speaks to guests.** It says what Yes does, asks for Yes only from someone who opened
  the link just now, and shows the key last (0119).
- **ITKJ Remote Support opens no listener** (0118), so Windows Firewall has nothing to ask about; its connections go
  through the relay when a punch would have needed one. The viewer and the support app refuse `--service-control`
  (0117).
- **The rendezvous server** answers UUID_MISMATCH far less (0029; the module also ignores one it did not ask for,
  0112), logs what callers send only in printable form and rate-limited, with log files capped in the Compose file
  (0030), drops oversized and abandoned registrations (0031), gives every answer a time limit (0032), and keeps its
  UDP socket when one datagram cannot be answered (0033). See `remote/server/README.md`.
- **Chat and file reports** from one device are limited to 50 a minute, so the heartbeat always gets through (0111).

Lab checks still to run: a guest session that outlives its end time on a device IT-Kajigger cannot reach; a support
request whose server goes away; a support session on a computer with Windows Firewall on (no alert); a link with a
wrong key or no token; uninstalling the viewer (its uninstaller still asks to remove a service, which now succeeds
without doing anything).

Decisions:

- **Trust on first use for guests (C-17)**: kept. The viewer still asks once which server to trust, now in words a
  guest can answer. A viewer setup that carries the instance's server and key, and a way to undo the choice from the
  window, are left for the maintainer.
- **What the support app's signature protects (C-21)**: the signed setup file, not the folder it unpacks. Documented
  (above, "Remote support"); sealing the address and the libraries' digests into the signed program is left for the
  maintainer.

Rolling back: client 0108-0120 and server 0029-0033 change no stored data except that hbbs deletes registrations
that never came back; going back is a release or image swap.

## Clipboard and registrations (2026-12-22)

### The clipboard belongs to the session in front

With several sessions open, the viewer shares the technician's clipboard only with the session whose window is in front
(client patches 0121-0123, release 1.5.3-itkj.14). Only that session can change it, up to ten seconds after its window
went behind another program. A copy made in a session's window stays with that session.

A copy made in another program, such as a password manager, goes to each session the technician brings to the front
while it is on the clipboard. **That includes a session they only pass through:** when the viewer comes up with one tab
and the technician then selects another, both devices get the copy. To give a password to one device only, select its
session first, then copy the password and go straight back; copy something else before going to another session.

After you close a session you worked in, copy again to paste the same thing in another one. The viewer option "Sync
clipboard between sessions" (off by default) also passes on what was copied in another session, except files.

A paste of files that is running goes on when something else is copied. It takes only files that have not changed since
they were copied.

The rules are in the viewer, so they work with every module. The module's part of 0123 matters only for files copied on
the device.

### Registrations when many arrive at once

Server patches 0034-0037 keep registered devices reachable, and let them change their address, while very many
registrations arrive. hbbs keeps the registered IDs in memory, writes to its database in a task of its own, and tries a
write again that failed. A new registration is kept only when its device is heard from again within a day. Nothing to
configure, and nothing changes for modules and viewers. See `remote/server/README.md`.

### Lab checks still to run

- Two devices, as two tabs and as two windows: text, pictures, formatted text, and files both ways; nothing arrives at
  the session behind; a copy made there does not reach the technician's clipboard.
- Paste at once after going from another program to a session: the new text, not the older one.
- A paste of more than 1 GB, and one with a question left open on the device, while other files are copied for the
  second device: both finish.
- A session closed after it was used, and one that was only passed through; a tab dragged into its own window; the
  network lost and back.
- "Sync clipboard between sessions" on, then off; a policy without the clipboard for one of the two devices.
- hbbs on Linux: a registered device under very many registrations; `docker stop` right after a registration; a full
  data folder; a new module left running for more than 25 hours, also with a changed address.

### Rolling back

The patches change no stored data. Going back is a release or image swap; server 0033 reads the database as it is.

## Rolling back

Roll back in the reverse order of the upgrade (rendezvous and relay, then the module and viewer release, then
IT-Kajigger and the agent, then **Devices check session tokens**, then the strict switches), and only as far as
needed. Rendezvous images: **0028** (server patches 0001-0028: hbbs follows the server to https; going back to
0001-0027 is an image swap, but then set `ITKJ_SERVER_URL` to the https address yourself if the server has HTTPS
only on), **P3** (0001-0027; going back to 0001-0026 is an image swap with no setting change), **P2** (0001-0023), **P1** (0001-0014), **0005** (0001-0005). Client releases: **itkj.6** (client patches
0001-0027), **itkj.7** (0001-0076), **itkj.8** (0001-0099, review pass 3), **itkj.9** (0001-0100), **itkj.10**
(0001-0104, the lab run's fixes), **itkj.11** (0001-0106: reconnecting after a drop, device names in titles;
going back to itkj.10 needs no server change, its viewer just gives up sooner and shows IDs), **itkj.12** (0001-0107),
**itkj.13** (0001-0120), **itkj.14** (0001-0123: the clipboard of the session in front), and **itkj.15** (0001-0124:
a session that was ended shows as ended, not as an error). What works together:

| Client | 0005 | P1 | P2, P3 | `ITKJ_REQUIRE_KEY_EXCHANGE=1` | `ITKJ_RELAY_REQUIRE_TICKET=1` |
|---|---|---|---|---|---|
| Viewer itkj.6 or earlier | yes | yes | yes | refused | direct sessions only; relay fails |
| Viewer itkj.7 or later | refused | yes | yes | yes | yes with hbbs P2 or later; relay fails with P1 or 0005 |
| Module with the token key (device setting on) | every session fails | every session fails | yes | yes | yes |
| Module without the key, or itkj.6 or earlier | yes | yes | yes | yes | yes |

1. **Strict switches.** Set `ITKJ_REQUIRE_KEY_EXCHANGE` and `ITKJ_RELAY_REQUIRE_TICKET` empty in the rendezvous
   stack's `.env` and run `docker compose up -d`. Needed before any viewer from itkj.6 or earlier is used again, and
   (the ticket switch) before hbbs goes below P2, which issues no tickets.
2. **Devices check session tokens off.** Turn it off in IT-Kajigger, Remote access, and wait until the page shows no
   online device still to confirm it (seconds with agent 0.1.23 or later; an older agent confirms with its next
   regular inventory, by default within the hour, or at once when its service is restarted; offline devices take it
   when they connect). Needed before hbbs
   goes below P2, and before the agent goes below 0.1.20: older agents never write or clear the key, so a key left in
   the module stays. Not needed before a module downgrade (modules before itkj.7 store the key and ignore it).
3. **Rendezvous and relay.** To P2: swap the images. To P1: after steps 1 and 2. To 0005: after steps 1 and 2 and
   step 5 down to itkj.6, since later viewers refuse a server without the key exchange (lab finding 1). hbbs and hbbr
   may differ: an hbbr from P2 on with the ticket switch off works with any hbbs. Never an upstream image: it checks
   no session token, so anyone with the server key (in every launch link) and a device ID can ask to reach a device.
4. **Module.** Under Administration, Build files, delete the module build in use. The most recently uploaded build
   that remains becomes the published one; the deleted one stays as an inactive entry so devices are told to go back,
   and can be deleted for good once they have. Uploading the older build again works too. IT-Kajigger from before
   review pass 3 deleted the entry outright, and devices then refused the older build. Below itkj.7 the agent gives the
   module the session password on its command line (`--password`), and the module loses the pass 1 and 2 fixes,
   among them the device token check. In the lab run of review pass 3 a device went from itkj.8 back to itkj.7 in 13
   seconds, and forward again in 16 seconds when the same build was uploaded again.
5. **Viewer.** The download serves the most recently uploaded viewer build, so delete the newer one (or upload the
   older one again). A setup from the pass 3 release on never replaces the same or a newer installed viewer: each
   technician uninstalls it first (Installed apps, or `"C:\Program Files\ITKJ-Remote-Viewer\ITKJ-Remote-Viewer.exe"
   --uninstall`) and then runs the older setup. A setup from itkj.7 or earlier installs over a newer viewer. The
   viewer's rendezvous pin survives; `--forget-server` clears it. Viewers from itkj.6 or earlier need step 1.
6. **Agent.** Under Administration, Agent updates, use "update now" with the older version, or pin it in the update
   settings. Below 0.1.23 an online device confirms a settings change only with its next regular inventory (step 2).
   Below 0.1.22 a refused module package stops the agent from applying remote settings again. Below 0.1.21
   it no longer removes the module installer's firewall rules, and a module it installs may add them again. Below
   0.1.20 do step 2 first; such an agent also passes the session password on the module's command line.
7. **IT-Kajigger.** Swap the image; no database migration was added since the lab run's image (`msp-features`
   `0f297ef`). An image from before review pass 3 has no "has not answered" hint and no count of devices still to
   confirm a setting, and deletes a module build outright (step 4). An image from before review pass 2 sends devices
   no token key, and agents from 0.1.20 on then clear it: the device token check is off without anyone turning it off.
