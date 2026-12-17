# Guest remote access: expiring links for someone outside the company

Date: 2026-12-17. Status: **approved by the maintainer on 2026-12-17 with the recommended answers, except decision 4:
guest sessions last 3 hours by default, with a warning 15 minutes before the end** (section 4.3). Section 13 records
the answers. **Stage 1 is built and merged into `main`**, without a lab run yet (see "Built" under section 11);
stages 2 and 3 are not. Written
against `main` at 44775724 (server 0.1.19, agent 0.1.39, ITKJ Remote 1.5.3-itkj.11) on branch
`claude/guest-remote-plan`.

## 1. What it is

A technician gives someone outside the company (a vendor's support person, say) a link to one computer. The link
opens a public page on the company's own server, with no sign-in: it offers the ITKJ Remote Viewer for download and a
button that starts a remote session to that computer. The link says, when it is made, whether the person at the
computer must accept the connection or the guest may connect unattended, whether the guest may control or only watch,
how long one session may last, and when the link expires. Every link and every use is in the audit log, technicians
see and can end a guest's live session, and a link can be withdrawn at any time.

Later, an end user can invite someone from the agent's tray icon, when their device's policy allows it.

The design reuses everything a technician's session already has: the server arms the device for one session with a
one-session password, signs a short-lived session token, and hands the viewer a launch link. A guest gets exactly that,
narrowed by the link. No device has a permanent password, and the guest never signs in to IT-Kajigger.

## 2. What exists, and what it means for guests

- **Session flow** (`server/internal/rmm/remote_sessions.go`). `POST /rmm/devices/{id}/remote` checks the technician,
  the device (approved, online, module running), and the policy, resolves the mode (`resolveRemoteMode` in
  `remote_token.go`), and sends the agent `arm` with a random 32-character password. The agent answers with the
  module's ID; `launch` then returns `itkj-remote-viewer://connect/<id>@<rendezvous>?key=&password=&token=&name=`,
  once, to the technician who started the session. A new request for a device ends that device's sessions that have
  not connected yet; the module holds one session password at a time.
- **Session token** (`signRemoteToken`). Ed25519 over `{v, sid, id, exp, perm, name}` with the instance's token key.
  The rendezvous server (hbbs) checks signature, expiry, and module ID, turns `perm` into per-connection permissions,
  and passes `name` to the device, which shows "`<name>` (IT-Kajigger)" in its Accept prompt. With **Devices check
  session tokens** on, the device verifies the token itself (it receives the whole verified token from hbbs, server
  patch 0018). The relay pairs only connections with a pair ticket hbbs signed (server patch 0019,
  `ITKJ_RELAY_REQUIRE_TICKET=1`). hbbs caps the requests it forwards to one device, and gives one session at most half
  of that (patches 0026, 0027). No patch makes the token parsers of hbbs or the module strict, so fields they do not
  know are ignored; stage 2 pins that with a test before it adds any.
- **Permissions.** `perm.keyboard` false makes a connection view only; clipboard, file transfer, and audio follow
  the policy; terminal, tunnels, camera, remote printer, restart, recording, block input, and privacy mode are
  always denied, by the token and by the module's own options (client patch 0028).
- **Policy** (`Remote` in `server/internal/rmm/policy.go`, protocol section 9.1): `access` is `unattended`, `prompt`,
  or `prompt_if_signed_in` (the default); `clipboard`, `file_transfer`, `audio` default on. The agent refuses an
  unattended arm when the policy says `prompt`.
- **Staying connected** (`remote_reconnect.go`). A connected session is armed again every 40 minutes (an hour at a
  time) so the viewer can reconnect after a sign-out, and its token lasts 12 hours. Ending a session disarms the
  device and, for a minute, answers the module's heartbeat with the connections to close; that is what cuts a live
  connection.
- **Viewer** (`remote/client`, patches 0001-0106). Windows x64 only, bundled in the server image and served without
  sign-in at `/agent/v1/download/viewer`, signed by the instance's own certificate. Started from its setup, it
  installs itself into Program Files, which needs an administrator's approval (patches 0051, 0077). It registers the
  `itkj-remote-viewer` scheme. It accepts device IDs only, and pins the first rendezvous server a link names, after
  the user confirms a dialog that shows the server and its key (patches 0022, 0044, 0071); links to any other server
  are then refused until `--forget-server`.
- **HTTPS move** (`server_address.go`, server patch 0028). Agents and hbbs move to the server's https address on
  their own. Launch links name the rendezvous address from the Remote access settings, so a viewer outside the
  network needs that host and TCP 21115-21117 reachable from where it is.
- **Tray** (`agent/crates/tray`, protocol section 7). The tray never talks to the server. It writes help requests
  into a spool folder, and the service asks it questions over a named pipe (`\\.\pipe\ITKJEndpointAgent.tray`) whose
  caller the service identifies from its Windows token. Nothing goes from the tray to the service on the tray's own
  initiative over that pipe yet.
- **Public pages.** The quote and invoice pages are routes of the technician app (`/quote/:key`) calling
  `/api/v1/public/...`. A production install known to us publishes only the agent and module paths through its
  reverse proxy and keeps the technician app internal; a guest page that needs the whole app published would not fit
  such an install.
- **Rate limits.** `loginLimiter` (`server/internal/core/auth.go`) is the pattern: in-memory windows per address and
  per account. `httpx.ClientIP` believes forwarding headers only from `KAJIGGER_TRUSTED_PROXIES` (private ranges by
  default).
- **Recording.** ITKJ Remote records nothing today: recording on the viewer side is denied for every session, and the
  server has no upload endpoint for recordings.

## 3. The link

### 3.1 Token and address

- 32 random bytes from `crypto/rand`, base64url (43 characters). The server stores only its SHA-256 and looks a link
  up by that hash; the link itself is shown once, when it is made, and cannot be read back later. A technician who
  lost it makes a new one (the dialog offers "Withdraw and make a new link").
- The address is `https://<guest address>/guest/#<token>`. The token is in the fragment, which browsers never send: it
  appears in no request line, no access log of the server or a proxy, and no `Referer`, and a chat program that
  fetches the address for a preview gets only the empty page. The page's script reads the fragment and sends the token in the
  body of each API call (all `POST`, JSON only).
- The guest address is the server address, or an optional **guest page address** setting (an https URL) for installs
  that publish the guest page under another name. Links are refused unless that address is https; a development
  server may allow http with `KAJIGGER_ALLOW_HTTP_GUEST=1`.

### 3.2 Lifetime

- **Expires in:** 1 hour, 4 hours, 1 day (default), 3 days, 7 days, or a date and time. The instance maximum is 7
  days; an administrator may raise it to 30. A technician can extend a link up to the maximum, counted from now, and
  each extension is audited.
- **Nothing outlives the link.** A session ends at its own time limit (section 4.3) or when the link expires or is
  withdrawn, whichever comes first.

### 3.3 Single or repeated use

- **Uses:** "One session" or "Any number of sessions until it expires". Default: any number for links that ask the
  person at the computer, one session for unattended links (section 4.1); the technician can change either.
- A link is used up when one of its sessions first connects, not when a session starts: a guest whose viewer was not
  installed can try again.
- One session of a link at a time, and at most 5 session starts per link per hour (so a leaked "ask" link cannot fill
  someone's screen with Accept prompts).

### 3.4 Withdrawing

- **Withdraw** on the link (device page, Guest links page, or the session lists) takes a reason, marks the link
  withdrawn, and ends its live session at once: the device is disarmed and its connections are closed through the
  heartbeat answer, as **End** does today.
- Turning guest access off for the instance or in a policy stops every affected link from starting sessions and ends
  their live sessions; the links show as paused and work again when it is turned back on, unless they expired.
- Removing a device withdraws its links.

### 3.5 What the guest sees

| State | Page |
|---|---|
| Valid | The steps in section 5.4, with who invited them, the computer, what they may do, and when the link expires. |
| Waiting for approval (tray links) | "Waiting for <company> to approve this invitation." It refreshes on its own. |
| Paused | "Remote access through this link is paused. Contact <company>." |
| Expired | "This link expired on <date, in the guest's time zone>. Ask <company> for a new one." |
| Withdrawn | "<company> withdrew this link." |
| Used up | "This link has been used. Ask <company> for a new one if you need to connect again." |
| Unknown or damaged | "This link is not valid. Check that you copied all of it." |
| Too many attempts | "Too many attempts from your network. Try again in 30 minutes." |

Pages for links that no longer work show the company's name, logo, and contact details only: not the computer, the
guest's name, or who made the link.

## 4. What a guest may do

### 4.1 Ask the person at the computer, or connect unattended

The technician chooses one when making the link:

- **Ask the person at the computer** (default). Every session shows the Accept prompt, with the guest's name and
  permissions. With nobody signed in, the session is refused and the page says so.
- **Connect without asking.** The guest connects unattended, within what the device's policy allows a technician.

A link never allows more than the policy allows a technician, because a guest is never trusted more than staff:

| Device policy `access` | Link: ask | Link: connect without asking |
|---|---|---|
| `unattended` | asked; refused when nobody is signed in | unattended |
| `prompt` | asked | cannot be made: the dialog explains that the policy requires acceptance |
| `prompt_if_signed_in` | asked | unattended while nobody is signed in; while someone is, they are asked (the page and the link's details say so) |

The policy is read again for every session, so a policy changed after the link was made applies at once. If it no
longer allows what the link says, the session follows the table; an unattended link on a device whose policy is now
`prompt` asks.

### 4.2 Permissions

- **One device.** A link names one device and nothing else; the guest API takes no device or session IDs it did not
  hand out itself.
- **Control or view only.** Default: control. View only signs the token with `perm.keyboard` false.
- **Clipboard, file transfer, audio.** Each a tick, off by default, and offered only where the policy allows it (a
  tick the policy forbids is shown off with the reason). The token carries the result. File transfer through the
  viewer's own "Transfer file" works for the whole session, because the device stays armed and the token lasts until
  the session's end; guests get no separate file transfer link.
- **Chat** is always available: it is how a vendor and the person at the computer talk.
- **Everything else** (terminal, tunnels, camera, remote printer, restart, recording, block input, privacy mode)
  stays denied, as for every session.
- **Not while isolated.** A device under lockdown keeps its remote access for technicians to investigate; guest
  sessions are refused while it is isolated, and a live one ends when isolation starts.

### 4.3 Session time limit

- **One session may last:** 30 minutes, 1, 2, 3 (default), 4, or 8 hours; never past the link's expiry. The default
  leaves room for a training session. The maximum is 12 hours, the longest any session may stay connected.
- The server ends the session at that moment (disarm, close its connections), and the token's `exp` is set to the
  same moment, so neither the rendezvous server nor the device takes a new connection for it afterward. Keeping the
  device armed while connected (`keepArmed`) arms only up to that moment. The 3-minute reconnect window after a
  sign-out applies within the limit.
- **Warning 15 minutes before the end.** Nothing can send a message into a running session from the server today (the
  module's heartbeat answer only lists connections to close), so the warning comes from what each side already knows:
  - **The guest page** (stage 1), while it is open: a countdown, then at 15 minutes a banner and "15 min left" in the
    tab's title, and a desktop notification when the guest allowed one ("Tell me before the session ends", asked
    when they start the session). It says what comes next: start a new session from the link while it allows one, or
    ask <company> for a new link.
  - **The viewer** (stage 2): the session window shows the end time, and a banner 15 minutes before it ("This
    session ends at 4:30 PM"). The viewer reads the end from its session token's `exp`, only for guest tokens. A
    session that closes at its limit then reads "The session reached its time limit" instead of "ended manually".
  - **The device** (stage 2): the connection window shows the same end time and warning, from the token the module
    verified, so the person at the computer (a trainee, say) knows too.
  - **Technicians:** Remote sessions and the device banner show a guest session's time left.
- A session that ends early, because the link was withdrawn or expired or guest access was turned off, gets no
  warning.

### 4.4 Other sessions on the same device

- A guest session is refused while the device has another session in progress (arming, armed, launched, connected,
  or reconnecting): "Someone is already working on this computer. Try again in a few minutes." Arming for the guest
  would replace the module's password and end a technician's pending request, or stop a connected technician from
  reconnecting.
- A technician may start a session while a guest is connected, to watch along. That works as today: the guest's
  connection stays, but can no longer reconnect if it drops, and the technician's dialog says so.
- A guest session takes one connection at a time, from one address (file transfer connections from the same address
  count as the same viewer). A connection from another address is closed through the heartbeat answer and recorded,
  so a guest's launch link passed to someone else does not let a second person in.

## 5. The guest page

### 5.1 Where it is served

- A small page of its own under `/guest/`, built as a separate entry point of the web build (`web/src/guest/`, output
  `server/web/dist/guest/`). It shares the design tokens and nothing else with the technician app: no technician
  code, no session cookie, no `/api/v1` calls. An operator can publish `/guest/` through a reverse proxy and keep the
  technician app internal.
- Its API is under `/guest/v1/`, mounted in `server/cmd/kajigger/main.go` beside `/agent/v1` and `/remote/v1`
  (outside `/api/v1`, so `/guest/` can be published alone):

| Call | Body | Does |
|---|---|---|
| `POST /guest/v1/link` | `{token}` | The link's state and what the page shows. |
| `POST /guest/v1/sessions` | `{token}` | Starts a session (checks in section 4), returns its ID. |
| `POST /guest/v1/sessions/{id}` | `{token}` | The session's state, for polling (2 seconds while arming, then 5). |
| `POST /guest/v1/sessions/{id}/launch` | `{token}` | Once, while armed: the launch link. |
| `POST /guest/v1/sessions/{id}/end` | `{token}` | The guest ends their session. |
| `GET /guest/v1/viewer?os=windows&arch=x86_64` | | The viewer setup, the same file as `/agent/v1/download/viewer`. |
| `GET /guest/v1/logo` | | The company logo (from branding). |

- Responses to `/guest/` and `/guest/v1/` carry `Content-Security-Policy: default-src 'none'; script-src 'self';
  style-src 'self'; img-src 'self'; connect-src 'self'; frame-src itkj-remote-viewer:; form-action 'none';
  frame-ancestors 'none'; base-uri 'none'`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`, and
  `X-Robots-Tag: noindex`. A reverse proxy that sets its own policy must allow `itkj-remote-viewer:` in `frame-src`,
  as for the technician app today.
- Request bodies are at most 4 KiB, `Content-Type: application/json` only, and every error is one of the sentences in
  section 3.5 or a plain-language session state; nothing echoes input.

### 5.2 Reached from outside

A guest outside the company needs three things to reach the server, and the Remote access page checks what it can:

- The guest address over https, at least `/guest/`. The page warns when the guest address is a private or loopback
  address or a single-label name.
- The rendezvous and relay host from the launch link, TCP 21115-21117, resolving from outside to the address that is
  forwarded. The page warns when that host is a private address. The server cannot test reachability from outside;
  the page says what to forward, and links to a short checklist in `docs/remote-access.md`.
- Outbound TCP 21115-21117 from the guest's own network. Some company networks block it; the guest page says so when
  a session never reaches the device. Carrying the rendezvous and relay over port 443 is a later step (section 12).

Rate limits use `httpx.ClientIP`, so a reverse proxy must be in `KAJIGGER_TRUSTED_PROXIES` (private ranges are by
default), or every guest counts as the proxy's address.

### 5.3 Rate limits

In memory, like `loginLimiter`, per server process:

- Per address: 60 guest API calls a minute; 10 unknown or damaged tokens in 10 minutes block that address for 30
  minutes (429).
- Across all addresses: more than 200 unknown tokens in 10 minutes raises an alert to administrators (someone is
  scanning) and is recorded once; valid links keep working.
- Per link: one live session, 5 starts an hour (section 3.3).
- Viewer downloads: 10 an hour per address.

### 5.4 Branding and layout

The page shows the company's logo and name ("<company> remote support"), its support phone and email, who invited the
guest ("<technician> at <company> invited <guest name>, <organization>"), the computer's label (the device's name by
default, editable when the link is made, so an internal host name need not be shown), whether the person at the
computer will be asked, control or view only, the session time limit, and the link's expiry in the guest's time zone.
A footer links to the source code, as the AGPL asks of software people use over a network.

The steps:

1. **Get ITKJ Remote Viewer.** The download for the guest's system (section 5.5), with its version, size, SHA-256,
   and what Windows will show while installing it. "Already installed? Go to step 2."
2. **Start the session.** The button starts a session; the page shows "Getting the computer ready", then hands the
   launch link to the browser (section 5.6). The browser asks to open ITKJ Remote Viewer. The first time, the viewer
   asks to confirm the server: the page names the host it should show, so the guest can compare.
3. While connecting and connected, the page shows "Waiting for the person at the computer to accept" (ask mode),
   "Connected", the time left (with the 15-minute warning of section 4.3), and **End session**. Closing the page does
   not end the session.

### 5.5 Viewer download

- **Windows 10 and 11, 64-bit:** the published viewer. Windows on ARM runs it through emulation; the page says so.
- **macOS, Linux, phones, and tablets:** no viewer exists yet. The page says so plainly, names Windows as what is
  needed, and gives the company's contact details. It still shows the link's details, so the guest can tell the
  company what they need.
- **Signing.** With the instance's self-signed certificate, Windows reports the download as coming from an unknown
  publisher, and managed computers elsewhere may block it. The page tells the guest what to expect and shows the
  SHA-256. The Remote access page recommends a publicly trusted signature (Azure Artifact Signing, which the server
  already supports) while guest access is on with a self-signed or private certificate.
- **Installing.** Until stage 2 the viewer installs into Program Files and Windows asks for an administrator's
  approval, which many vendors' staff do not have on their own computers; the page says so. Stage 2 lets the viewer
  install for the current user without administrator rights (section 6.3).

### 5.6 The launch button

- The `itkj-remote-viewer` scheme the viewer already registers. The page hands the launch link to the browser through
  a hidden frame (as the technician dialog does) and shows an **Open ITKJ Remote Viewer** button for a browser that
  ignores that or a prompt that was dismissed. No new launch mechanism is needed, so the button ships in stage 1.
- Browsers give no reliable signal that a scheme is not registered. The page waits for the session's `no_answer`
  (30 seconds without any connection reaching the device) and then says: "The viewer did not connect. If it is not
  installed, install it (step 1), then choose Try again." **Try again** ends that session and starts a new one; a
  session that never connected does not use up a one-session link.
- Considered and not chosen: a per-session file the viewer opens (needs a file type registration, which the viewer
  deliberately dropped in patch 0018), and a code the guest types into the viewer (more steps, and a code is easier to
  read off a screen than a link).

## 6. How the guest's viewer authenticates

### 6.1 Credentials

The guest holds only the link token, which works on the guest API of this server and nothing else. Each session
gets the same short-lived credentials a technician's does, issued by the server:

- **A one-session password** (32 letters and digits from `crypto/rand`), sent to the agent in `arm` and set on that
  device only while it is armed; it is cleared when the session ends. It travels to the viewer only inside the launch
  link and, from there, inside the end-to-end encrypted session.
- **A session token**, signed with the instance's token key: `sid` is the guest session, `id` is the device's module
  ID from the agent's arm answer, `exp` is the session's end (section 4.3), `perm` is the link's permissions narrowed
  by the policy, and `name` is "Guest: <guest name>, <organization>" (cut to 64 characters). The device's Accept
  prompt and connection window then read "Guest: Pat Smith, Acme Payroll (IT-Kajigger)" with no fork change.
  Stage 2 adds `"guest": true` and `"by": "<inviter's name>"`; current builds ignore fields they do not know.
- The launch link (password and token) is handed out once per session, to the guest page that started it. A device
  has no permanent password and no technician credential is involved anywhere.

### 6.2 What the relay and rendezvous server need

Nothing in stages 1 to 3. Every check they make applies to guest sessions unchanged: the token's signature, expiry,
and module ID; the key exchange before a token is sent (`ITKJ_REQUIRE_KEY_EXCHANGE=1`); pair tickets on the relay;
the per-device forward cap with each session's half share; per-address connection limits. A guest token's shorter
life also shortens the window of the open finding that a token crosses the hbbs-to-device leg in clear UDP.

Guest access requires **Devices check session tokens** to be on (the switch refuses otherwise, and says why), so the
device itself verifies every guest token and a datagram sent straight to the device cannot get around hbbs. The page
also recommends both strict switches on the rendezvous server, which the server cannot see.

Considered and not chosen: binding the token to the guest's address (the browser's address and the viewer's often
differ, through IPv4 and IPv6 or a proxy), and a revocation list in hbbs (ending a session already clears the
device's password, which is what makes a token useless).

### 6.3 Viewer changes (stage 2)

- **Install for this user.** When the person running the setup is not an administrator, or declines Windows' prompt,
  the viewer installs into `%LOCALAPPDATA%\Programs\ITKJ-Remote-Viewer` and registers the scheme under
  `HKCU\Software\Classes`, without elevation. A per-machine install still wins when both exist. Patch 0082's rule
  stays: it installs only from its setup's own unpack folder.
- **Several confirmed servers.** The viewer keeps a list of confirmed rendezvous servers (at most 16), each confirmed
  once in the dialog patch 0044 shows, and lists them in Settings with a Remove button. A vendor who supports two
  companies that use IT-Kajigger, or a technician with two instances, no longer needs `--forget-server`. A link to a
  server not on the list still asks first.
- **Guest shown on the device.** With the device token check on, the module reads `guest` and `by` from the token it
  verified and shows a "Guest" badge and "Invited by <name>" in the Accept prompt and the connection window. Without
  the fields it shows the name as today.
- **The session's end, and a warning.** For a guest token, the viewer and the module's connection window show when the
  session ends (the token's `exp`) and a warning 15 minutes before it (section 4.3).

## 7. Visibility and audit

### 7.1 Who made each link, and why

A link records who made it (technician, or the Windows account on the device for tray links), when, from which
address, the guest's name and organization (required name), an optional guest email, and a **reason** (required, up
to 500 characters, as for remote sessions). The reason is for technicians and the audit log; an optional **message to
the guest** is shown on the page.

### 7.2 Audit log and activity feed

Audit actions on entity type `remote_guest_link`: `guest_link_create`, `guest_link_extend`, `guest_link_withdraw`,
`guest_link_email`, `guest_link_approve`, `guest_link_deny`, `guest_link_used_up`, `guest_link_expire`. Guest sessions
are ordinary `remote_session` entries (`remote_request`, `remote_launch`, `remote_connect`, `remote_disconnect`,
`remote_end`) whose actor is "Guest: <name>" with the link's ID and the guest's address in the details (a variant of
`AuditMeta` with a named actor and no user ID). The device's activity feed gets `remote.guest_link` entries for
create, withdraw, and expiry, and the existing `remote.*` kinds for sessions, each naming the guest and the link.

The page being opened is counted on the link (first and last time, count, last address), not written per view; a
first open from each new address goes to the activity feed, at most 20 per link. Neither the link token nor the
launch link is ever logged, audited, or stored.

### 7.3 Seeing and ending live guest sessions

- **Remote sessions** (all clients and per client) shows guest sessions with a Guest badge, the guest's name, the link,
  and who made it; **End** works as for any session. A filter shows guest sessions only.
- The **device page** shows a banner while a guest is connected ("Pat Smith (guest) is connected. End session") and
  a **Guest links** card: active links with guest, maker, expiry, uses, and Withdraw or Extend.
- A **Guest links** page under Remote (`/remote/guest-links` and `/c/:clientId/remote/guest-links`) lists every link,
  filtered by state, with the same actions and, in stage 3, Approve and Deny.
- **Notifications.** When a guest session connects, the link's maker gets an email, and the alert channels get a
  minor alert if the instance setting says so (on by default): "Pat Smith (guest) connected to RECEPTION-01, link by
  Dev Admin."

### 7.4 Recording

Guest sessions cannot be recorded in these stages, because nothing in ITKJ Remote records yet. The record kept is the
audit trail, the session's chat, and the file transfer log. Recording needs its own plan (section 12): recording on
the device, uploaded to the server's report address, storage and retention, a notice in the Accept prompt, and the
privacy question of recording the device user's screen.

## 8. The tray, later (stage 3)

### 8.1 Policy

`remote.guest.tray` (default off): users of devices under the policy may invite a guest from the tray icon.
`remote.guest.tray_approval` (default on): a technician must approve each invitation before it works.
`remote.guest.tray_max_hours` (1, 4, or 24; default 4). Tray links always ask the person at the computer, may never
be unattended, and never get clipboard, file transfer, or audio; the user chooses control or view only.

### 8.2 What the user does

- The tray menu gains **Invite someone to see my screen...** while the tray status says `guest_invite: true`.
- The form asks for the person's name (required), their organization, the reason (required), expiry (up to the
  policy's maximum), and control or view only. Above the fields: "Only invite someone you know and expect. Anyone
  with this link can ask to see your screen, and <company> is told about every invitation."
- The tray then shows the link with **Copy** and **Email** (a `mailto:` link that opens the user's own mail program
  with the link in it), and its state: waiting for approval, approved, in use, expired.
- **Withdraw invitation** in the menu while the user has an active link.

### 8.3 How it flows

1. The tray sends `guest_invite` over the tray link pipe (a new tray-initiated request; hello lists the feature
   `guest_invite`). The service takes the user (SID, account) and Windows session from the pipe's token, as it does
   for printers, and refuses when the policy does not allow it.
2. The service sends `guest_link_request` over its WebSocket. The server checks the policy again (it decides, not the
   agent), applies the limits below, and creates the link, `pending_approval` or `active`, with the user as its maker.
3. The server answers with the link's address; the service passes it to the tray. Later state changes come as
   `guest_link_state` messages, which the service passes on.

Limits: one active link per user per device, 3 a day per user, 5 a day per device. A tray link's sessions start only
while the inviting user is signed in at the device (the server knows who is signed in from the heartbeat), so the
Accept prompt reaches the person who invited the guest.

### 8.4 How technicians are told

Every tray invitation goes to the device's activity feed and the alert channels ("<user> on <device> invited Pat
Smith, Acme Payroll: <reason>"). With approval on, the Guest links page and a banner for technicians show it waiting,
with Approve and Deny; the guest page says it is waiting. An invitation not approved before its expiry lapses.

## 9. Settings, permission, and defaults

| Setting | Where | Default | Why |
|---|---|---|---|
| Guest access | Remote access settings (`guest_enabled`) | **Off**, also in existing installs | It publishes a page that needs no sign-in and lets people outside the company reach devices. An administrator turns it on knowingly, after the page's checks (https, outside reachability, device token check, signing). The What's new entry says why this feature is off. |
| Guest page address | `guest_url` | Empty (the server address) | Only for installs that publish the guest page under another name. |
| Longest link | `guest_max_link_days` | 7 (up to 30) | Long enough for a vendor's week; long-lived links are the main leak risk. |
| Notify channels when a guest connects | `guest_notify_channels` | On | The maker gets an email either way. |
| Technicians may invite guests | policy `remote.guest.links` | On | The instance switch is the opt-in; this lets a policy exclude devices (servers holding payment data, say). |
| Users may invite from the tray | policy `remote.guest.tray` | Off | The scam risk in section 10. |
| Tray invitations need approval | policy `remote.guest.tray_approval` | On | Same. |
| Permission "Invite guests to remote control" | role permission `remote.guest` (write) | Administrators; added by the migration to every role that has Remote control | Guests get no more than the inviter could do; the instance switch already gates the feature. |

Link defaults in the dialog: ask the person at the computer, control, no clipboard, file transfer, or audio,
sessions up to 3 hours, expires in 1 day, any number of sessions (one for unattended links).

## 10. Security review

| Threat | How it is handled |
|---|---|
| **A leaked link** (a forwarded email, a chat history, a screenshot) | The link expires (default 1 day, at most 7 or 30), can be one session only, and is withdrawn in one click, which also ends its live session. By default the person at the computer must accept. It reaches one device. It is shown once and stored hashed, so it cannot be read back from the database or the UI. The fragment keeps it out of access logs and `Referer`. Every session notifies the maker. A second connection from another address is closed. |
| **A leaked launch link** (copied from the guest's computer during a session) | It works only while that session lasts: the device is disarmed and its password cleared at the end, and the token expires at the session's end. A connection from another address is closed. |
| **A phishing look-alike guest page** that serves malware as "the viewer", or a link to an attacker's server | Links exist only on the company's own https address, and the invitation email and page name that host. The download is signed by the instance; the page shows its SHA-256, and a publicly trusted signature is recommended. The viewer confirms a new rendezvous server in a dialog that shows it, refuses IP addresses and `host:port`, and resists a hostile device (review passes 1 to 3: no file deletes, clipboard reads, or password dialogs from the device). The guide for technicians says to tell guests the host name by phone or another channel. |
| **Someone poses as a vendor or as IT** to get a link | Technician links need the `remote.guest` permission and a reason, and the person at the computer accepts by default. Tray links: see the last row. |
| **Brute force on tokens** | 256-bit tokens; per-address blocking after 10 bad tokens in 10 minutes; an alert when bad tokens arrive across many addresses. Session IDs alone are useless: every guest call needs the link token. |
| **A guest reaching other devices** | The link names one device; the guest API takes nothing else. The token is bound to that device's module ID and checked by hbbs and by the device (required on); the one-session password is set only on that device; a typed ID in the viewer needs a valid token for it (patch 0078). Terminal, tunnels, and the rest are denied by the token and by the device's own options, so the guest cannot open the client's network through the device. Refused while the device is isolated. What remains is what any remote control gives: whatever the device's desktop can reach. Hence asking by default, view only as a choice, short sessions, and technicians watching and ending. |
| **Accept-prompt harassment** with a leaked "ask" link | One live session per link, 5 starts an hour, withdraw. |
| **A guest blocking technicians** | A guest start never replaces another session; technicians can always start one. hbbs's per-session share of the forward cap keeps one token from using up a device's allowance. |
| **The guest page as a way into the server** | Its own path and bundle, no cookies, a strict Content-Security-Policy, small JSON-only bodies, fixed messages, rate limits, and queries that only ever start from the hash of the token given. |
| **A technician misusing links** (letting someone in to take data) | Permission, required reason, audit of every step, notification to the alert channels, the Guest links page for administrators, the instance's maximum expiry, file transfer and clipboard off unless chosen and allowed. |
| **The tray path abused** (a tech-support scam talks a user into inviting the scammer) | Off by default in policy; when on, approval by a technician by default; always asks, and only the inviting user, who must be signed in, can accept; never unattended, file transfer, or clipboard; at most 4 hours by default; one active link per user and daily limits; a warning in the form; every invitation goes to the activity feed and the alert channels; the Accept prompt says "Guest" (stage 2). |

## 11. Stages

Each stage ships on its own. Done means, for every stage: `go vet ./... && go build ./...`, Go unit tests and
integration tests against a database (sessions, limits, expiry, withdrawal, the policy table in section 4.1), web
typecheck and a build into a scratch folder, the technician pages checked in the demo preview with fixtures in
`web/src/demo/data`, `docs/api/rmm.md` and `docs/remote-access.md`, a What's new entry, and a commit on its branch.
Stages that change the agent also run cargo tests and update `docs/agent-protocol.md`; stages that change the fork
build the module and viewer in CI and update `remote/client/README.md`. A lab run on the development lab ends each
stage and is asked for first.

### Stage 1: technician links, the guest page, the download, and the launch button

Works with today's viewer (1.5.3-itkj.11) and module; the guest needs administrator rights to install the viewer.

- **Server.** Migration (the next free number): table `remote_guest_links` (id, token_hash, device_id, client_id,
  maker, guest name, organization, email, reason, message, device label, access, control, clipboard,
  file_transfer, audio, session_minutes, max_sessions, sessions_used, expires_at, status, withdrawn by, at, and
  reason, open counts); `remote_sessions` gains `guest_link_id`, `ends_at`, and `perm`. Remote access settings gain
  the section 9 fields, the outside-reachability warnings, and the device token check requirement. Policy gains
  `remote.guest.links`. Permission `remote.guest`. Technician API: `POST /rmm/devices/{id}/guest-links` (returns the
  address once), `GET /rmm/remote/guest-links` and `/{id}`, `POST .../{id}/withdraw`, `.../{id}/extend`,
  `.../{id}/email`. Guest API and page serving (section 5.1) with its headers and limits. Guest sessions in the
  session flow: start (section 4), launch, end, `ends_at` in the sweep and in `keepArmed`, ending on withdraw, pause,
  isolation, and device removal, one address per session. Audit and activity (section 7.2), the maker's email, and
  the alert. An email template "Guest remote access invitation".
- **Web.** The guest page entry point (`web/src/guest/`, built to `dist/guest/`), with the countdown and the
  15-minute warning (banner, tab title, desktop notification when allowed). "Invite a guest" in the device
  page's remote menu and `RemoteControlDialog.tsx`, with the link shown once (Copy, Email). The Guest links card and
  banner on `DevicePage.tsx`; the Guest links page with `useScope()` routes; guest columns and filter in
  `RemoteSessionsTable.tsx`; the policy editor's guest switch; the Remote access settings section with its checks;
  the role editor picks up the permission from the catalog.
- **Agent.** None: guest sessions use the existing `arm` and `disarm`.
- **ITKJ Remote patches.** None.
- **Docs.** `docs/remote-access.md` "Guest access" (what it is, setting it up, the outside checklist, limits),
  `docs/api/rmm.md` "Guest links", the policy section in protocol 9.1 (server-only key, noted as not sent to agents),
  README feature line.

**Built (2026-12-17).** As above, with these differences:

- No `POST .../{id}/email`: only the hash of a link's secret is stored, so a link can be emailed only when it is made
  (`send_email`). A lost link is withdrawn and made again.
- "Invite a guest" is in the device page's menu, not in the remote control dialog. The Guest links page is at
  `/guest-links` (and `/c/:clientId/guest-links`), linked from Remote sessions and the sidebar.
- The guest page is its own build (`web/vite.guest.config.ts`, `npm run build` runs it after the main build), sharing
  only the theme (`web/src/theme.css`) with the technician app.
- The guest page counts an open only after a half-hour gap or from a new address, since it asks again every 20
  seconds while open.

Checked: `go vet` and `go build`, the Go unit tests, the rmm integration tests against a throwaway database (the new
`TestRemoteGuest` covers making a link, the guest API, the mode table's signed-in case, launch and the token, the
first connection, a second viewer, re-arming near the end, the time limit, withdrawal, nobody signed in, isolation,
the policy switch, expiry and extension, the list, and the bad-secret block), the web typecheck, and `npm run build`.
In the browser: the technician pages in the demo (Guest links, the device page's banner, card, and Invite a guest
dialog, guests in Remote sessions and its filter, the Guest access settings card, the policy switch), and the built
guest page under its Content-Security-Policy against canned answers (an invitation, the 15-minute warning with the
countdown and tab title, an expired link, an unknown link, a missing link, phone width), with no policy violations.
Not checked: a lab run with a real device and a guest's viewer. Its steps are in `docs/remote-access.md`, "Guest
access", "Lab test".

### Stage 2: a viewer for guests

- **ITKJ Remote patches** (release 1.5.3-itkj.12): viewer, install for this user (section 6.3); viewer, several
  confirmed servers; module, the Guest badge and "Invited by" from the verified token; viewer and module, the
  session's end time and the 15-minute warning for guest tokens, and "The session reached its time limit" in the
  viewer. Built and unit-tested in CI; the per-user install, the server list, the badge, and the warning (with a
  short session) checked on lab machines, including a standard user.
- **Server.** Tokens of guest sessions gain `guest` and `by`. The guest page's install text depends on the published
  viewer's version (administrator approval before itkj.12, none after).
- **Web.** The guest page's step 1 text; the Remote access page names the viewer version that guests need.
- **Agent.** None.
- **Docs.** `remote/client/README.md` (new patches), `docs/remote-access.md` (release section and rollback line),
  `docs/api/rmm.md` (the token fields).

### Stage 3: invitations from the tray

- **Server.** Policy keys `remote.guest.tray`, `tray_approval`, `tray_max_hours`; the agent gets `guest_invite` (and
  the maximum) with the policy's tray section, and writes it into the tray status. WebSocket messages `guest_link_request` and `guest_link_state` (capability `guest_invite`).
  Approval API (`POST .../{id}/approve`, `.../{id}/deny`), the waiting state on the guest page, limits, the
  signed-in-user check, notifications and banner.
- **Web.** Approve and Deny on the Guest links page and device card; the technicians' banner for waiting invitations;
  the policy editor's tray switches.
- **Agent.** Service: the tray-initiated `guest_invite` request on the tray link (identity from the pipe token), the
  forwarding to the server and back, `guest_invite` in the tray status. Tray: the menu items, the form with its
  warning, the link with Copy and Email, the state. Agent version bump.
- **ITKJ Remote patches.** None.
- **Docs.** `docs/agent-protocol.md` sections 2.1 and 2.2 (messages), 7 and 7.1 (tray status field, the new request),
  9.1 (policy keys); `docs/remote-access.md`; `docs/api/rmm.md`.

## 12. Known limits and later steps

- **Recording** of guest sessions: a plan of its own (section 7.4).
- **Guests on macOS or Linux**, and guests who cannot run programs at all: a viewer for other systems, or the browser
  viewer of `docs/remote-access.md` phase 2, which is the real answer for locked-down guest computers.
- **Guest networks that block TCP 21115-21117:** carrying the rendezvous and relay over 443 needs work in hbbs, hbbr,
  and the viewer.
- **Watching along without cost:** a technician who joins a guest's session stops the guest from reconnecting
  (section 4.4); a module that holds more than one session password would fix it.
- **Several server processes:** the rate limits are per process, like the sign-in limits.

## 13. Decisions (2026-12-17)

The maintainer took the recommended answer to each question, except question 4.

1. **Default.** Guest access is off until an administrator turns it on, in new and existing installs, unlike most new
   features (section 9). Answer: as recommended.
2. **Unattended links.** Allowed wherever the device's policy lets a technician connect unattended; under
   `prompt_if_signed_in` with someone signed in, the person is asked instead (section 4.1). Answer: as recommended
   (the alternatives were refusing the session, or a separate permission for unattended links).
3. **Uses.** Any number of sessions until expiry for "ask" links, one session for unattended links, changeable per
   link. Answer: as recommended.
4. **Expiry and session length.** Link: 1 hour to 7 days, default 1 day, instance maximum 7 days (an administrator may
   raise it to 30). Session: 30 minutes to 8 hours, hard stop. Recommended was a 1-hour default. **Answer: 3 hours by
   default, because guests are sometimes training, with a warning 15 minutes before the end** (section 4.3: the guest
   page in stage 1, the viewer and the device in stage 2).
5. **Who may invite.** New permission `remote.guest`, which the migration adds to every role that has Remote control.
   Answer: as recommended.
6. **The guest page** is its own small page under `/guest/` that can be published without the technician app. Answer:
   as recommended.
7. **Device token check required** for guest access (section 6.2). Answer: as recommended.
8. **Tray invitations** (stage 3): off by default per policy; approval by a technician on by default; always ask; at
   most 4 hours by default. Answer: as recommended.
9. **Recording** stays out of these stages and gets its own plan. Answer: as recommended.
10. **Stage order:** stage 1 includes the launch button; stage 2 (per-user install, several servers, Guest badge, the
    warning inside the viewer and on the device) follows. Answer: as recommended.
