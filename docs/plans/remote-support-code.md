# Remote support with a code: one-off sessions for computers without the agent

Date: 2026-12-17. Status: **approved by the maintainer on 2026-12-17 with the recommended answers, except that
codes last 24 hours by default** (section 13 records the answers). Stage 1 and stage 2 are built on the branch (the
app is client patch 0107, release 1.5.3-itkj.12); stage 2's lab run has not been done.
Written against `main` at 952ec5cd (server 0.1.20, agent 0.1.40, ITKJ Remote 1.5.3-itkj.11) on branch
`claude/remote-support-code-0d74db`.

## 1. What it is

Someone who needs help, on a computer IT-Kajigger does not manage, gets help in a minute:

1. A technician makes a **support code**, reads it out or sends it, optionally for a client and a ticket. It works
   for 24 hours unless the technician picks otherwise.
2. The person opens the company's **support page** (for example `https://support.example.com/support`), downloads
   **ITKJ Remote Support**, and runs it. Nothing is installed and no administrator rights are needed.
3. The app asks for their name and the code. Their request appears in IT-Kajigger, in the technician's code dialog and
   on Remote sessions, with the name they typed, the computer's name, its Windows version, and the address it came
   from.
4. The technician clicks **Connect**. ITKJ Remote Viewer opens, the person accepts in the app's window, and the session
   runs like any other: control or view only, chat, file transfer where allowed, End on either side.
5. When the session ends or the app is closed, it is over. The code never works again, and the app leaves nothing
   running on the computer.

Guest access (`docs/plans/guest-remote-access.md`) is the opposite direction: someone outside the company reaches a
managed device. Here the person being helped is outside, and the technician reaches their computer.

## 2. What exists, and what it means here

- **Sessions** (`remote_sessions.go`). A session is armed on a device by its agent with a one-session password, the
  technician's launch link carries that password and a session token, and module reports (`audit/conn`,
  `audit/chat`, `heartbeat`) move it to connected and ended. A support session needs all of that except the agent:
  the app itself holds the password and reports its own ID.
- **Session tokens** (`remote_token.go`). Ed25519 over `{v, sid, id, exp, perm, name}`. The rendezvous server checks
  them, and with **Devices check session tokens** on the module checks them too (client patch 0055). The support app
  checks every token, always: it is the module's code.
- **Report addresses** (`remote_reports_auth.go`). Each device reports to `/remote/v1/d/<device>.<HMAC>/api/...`, and a
  report only touches that device's sessions. Support requests get the same kind of address of their own.
- **Guest machinery** (`remote_guest*.go`, `web/src/guest/`). A public page with its own small build and a strict
  Content-Security-Policy, a JSON-only API with fixed messages, in-memory per-address limits with a global alert,
  secrets stored as hashes, the viewer download through `serveRelease`, one viewer per session, and the sweep that
  ends sessions at their limit. Support reuses each of these; section 7 lists what changes.
- **The ITKJ Remote fork** (`remote/client`, 106 patches). Two flavors from one tree: `host` (the module, installed by
  the agent, run as a service, no window of its own, exits when started without arguments, patch 0037) and `viewer`.
  Upstream RustDesk also runs **portable**: started without installing, the program runs its listening server inside
  its own window's process, as the signed-in user (`core_main.rs`, `start_server` in a thread). The host flavor
  switched that off; a third flavor can switch it back on.
- **Builds** (`builds-bundled-with-server`). CI builds the module and viewer, the server image carries them, and each
  instance signs them with its own certificate when it publishes them (`signing/payload.go` signs every program in the
  setup file, packs it again, and signs the setup).
- **Activity without a device.** `activities.device_id` may be null, so a support session can go to the client's (or
  the instance's) activity feed without a device record.
- **Tickets.** `ticket_replies` has a `system` kind, which is how a session's summary can land in a ticket.

## 3. The support app

### 3.1 What it is

**Recommendation: a third flavor of ITKJ Remote, `support`**, built from the same tree as the module and the viewer:

| | host (module) | support (new) | viewer |
|---|---|---|---|
| Program | `ITKJ-Remote.exe` | `ITKJ-Remote-Support.exe` | `ITKJ-Remote-Viewer.exe` |
| Installed | by the agent, as a service | **never**: runs from the download | into Program Files |
| Runs as | SYSTEM (service) and the user (window) | **the signed-in user**, one process | the technician |
| Window | the connection window only | its own small window (below), then the connection window | the viewer |
| Connections | incoming | incoming | outgoing |
| Server settings | written by the agent | **from IT-Kajigger, after the code** (section 3.3) | from the launch link |
| Identity | kept for the device | **new ID and key pair for every run**, deleted on exit | none |

The app's window, in four states:

1. **Start**: the company's logo and name, "Your name", "Code from your technician" (six or nine digits), **Start**. Under
   the fields: "Only enter a code a technician of <company> gave you."
2. **Waiting**: "Waiting for <technician> at <company>. Keep this window open." It shows what the technician sees
   ("Pat Smith on REC-PC") and has **Cancel**.
3. **Accept**: the connection window ITKJ Remote already has (client patch 0025): "<technician> wants to connect",
   the permissions, Accept or Decline.
4. **Connected / ended**: the connection window with the chat, a timer, and **End session**; then "The session
   ended" and **Close**.

Closing the window ends everything: the listening server stops, the session password is forgotten, and the run's
folder (ID, keys, settings, logs) is deleted.

Why this and not something else:

- **Not a separate launcher next to the module.** A launcher in our own code would still have to run the module
  portable, as the user, with settings the module refuses from anyone but SYSTEM and administrators (patch 0037). The
  module would need the same patches, plus a second program and a channel between the two.
- **Not the agent.** Installing the agent for one call enrolls a device, installs a service, and needs administrator
  rights the person often does not have.
- **Not a browser.** A browser cannot share and control the whole screen without an extension or a native helper.

What it costs: a new flavor in the fork (a portable host with its own first page), and every later rebase carries it.
Most of the work is the window and the run-and-clean-up behavior; capture, input, encryption, chat, file transfer,
token checks, and the hostile-viewer protections are the module's code unchanged.

**Without administrator rights**, Windows keeps a program running as the user away from two things: the prompts
Windows shows on its secure desktop (User Account Control, Ctrl+Alt+Del), which the technician sees as a paused
screen, and windows that run elevated, which do not take the technician's mouse and keyboard. Upstream solves this
with a helper the person elevates on request. That is a SYSTEM process started from a downloaded program, so it gets
its own stage and review (stage 3).

### 3.2 Signing and shipping

**Recommendation: built and shipped like the module and the viewer, with the instance's address sealed inside.**

- CI builds the support flavor with the other two (`remote.yml`), and the server image carries it. Each instance
  publishes it when the server starts, like the viewer.
- **The address is sealed into the signed file.** When the server publishes the app, it writes one small file into the
  setup's payload, `support.json` with the support address (for example `https://support.example.com`), before it
  signs the programs and the setup. The app reads its server only from there: never from its file name (patch 0002
  already ignores names), its command line, or the registry. When the support address changes, the server writes the
  file again and signs the setup again. A download from before keeps working until that address stops answering.
- Why it matters: if the address came from anywhere else, anyone could take an instance's signed app, point it at
  their own server, and send it to victims under the company's verified name. Sealed, the signed setup file can only
  ever connect people to the company that signed it, and only that company's technicians can make codes for it.
  (Code review of 2026-12-18, C-21: the folder the setup unpacks is not covered. Someone who unpacks it can change
  `support.json` or a library and hand the folder out, and the program in it still carries the company's signature.
  People should get the setup file from the support page, never a folder; sealing the address and the libraries'
  digests into the signed program itself is left open.)
- **Publisher.** With the server's own certificate, Windows warns the person that the publisher is unknown
  ("Windows protected your PC"), and some computers refuse it. The support page explains what they will see and shows
  the SHA-256; the settings card recommends a publicly trusted signature (Azure Artifact Signing, which the server
  already supports). Even then each instance's file is its own, so SmartScreen reputation builds per instance.
- **Windows only** (10 and 11, x64; ARM through emulation). The page says so to everyone else and gives the company's
  contact details.

### 3.3 What the app gets from IT-Kajigger, and when

Nothing before the code, except the company's name and logo for its first page. After a valid code, over the sealed
https address only:

| Field | Used for |
|---|---|
| `request_id`, `secret` | The app's credential for the rest of the request (32 random bytes; the server keeps only its SHA-256). |
| `password` | The one-session password. The app requires it from every viewer before the Accept prompt (patches 0023, 0035). |
| `rendezvous`, `relay`, `server_key` | Where to register, as the agent gives the module. |
| `token_key` | IT-Kajigger's session token key. The app refuses every connection without a valid token for its own ID. |
| `report_url` | Where to send its reports (section 7.2). |
| `permissions` | What the app allows at most: keyboard and mouse, clipboard, file transfer, audio. Terminal, tunnels, camera, printer, restart, recording, and blocking input stay off, as for every session (patch 0028). |

The app registers with the rendezvous server under its new ID, then tells IT-Kajigger that ID (`ready`). Only then
does the request show as waiting.

## 4. The code

### 4.1 Making one

- A technician with the new permission (section 9) makes it: **Give remote support** on Remote sessions, or
  **Remote support code** on a ticket (client and ticket filled in).
- Optional client and ticket. A technician who works with selected clients only must pick one of their clients, so the
  request stays in their scope; a code without a client is visible to technicians with every client.
- An optional note ("Pat at reception, printer"). It is for technicians and the audit log; the app never shows it.
- Digits from `crypto/rand`, shown in groups of three. Never the same as another live code, and not reused within a
  day.
- **Valid for 24 hours** unless the technician picks 1 hour, 4 hours, or 3 days (the maintainer's answer of
  2026-12-17: codes are often sent to clients, who use them when they get home or the next day). Never past the
  server's longest (3 days unless an administrator changes it, at most 7).
- **Length by lifetime** (section 13, decision 3): a code valid for an hour or less, the kind read out on the
  phone, has **six digits** (`482 913`); a longer one, the kind sent ahead, has **nine** (`482 913 507`). Section 4.3
  says why.
- **Who it is for** (optional): the person's name. The request then shows it beside the name typed in the app, in red
  when the two differ, and the code's email or text can greet them by it.
- Shown once, in the code dialog, which then turns into the request (section 5.1), with **Copy** and **Email** for
  sending it. The server keeps an HMAC of the digits under a sealed server key, so nobody can read a live code out of
  the database or a backup.
- At most **5 live six-digit codes per technician** and **30 per server**, and 50 nine-digit codes per technician.
  Few short codes keep the odds of a guess down.

### 4.2 Using it

- **Single use.** The first valid entry turns the code into a request, bound to the app's own secret. The code is then
  dead; the request lives on until it ends (section 5.4). One exception: a request that ends before any technician
  connected (nobody was there, or the person closed the app too soon) gives the code back until it expires, so someone
  who ran the app at nine in the evening can try again in the morning.
- **Entered twice.** If the same code is entered again while its request lives, from another address or another
  computer name, the request is flagged **Code entered twice** in red, the code's maker sees it in the dialog and the
  list, and the activity feed records it. That is what someone who guessed a code first looks like from the real
  person's side ("This code has already been used").
- A code whose time ran out reads "This code has expired. Ask your technician for a new one." A canceled one reads the
  same as a wrong one.

### 4.3 Guessing

Six digits are a million codes, so the limits carry the weight:

| Limit | Value | Why |
|---|---|---|
| Per address | 5 wrong codes in 15 minutes block that address for an hour | Plenty for typing mistakes; stops one computer from trying more than 120 a day. |
| Across all addresses | More than 10 wrong codes in an hour **pause six-digit codes for an hour** | Stops guessing from many addresses. While paused, the code dialog makes **nine-digit codes** instead, which keep working, so an attacker cannot switch off remote support by guessing. |
| Alert | The pause raises a moderate alert to the alert channels, at most once an hour | Someone is guessing; administrators should know. |
| Short codes live briefly, and few of them | Six digits only up to an hour; at most 30 live | Each guess at a six-digit code has at most a 30-in-a-million chance, usually 1 or 2 in a million. |
| Per request | The app's secret, not the code, for everything after the first call | Guessing a code once gets one request, nothing more. |

The worst case is an attacker spreading guesses from many addresses to stay just under the global limit all day: 240
guesses a day. Against six-digit codes that live an hour, with two live at a time, that is about one chance in 2,000
per day (one in 140 at the maximum of 30). A code that lives a day is out there 24 times as long, and more of them are
out at once: with ten six-digit day-long codes out, it would be about **one chance in 400 per day**, a near certainty
over a year of patient guessing. Nine digits make the same ten day-long codes about one chance in 400,000 per day.
That is why the length follows the lifetime: people on the phone get six digits to type, and the codes that wait in an
inbox overnight get nine.

Code review of 2026-12-18 (C-04, C-07): the figures above assumed the global limit applied to every code. It paused
six-digit codes only, so nine-digit codes had no limit across addresses. Now once 30 wrong codes from all addresses came within a
minute, every redeem waits, an IPv6 address counts as its /64, and the pause needs wrong codes from at least 3
addresses (one or two addresses are blocked instead). The bound for nine-digit codes is 43,200 guesses a day, about one
chance in 2,300 a day with ten out; twelve-digit codes for long-lived codes, which need a new ITKJ Remote Support, would
make it about one chance in two million a day.

What a lucky guess gets is **not** access to anyone's computer: it puts the attacker's own
computer in the technician's list under a name the attacker typed, ahead of the real person, who is then told the code
was used. The "entered twice" flag, the name the code was for shown in red when it differs, the request's computer
name and address, and the technician's own look at whose name is on it are what stop a technician from connecting to
the wrong computer. The viewer is already hardened against a hostile
computer on the other end (review passes 1 to 3: no file deletes, clipboard reads, or password dialogs from the
device).

**A code never works unless a technician just made it**: codes exist only through the signed-in API with the
permission, die at their expiry or after one session, and nothing works while remote support is turned off.

## 5. The connection list and Connect

### 5.1 Where requests show

- **The code dialog** stays open after making the code: the code in large type, a countdown, and "Waiting for the
  person to enter the code". When they do, it turns into the request: name, computer, Windows version, address,
  waiting time, and **Connect**. This is the few-clicks path for a technician on the phone.
- **Remote sessions** gets a **Waiting for support** section at the top while any request waits, with the same
  details and Connect, refreshed every 5 seconds. The sidebar's Remote sessions entry shows how many wait.
- **The code's maker gets an email** when the person enters it ("Pat Smith is waiting for remote support on
  DESKTOP-4KQ2"), since a code sent ahead is used when nobody is watching the dialog. The alert channels are told too
  when the remote support settings say so (off by default).
- What the app reports (computer name, Windows user, Windows version, app version) is the app's word and is labeled
  "reported by the app". The address is the server's own observation.

### 5.2 Connect

- Any technician with the permission and access to the request's client can connect, not only the code's maker
  (someone else may take the call). A request without a client lets the technician pick one at Connect.
- Connect asks for nothing by default; **View only** is a tick, and an optional reason goes to the audit log.
- The server makes an ordinary remote session for the request (already armed: the app holds the password), and the
  technician's viewer opens with the usual launch link, through the same hand-off the Remote control dialog uses.
  The token names the app's ID, carries the session's permissions and the technician's name, and expires at the
  session's end.
- **The person always accepts.** They started the app and are waiting, so the Accept prompt costs them one click and
  shows them who is connecting. No setting turns it off.
- **One viewer at a time**, from one address, as for guests: a second connection from another address with the same
  launch link is closed. A second Connect while a session is still opening replaces it; while one is connected it is
  refused ("<technician> is connected").

### 5.3 During the session

- **Chat** is always there: it is the app's connection window, and it is stored with the session as today.
- **Permissions**: keyboard and mouse unless View only; clipboard and file transfer on, audio off, unless the remote
  support settings say otherwise. The person can switch any of them off in their window, never on.
- The viewer's own file transfer works for the whole session (the app keeps the password; the token lasts until the
  session's end).
- The viewer reconnects for 3 minutes after a dropped connection (client patch 0106), as for devices.

### 5.4 Ending, and time limits

| What happens | Result |
|---|---|
| The technician ends the session | The request ends. The connection closes within seconds; the app reads "<technician> ended the session" and can be closed. |
| The person clicks End session, Cancel, or closes the app | The request ends ("The person ended the session" / "closed the app"). |
| The app stops answering (computer off, network gone) for 60 seconds | The request ends ("The support app stopped answering"). |
| Nobody connects within 30 minutes of the code being entered | The request ends, and the code works again until it expires; the app says no technician connected and to try again later with the same code. |
| The session reaches the longest support session (4 hours unless changed) | It ends, and so does the request. The token expires at that moment, so nothing reconnects. |
| A technician cancels a code or a waiting request | It ends; the app shows that it was canceled. |
| Remote support is turned off | Every code and request ends. |

A request is one-off: once it ends, the person needs a new code.

## 6. Data model

### 6.1 Tables

**Recommendation: a request table, and support sessions as remote sessions without a device.**

- New table `remote_support_requests`, one row per code: the code's HMAC, maker, client, ticket, note, code expiry,
  the person's name, what the app reported, the address it came from, the app's secret (SHA-256), the sealed session
  password, the app's ID, when it was entered, last seen, waiting and session limits, state (`code`, `waiting`,
  `connected`, `ended`, `expired`, `canceled`), who ended it and why, and the "entered twice" flag with its address.
- `remote_sessions.device_id` becomes nullable and gains `support_request_id`; a check requires exactly one of the two.
  A support session is then everything a remote session is: listed on Remote sessions (with a Support badge, the
  person's name, and the computer), its chat stored and shown, End, the audit entity `remote_session`, and the
  connection reports' state machine, unchanged.

What that change touches: every query on `remote_sessions` that joins `devices` (about 20 in `remote_sessions.go`,
`remote_public.go`, `remote_reconnect.go`, `remote_guest.go`, `remote_transfer.go`, and the access rule in
`access.go`). Device-only flows (arming, keeping armed, file transfer through the agent, guest links) already filter
by device and leave support sessions alone; the list, the session view, End, the sweeps, and report matching move to
`left join devices` and the session's own client. The existing remote integration tests run unchanged and must pass.

Considered and not chosen:

- **A session table of its own for support.** No risk to device sessions, but chat, the report state machine, the
  session list, End, and the audit trail would each exist twice.
- **A temporary device record per request.** Every device list, count, report, policy, alert, billing line, and NetBox
  sync would have to learn to skip it, and the first one that forgets shows a stranger's laptop as a managed device.

### 6.2 Clients and tickets

- The code's client is the request's and the session's client: technicians limited to selected clients see only
  theirs, and the activity goes to that client's feed. A request without one can be given a client at Connect.
- The code's ticket gets a **system note** when the request ends: "Remote support: Dev Admin connected to Pat Smith's
  computer REC-PC (Windows 11 Pro) from 2:04 to 2:31 PM, 27 minutes. 6 chat messages." The ticket page has **Remote
  support code**, which fills in the client and ticket.
- Later (stage 3): **Create ticket** from a request without one, and a time entry from the session's length.

### 6.3 Audit log and activity

- Audit, entity `remote_support`: `support_code_create`, `support_code_cancel`, `support_request` (the person entered
  the code; actor "Support: Pat Smith", the guests' kind of named actor), `support_code_reused` (entered twice), and
  `support_end`. The support session itself is the usual `remote_request` (Connect), `remote_launch`,
  `remote_connect`, `remote_disconnect`, and `remote_end` on `remote_session`.
- Activity (client feed, or the instance's without a client): kind `remote.support` for entered, connected, ended,
  expired, and entered twice; `remote.failed` for a launch that never reached the app.
- Never logged, audited, or stored in the clear: the code's digits (only in the response that made it), the app's
  secret, the session password (sealed while the request lives), the launch link.

## 7. The public path

### 7.1 Where the page lives

**Recommendation: a new path, `/support/`**, built and served exactly like `/guest/`: its own small page
(`web/src/support/`, built to `dist/support/`), its own Content-Security-Policy, no cookies, nothing of the technician
app. Everything the person and the app need is under it:

| Path | What |
|---|---|
| `GET /support/` | The page: the company's logo, name, and contact details, **Download ITKJ Remote Support**, three steps (run it, enter your name and the code, accept when your technician connects), what Windows will show, the SHA-256. No code entry on the page: the code goes into the app. |
| `GET /support/v1/page` | What the page shows (company, whether support is on, the app's version, size, and SHA-256). |
| `GET /support/v1/download` | The app, through `serveRelease("support")`; 10 downloads an hour per address. |
| `GET /support/v1/logo` | The company logo. |
| `POST /support/v1/app/{hello,redeem,ready,poll,end}` | The app's calls (section 7.2). JSON only, at most 4 KiB, fixed messages. |
| `/support/v1/app/r/{credential}/api/...` | The app's reports (heartbeat, audit/conn, audit/file, audit/chat), the module's report handlers behind a request credential. |

So an operator who publishes only some paths adds **one**: `/support/`. In return, the address a technician reads out
over the phone is short: "support dot example dot com slash support".

The alternative, `/guest/support/` with the API under `/guest/v1/support/`, needs no proxy change but is a longer
address to read out, and mixes two features with different audiences under one name.

A **support page address** setting (like the guest page address) names the https address the app is sealed with and
the page is announced at; empty means the guest page address, then the server address.

### 7.2 The app's calls

| Call | Body | Does |
|---|---|---|
| `hello` | `{}` | The company's name and logo, and whether remote support is on. |
| `redeem` | `{code, name, computer, windows_user, os, app_version}` | Checks the code and the limits; creates the request; returns section 3.3's fields. Wrong codes count (section 4.3). |
| `ready` | `{secret, module_id}` | The app registered with the rendezvous server under this ID: the request is now waiting. |
| `poll` | `{secret}` | Every 5 seconds: the state, the technician, the session's end time, and why it ended. Also how the server knows the app is alive. |
| `end` | `{secret, reason}` | The person ended the request. |

Reports go to `<support address>/support/v1/app/r/<request id>.<HMAC>/api/...`, with an HMAC under the report key the
device addresses use. A report counts only while its request lives, only when its module ID is the request's, and
only for that request's sessions.

## 8. Settings

A **Remote support** card under Administration › Remote access, beside Guest access:

| Setting | Default | Why |
|---|---|---|
| Remote support | **Off**, also in existing installs | It publishes a download and a page that need no sign-in and let people outside the company start sessions. An administrator turns it on knowingly, after the card's checks. |
| Support page address | Empty (the guest page address, then the server address) | The address sealed into the app and read out to people. Must be https (a development server may allow http with `KAJIGGER_ALLOW_HTTP_GUEST=1`). |
| Code valid for | 24 hours (choices 1 hour, 4 hours, 24 hours, 3 days) | Section 4.1. |
| Longest a code may last | 3 days (1 to 7) | A code in an inbox is the main leak risk. |
| Tell the alert channels when someone waits | Off | The code's maker gets an email either way. |
| A request waits for a technician | 30 minutes (10 to 120) | Section 5.4. |
| Longest support session | 4 hours (1 to 12) | Long enough for a reinstall; a forgotten app does not stay open overnight. |
| Clipboard, file transfer, audio | On, on, off | The person sees everything and can switch each off. |

The card's checks, as for guests: remote access ready, **Devices check session tokens** on (required: it is the
setting that says the rendezvous server forwards tokens, which the app needs), an https address that is not private,
a rendezvous address people outside can reach, the signing certificate, and whether a support app is published.

## 9. Permission and defaults

- New permission **Give remote support with a code** (`remote.support`, write): make codes, see requests, connect, and
  cancel. The migration adds it to every role that has Remote control, as guest access did; the instance switch is the
  opt-in.
- Off by default for the instance, unlike most new features, for the reasons in section 8. The What's new entry says
  so.

## 10. Security review

| Threat | How it is handled |
|---|---|
| **Guessing a code** | Section 4.3: per-address blocks, a global pause that switches to nine-digit codes, an alert, six digits only for codes that live an hour or less, at most 30 of those live. A lucky guess gets a decoy request, flagged when the real person enters the code. |
| **The signed app used against the company's own name** (pointed at an attacker's server and sent to victims) | The address is sealed inside the signed setup file; the app reads it nowhere else. The signed setup connects people only to the company that signed it. The folder it unpacks is not covered (code review of 2026-12-18, C-21): a changed `support.json` or library in a handed-out folder still runs under the company's signature. |
| **A look-alike support page** serving malware | The page lives on the company's own https address, the app is signed by the instance, and the page shows the SHA-256. A publicly trusted signature is recommended. Technicians read the address out themselves. |
| **A tech-support scam** using the company's app | The app does nothing without a code, and only the company's technicians, with the permission, make codes, each audited. |
| **Someone else connecting to the person's computer** | Every connection needs a token IT-Kajigger signed for this app's ID, which the app checks itself, and the session password, which only the technician's launch link carries; then the person accepts. One viewer at a time. |
| **A leaked launch link** | It works only while that request lives: the request ends at End, at the app's close, or at the time limit, and the token expires with the session. A second address is closed. |
| **Forged reports** | Per-request report credential; reports only touch that request's sessions and only with its module ID. |
| **A hostile computer on the other end** (the person, or a guesser) | The viewer's protections from review passes 1 to 3 apply unchanged. Technicians should treat a support computer as untrusted: never type their own credentials into it. |
| **The person's computer afterwards** | Nothing installed, no service, no firewall rule, no scheme; the run's ID, keys, settings, and logs are deleted when it closes. |
| **The public API as a way into the server** | Its own path and bundle, no cookies, strict policy, small JSON bodies, fixed messages, rate limits, and queries that start only from a code's HMAC or a secret's hash. |
| **A technician misusing it** | Permission, audit of every step, the client scope, the time limits, and the person's own Accept and End. |

## 11. Stages

Done means, for every stage: `go vet ./... && go build ./...`, Go unit tests, integration tests against a scratch
database, the web typecheck and `npm run build`, demo fixtures in `web/src/demo/data` (the GitHub Pages demo still
loads), `docs/remote-access.md` and `docs/api/rmm.md`, a What's new entry, and a commit on the branch. A lab run is
asked for first, with a written lab plan.

### Stage 1: the server, the page, and the technician's side

- **Server.** Migration 0192 (`remote_support_requests`, nullable `remote_sessions.device_id` with
  `support_request_id` and the check, the permission for roles with Remote control). Settings and the card's checks.
  Technician API: `POST /rmm/remote/support` (make a code; the digits once), `GET /rmm/remote/support` and `/{id}`,
  `POST .../{id}/cancel`, `POST .../{id}/connect` (then the existing `sessions/{sid}/launch` and `/end`). The public
  `/support/` page and API (section 7), with the limits of section 4.3. The report handlers behind the request
  credential. Sweeps (code expiry, waiting limit, an app that stopped answering, session limit), audit and activity,
  the ticket note.
- **Web.** The code dialog (code, countdown, then the request with Connect), the Waiting for support section and the
  sidebar count, support sessions in the Remote sessions table, Remote support code on the ticket page, the settings
  card, the public page's own build.
- **Tests.** Integration tests drive the app's whole contract with a scripted app (redeem, ready, poll, reports, chat,
  end), plus the limits, the pause and nine-digit codes, entered twice, the time limits, and the client scope.
- **No fork change, no agent change.** Until stage 2 there is no app to download: the card says so, and the page says
  the app is not available yet. So stage 1 is merged but **released together with stage 2**.
- **Lab run:** none possible without the app. The built page is checked in the browser under its policy, and the
  technician pages in the demo.

### Stage 2: ITKJ Remote Support

- **ITKJ Remote patches** (release 1.5.3-itkj.12): the `support` flavor (portable, as the user, the four-state
  window, a new identity per run and clean-up on exit, settings only from IT-Kajigger after the code, the server
  address only from `support.json`, token check always on, Accept always, the company's name in the Accept prompt).
  Built in CI with the others; unit tests for the parts that can be tested alone.
- **Server.** Bundle registration and publishing of the third build, writing `support.json` before signing, signing
  again when the support address changes, the page's text by version.
- **Docs.** `remote/client/README.md` (the flavor and each patch), `remote/build/README.md`, `docs/remote-access.md`
  (a release section and the rollback line).
- **Lab run (asked for first):** the dev server with the new image, a clean Windows 11 machine without the agent as
  the person's computer, and the technician machine with the viewer. Steps: download from the page and check the
  signature and SHA-256; run as a standard user; code, name, waiting; Connect; Accept; control, view only, chat, file
  transfer, clipboard on and off; End from each side; close the app mid-session; the 3-minute reconnect after pulling
  the network; the time limit with a short setting; a wrong code five times; entered twice from a second machine; the
  pause and a nine-digit code; and afterward, nothing left on the computer (no process, no folder, no registry key,
  no firewall rule).

### Stage 3: later

- **Administrator access for a session**: the technician asks, the person approves Windows' prompt, and a helper runs
  elevated until the app closes, so prompts and elevated windows work. Its own security review first.
- **Create ticket** from a request, and a time entry from a session.
- Recognizing a managed device when the app runs on one, and several technicians on one request.

## 12. Known limits and later steps

- Windows only. Without stage 3, the technician cannot answer administrator prompts or work in elevated windows.
- Rate limits and the pause are kept in memory per server process, like the guest page's.
- The person's network must reach the rendezvous and relay ports (TCP 21115-21117, UDP 21116), as for guests.
- A self-signed instance's app triggers Windows' unknown-publisher warning; that is the main reason to use a
  publicly trusted signature with this feature.

## 13. Decisions (2026-12-17)

The maintainer changed the code's default life to 24 hours and took the recommended answer to everything else,
including the code's length (3A). The recommendation is listed first in each.

1. **What the support app is.** (A, recommended) A third ITKJ Remote flavor: portable, runs as the signed-in user, no
   install, no service, no administrator rights, its own small window for name and code, a new identity for every run,
   and nothing left when closed. (B) A separate small launcher that runs the module portable. (C) Install the agent
   for the call.
2. **How it is signed and shipped.** (A, recommended) Built in CI with the module and viewer, bundled in the server
   image, published and signed by each instance, with the instance's support address sealed into the signed file and
   signed again when that address changes. (B) The same, but the app asks the person for the server address too.
3. **The code.** **Answered in part (2026-12-17): valid 24 hours by default**, because codes are often sent to clients
   who use them later that day or the next. Made by a technician (optionally for a client, a ticket, and a person;
   limited technicians must pick a client), single use, given back when nobody connected; 5 wrong codes in 15 minutes
   block an address for an hour; more than 10 wrong codes in an hour across all addresses pause six-digit codes for an
   hour and alert; "entered twice" flagged; the maker is emailed when someone waits. The length (answer: A):
   - (A, recommended) **Six digits for codes valid up to an hour** (read out on the phone), **nine digits for longer
     ones** (sent ahead). About one chance in 400,000 per day that a patient guesser hits one of ten day-long codes.
   - (B) Six digits always; the name the code is for is shown in red when the typed name differs (it helps a technician
     notice a decoy, it does not stop the guess). About one chance in 400 per day with ten day-long codes out.
   - (C) Six digits always, as (B) but without the name.
4. **The connection list and the session.** (A, recommended) Requests show in the code dialog and in a Waiting for
   support section on Remote sessions; any technician with the permission and the client can Connect; the person
   always accepts; View only is a choice at Connect; chat always; one viewer at a time; End on either side ends the
   request; a request waits 30 minutes for a technician; sessions last up to 4 hours by default; closing the app ends
   it.
5. **Data model.** (A, recommended) A `remote_support_requests` table, and support sessions as remote sessions with
   no device. (B) A session table of its own for support. (C) A temporary device record (not recommended).
6. **Clients and tickets.** (A, recommended) The code's client and ticket carry over; a request without a client gets
   one at Connect; a system note in the ticket when it ends; Remote support code on the ticket page. Creating a ticket
   and logging time come in stage 3.
7. **The public path.** (A, recommended) A new `/support/` path, publishable alone; one more path in the reverse proxy.
   (B) Under `/guest/support/`, with no proxy change and a longer address to read out.
8. **Defaults and permission.** (A, recommended) Off until an administrator turns it on, in new and existing installs;
   needs Devices check session tokens; new permission `remote.support`, added to every role that has Remote control.
9. **Stages.** (A, recommended) Stage 1 the server, page, and technician side (merged, but released only together
   with stage 2); stage 2 the app and its lab run; stage 3 administrator access and tickets. (B) Build the app in
   stage 1 too.
