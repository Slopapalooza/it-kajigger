# Ghost Shell: plan

Status: Host tools, first release built on branch `ghost-shell` (2026-11-29); not released. Release waits for the
gates in "Order of work", F9 included.

## What is built

- **Agent** (protocol section 11): workspace grants with local expiry; the change journal (no change runs twice);
  the Events (channels, filtered and paged queries, Event Viewer custom views, event XML), Services, Printers (printers,
  queues, job control, spooler restart, and each signed-in user's own printers through their tray helper), and
  Processes operations, each change checking the state the technician
  saw; the ConPTY terminal as SYSTEM in a limited job object, with the typing lease and the window check; the tray
  notice.
- **Server**: workspaces (an authenticator code each time when policy asks for one, each code accepted once; a ticket
  is optional and only recorded, since 2026-11-30 never required),
  checked calls, change records written before sending, Check now, the terminal relay with long polls, resume after
  a reconnect, expiry on both sides, revoke, the kill switches, the policy section `ghost` (on by default since
  2026-11-29), audit log and device activity entries.
- **New panels**: a policy that names its panels (`read`, `write`) would keep a panel added by a later release off.
  Instead, the server adds each new panel to those lists once, when it first starts on that release: to `read`, and
  to `write` when the panel can change things by default (`ghostPanels` and `ghostDefaultWrite` in
  `server/internal/rmm/ghost.go`). The setting `ghost_panels_added` records which panels were added, so a policy that
  turns one off afterwards keeps it off, and the audit log names the policies that changed. Registry and Files (0.1.5)
  were the first: they came on in existing policies with 0.1.6.
- **Web UI**: the Ghost Shell button and dialog on the device page, the workspace page with the Events, Services,
  Printers, Processes, Terminal, and Changes and results panels, RMM › Ghost Shell workspaces, and the Ghost Shell
  policy section. The device page's Terminal and Services tabs are gone: the Ghost Shell terminal and Services panel
  replace them, and agents no longer report a service list or run `command` and `service_control` jobs.
- **Tested** on a Windows 11 test device against a separate test server: 63 end-to-end checks (on when the policy
  does not say, off when it says so; no authenticator code and no tray notice by default; when the policy asks, a
  missing, wrong, or reused code is refused and the tray notice shows; every read, a stale and a successful change,
  check-only, refusals, the terminal as SYSTEM, the window check, reconnect after an agent restart, both kill
  switches, revoke; and the old device terminal and services endpoints, the `service_control` action, and the stored
  service lists are gone), plus unit tests on both sides.
- **Users' own printers** (2026-12-12, after that test): a printer a user connected for themselves
  (`\\server\printer`) is listed with the computer's, marked with its user, with status, queue, and job actions made
  by that user's tray helper over the tray link (agent-protocol.md 7.1 and 11.2). Where no tray answers, the agent
  lists the user's connections from their profile, without status or queue. Unit tests, and tests of the pipe between
  a tray and an agent on one Windows computer; not yet tested on a device with a mapped network printer.
- **Files** (2026-12-12, agent 0.1.32): the device's local drives as SYSTEM sees them, so it works with nobody signed
  in. Browse with paging and sorting, properties (owner, file version, digital signature), SHA-256 on request,
  download, upload, rename, and delete (agent-protocol.md 11.4). Links are shown with their target and never followed;
  network paths and mapped drives are refused; credential stores are listed but never read. Every change carries the
  size, time, or hash the technician saw. Unit tests on both sides and Windows tests of the agent's file code; not yet
  tested end to end on a device.
  Since 2026-12-15: select several items; copy or cut them and paste them into another folder on the same device;
  delete a folder with everything in it after holding the Delete button for two seconds; folder sizes on request; a
  text editor with highlighting for scripts, XML, JSON, INI, and other common types, which saves back only over the
  content it opened. Long copies, moves, and deletes show their progress and can be canceled.
  Since 2026-12-27: new folders (needs an agent with the capability `ghost_files_create`) and new text files with any
  extension or none, which open in the editor. Neither ever replaces an item. Not yet tested on a device.
- **Disk space** (2026-12-26, needs an agent with the capability `ghost_files_scan`): what takes up the space on a
  drive or in a folder, folder by folder, with the largest files and the temporary folders and recycle bin that can be
  emptied (agent-protocol.md 11.4). It belongs to the Files panel, so the policy that allows Files allows it. Unit
  tests on both sides and Windows tests of the agent's code; not yet tested end to end on a device.
  Since agent 0.1.49 the device keeps its finished scans, and scans its drives every night at about 3:00, so the view
  opens with the last result. The policy's Ghost Shell section sets the time or turns the nightly scan off.
- **User profiles** (2026-12-26, with Disk space): the profile folders in `C:\Users` show whose they are and when they
  were last used, in Files and in Disk space, and a profile nobody uses anymore can be removed there: Windows' record
  of it, its folder, and everything in it. The user's account stays. Not yet tested on a real profile.
- **Registry** (2026-12-12): HKLM, HKU, HKCR, and HKCC as SYSTEM sees them, in the 64-bit or the 32-bit view. HKU
  names each loaded profile's user and marks who is signed in. Values show their type, numbers in decimal and hex.
  A search under a key matches key names, value names, and data, stops at a time and result limit, and can be
  canceled. Create a key; set, rename, or delete a value; delete a key (agent-protocol.md 11.5). Each write carries
  the value or key it expects to replace, exports what it replaces first, and is audited with before and after;
  Undo puts it back as a change of its own, and the export downloads as a `.reg` file. HKLM\SAM and HKLM\SECURITY are
  never read, values that hold a password are masked and never written, and the agent's own service key is not
  changed. Unit tests on both sides, an integration test of the server's routes, and Windows tests of the agent's
  registry code; not yet tested end to end on a device.

Not built yet: the Scheduled tasks, Devices, Local accounts, and Network panels; observers and
handing over typing; "Open in my own tools" exports; the unmet-requirements list; end-to-end encryption between
browser and agent (decision 5); the Server desktop; and the release gates (F0 to F9, rollout rings).

Inputs: the engineering specification "Windows Remote Administration Workspace" (version 1.1, 2026-11-28, kept
outside this repository at `../Windows Remote Administration Workspace Engineering Specification.md`), the ITKJ
Remote fork (`itkj-remote` branch `itkj`, 25 commits on upstream `104ef2a`; `itkj-remote-server` 6 commits on
`680b603`), [remote-access.md](remote-access.md), and [agent-protocol.md](agent-protocol.md).
Section numbers like "spec 7" refer to the specification.

## What Ghost Shell is

Ghost Shell lets a technician do administration and support work on a device in the background, invisible to the
signed-in user and without interrupting them: their screen, keyboard, mouse, focus, clipboard, and session are never
touched (spec 1, NI-01 to NI-04). The work runs on the device itself, through the agent.

| Profile | What the technician uses | What runs on the device | Offered on |
|---|---|---|---|
| **Host tools** (spec H) | Panels and a terminal in the IT-Kajigger web UI | Typed operations run by the agent service (event logs, services, printers, registry, files, processes, and the rest), and a pseudoconsole shell | Every qualified Windows device. The baseline |
| **Server desktop** (spec S) | Microsoft's Remote Desktop client through an ITKJ Remote tunnel | An ordinary Remote Desktop session on the server, signed in as a short-lived technician account, where the real Windows tools run | Windows Server with Desktop Experience, off by default, after its platform tests and the patent review |
| Attended session (spec A) | The existing ITKJ Remote session | The user's own session, with their consent | Outside Ghost Shell, never an automatic fallback |

Host tools are not a desktop. Nothing draws a Windows desktop on the device or in the viewer: the web UI renders
IT-Kajigger's own panels from typed data, and the terminal is a character stream (spec 4, Part 3). A Services
panel is IT-Kajigger's service manager, not `services.msc`, and the UI says so.

### Mechanism boundary

These hold for every profile and are tested (AT-19, AT-20). They are the reason this plan has no hidden or
alternate desktop.

- No session is taken over, made interactive, or changed back. The agent stays an ordinary non-interactive service.
- Ghost Shell creates no desktop object on the device, in any session. (A Server desktop's session and its
  desktops come from Windows' own Remote Desktop sign-in, as for any administrator.)
- Host tools capture no windows or screen, remote no window or UI Automation tree, and inject no input. Panel
  actions are typed requests; terminal input goes only to the owned pseudoconsole.
- No display driver or virtual monitor, and no change to the console's display layout.
- No guest VM, local or remote.
- No patched session limits or other undocumented session creation on client editions.

Renaming a mechanism, moving it to another session number, changing the capture API, or splitting it across
components does not move it inside this boundary (spec 4, 9). The Server desktop is an ordinary Windows sign-in,
and even so it waits for the patent review (F9).

### What is not met

Running arbitrary GUI applications on a Windows client edition, invisibly and at the same time as its user, is
not met by this design (spec 1, 17). A request for it gets an explicit "not supported here" answer (AT-21) and is
recorded on the unmet-requirements list, with three ways forward: Host tools if a panel covers the job, an attended
session, or a maintenance window. The alternatives section below lists what else was considered.

## History

- **First version (2026-11-28)**, from specification 1.0: Host tools, a Server desktop, and a disposable Guest VM
  for GUI tools on workstations.
- **Second version (2026-11-28)**: the Guest VM was dropped (too costly for a remote connection, and the tools must
  run on the device). In its place came a Ghost desktop: a separate desktop inside the user's session with
  Windows' own tools, captured per window.
- **This version (2026-11-29)**, from specification 1.1: the Ghost desktop is withdrawn. Specification 1.1 excludes
  alternate desktops in any session (spec 4, AT-19), and window capture with `PrintWindow` has no place in Host
  tools (spec 10). Host tools become the whole workstation answer, and the Server desktop stays as a gated option.

## Mapping the specification onto IT-Kajigger

| Specification role | In IT-Kajigger | Notes |
|---|---|---|
| Host agent and authorization broker (Part 1) | `kajigger-agent` service | Runs typed operations, owns workspace grants and their expiry, enforces them locally |
| Generic relay (Part 2) | The IT-Kajigger server's agent WebSocket for Host tools; the ITKJ Remote rendezvous and relay for Server desktop | The IT-Kajigger server is also the authorization and audit authority, so it sees typed operations. It does not keep terminal content by default (SEC-07). End-to-end encryption between browser and agent is decision 5 |
| Viewer (Part 3) | The IT-Kajigger web UI for Host tools; ITKJ Remote Viewer and `mstsc` for Server desktop | Host tools need no change to RustDesk |
| Technician identity (SEC-01) | IT-Kajigger users with roles; TOTP already exists | Asking for an authenticator code every time a workspace opens is a policy option, off by default (decided 2026-11-29). When it is on, a technician without TOTP is refused |

What Host tools built on (the device page's Services tab and its one-job-per-line Terminal tab were removed once
Host tools replaced them):
- `list_processes` and `process_kill`, the Software and Patching tabs, and job streaming.
- Final job frames buffered on disk and replayed after a reconnect.

## Host tools

### Tool coverage

The tools named first are the first panels. Every operation runs in the agent service on the device and goes
through documented Windows interfaces, not GUI automation (spec 7).

| Windows tool | Host tools panel | On the device | Writes in the first release |
|---|---|---|---|
| Event Viewer | **Events**: channels (including Applications and Services Logs), filtered and paged queries, event detail with the rendered message and XML. Accepts Event Viewer's own custom-view XML (QueryList), so saved views work; a view may name event channels only (one that opens a saved log file, a share, or another computer is refused) | `EvtQuery`, `EvtNext`, `EvtFormatMessage` | Clear a log (with export first); export a filtered log |
| Services | **Services** (extends today's tab): status, startup type, account, dependencies, recovery actions, the process behind it | Service Control Manager | Start, stop, restart, startup type, with the state it expects (services only: drivers and the agent's own service are refused) |
| Print Management | **Printers**: printers, queues and jobs, drivers, ports, sharing, the spooler's health, and each signed-in user's own printers | Print spooler API; a user's own printers through their tray helper | Pause, resume, cancel jobs, restart the spooler, print a test page, remove a printer (only printers the device lists; a name that is not one of them, such as a printer on another computer, is refused). On a user's own printer, job actions are made by their tray helper with their rights on the print server |
| Task Manager | **Processes** (extends `list_processes`): tree, command line, owner, CPU, memory, handles | Toolhelp, process APIs | End a process or a tree |
| Registry Editor | **Registry**: browse, search a key, values | Registry API | Write and delete with the value it expects to replace |
| File Explorer | **Files**: browse, properties, hashes | File APIs with reparse-point checks | Staged upload, download, new folder, new file, rename, delete |
| Task Scheduler | **Scheduled tasks** | Task Scheduler COM interface | Run, end, enable, disable |
| Device Manager | **Devices**: devices with problem codes, drivers, versions | Configuration Manager API | Enable, disable, rescan |
| Local Users and Groups | **Local accounts** | Net user and group APIs | Reset a password, enable, disable, group membership |
| Others | Software (exists), Updates (exists), Network (adapters, addresses, routes, DNS cache), Startup items, Shares and open files, Certificates (read), Firewall (read), Disks and volumes (read), Reliability history | Matching documented APIs | Read only at first |

Panels may use a familiar layout (a tree, a list, an actions column) but are labeled as IT-Kajigger panels and
never pretend to be the Windows tool.

### Operations

- **Every operation declares** its target, the capability it needs, read or write, side effects, timeout,
  cancellation, and rollback where one exists (spec 7).
- **Writes carry preconditions**: the service state, registry value, or file hash they expect. The agent refuses a
  write when the state has moved on (stale state).
- **Durable operation IDs**: the agent records an operation before running it. A repeated ID returns the recorded
  outcome or `outcome_unknown`, never a second run (spec 12). This builds on today's buffered final frames.
- **Workers**: explicit executable paths, validated arguments, no shell interpolation of request fields, protected
  temporary folders, and a job object with CPU and memory limits (spec 7, F7). The agent never loads the signed-in
  user's profile or uses their token.
- **Users' own printers** are the one place a user's rights are used, and only by their tray helper, which runs as
  them anyway. The agent asks it over a pipe that only SYSTEM can serve and learns who connected at identification
  level, which cannot act as them. When no tray answers, it reads the user's printer connections from the profile
  Windows already loaded. It never opens a `\\server\printer` connection itself: as SYSTEM, Windows would sign in to the
  print server as the computer, which a relay attack can use against other servers.
- **Files** are opened one folder at a time from the drive's root, each folder as itself, so no junction or symbolic
  link is followed on the way, not even one put there while the agent walks down. A link shows its target, and the
  panel goes there only when the technician opens it. Network paths and mapped drives are refused for the reason
  given for printers. Registry hives, `ntds.dit`, saved credentials, and keys are listed but never read, and the check
  runs again on the name Windows reports for the open file and on every other name it has.
- **The registry** is read and written as SYSTEM, which can change almost anything, so the panel's limits are the
  agent's. HKLM\SAM and HKLM\SECURITY hold password hashes and stored secrets: refused by name and by where a key
  really leads, so no link or merged view reaches them. A value named like a password (the automatic sign-in
  password in `Winlogon`, for example) is listed masked; its data never leaves the device, is never searched, and
  Ghost Shell never writes one, so it cannot be used to plant a password either. Before any write the agent exports
  what it replaces and checks it against the fingerprint the technician saw; a key is deleted only when its whole tree
  could be exported. The agent's own service key is never changed, and nothing above it deleted, so a write cannot
  stop the agent or take the device out of management.
- **Transfers** stream through the agent's own connection and are never stored on the server, up to 256 MiB each
  way. An upload lands in a staging file only SYSTEM can open, and moves into place only if the target is still what
  the technician saw. The audit log keeps the full SHA-256 of every file that moves.
- **Whole folders** are counted before they are deleted, and deleted only if they still hold exactly what the
  technician confirmed. The folders Windows, installed programs, and signed-in users depend on (the Windows folder,
  Program Files, ProgramData, Users and each profile, a drive's root, the agent's own folder) are never deleted, moved,
  or renamed, and whole folders inside the Windows folder are never deleted or moved. A folder holding a credential
  store is never copied or deleted. Links inside are deleted as links and never copied, so a delete or a copy never
  reaches through one.
- **Disk space** is measured on the device, with pauses that leave it to whoever is working there, by listing folders;
  no file is opened for its content. Finished scans stay on the device for up to 30 days, in the agent's data folder,
  which only SYSTEM and administrators can read: they hold the names of folders and of the largest files. Nothing is
  stored on the server. The sums follow links nowhere and count a file with several names once. They only show where
  to look: a delete from there is the same change as in the Files panel, checked against the device as it is at that
  moment.
- **Emptying** takes only Windows' temporary folder, users' temporary folders, and the recycle bin, never a folder the
  technician names. Items from the last 24 hours stay in the temporary folders, also when they were only moved there
  since (in a moved folder that was worked in afterwards, each item goes by its own times), as does anything newer
  than the scan, in use, or on the list of files that are never deleted. The recycle bin goes by when each item was
  deleted.
- **Removing a user's profile** goes by Windows' record of whose a folder is. It is refused while the user is signed
  in, while anything in the folder is open, for the profiles of Windows, services, and temporary administrator
  accounts, while a record of Windows' cannot be made out and may be of that folder, and when the profile was used
  after the technician looked. Nothing is deleted before Windows has let go of the profile, so it is either still
  whole or no longer anybody's.
- **Copies and moves** never replace anything: a copy takes its name only when it is complete, a canceled one is
  removed, and a move to another drive deletes only what it copied and found unchanged.
- **The text editor** saves through the same staged upload, expecting the SHA-256 of what it opened, so a file
  someone changed meanwhile is never overwritten. Opening a file in it is audited like a download.
- **Disruptive actions** (restarting a shared service, a driver change, a reboot, logging a user off) show an
  impact notice and need the change authorization the policy asks for (NI-03).

### Terminal

- A pseudoconsole (ConPTY) owned by the agent, streamed over the agent's WebSocket to an xterm view in the web
  UI. It replaces the device page's old Terminal tab, which ran one job per line.
- It runs as SYSTEM or as a configured account, never as the signed-in user, with bounded runtime and output.
- "Run as" offers SYSTEM (the default) or SYSTEM with the signed-in user's context (agent 0.1.17 and later, since
  2026-11-30): still SYSTEM, without their token or profile (spec 7), starting in System32 (they can write to
  their own folders, and a program run from there could load a library they planted), with the profile folder
  Windows registered for them (not a folder their own variables name, which could point at another computer) named
  in `ITKJ_USER_PROFILE` and in the note shown at start, their registry as PowerShell's `HKCU:`, and `ITKJ_USER*`
  variables for their folders. Their own environment variables
  are not taken, because they control them (PATH, the module path, and profiler variables would let them choose
  what a SYSTEM shell loads). See agent-protocol.md 11.3.
- It is a separately granted capability, because a shell can do anything: it never passes for a restricted
  operation (spec 7).
- Windows programs that open windows are refused (AT-21). The shell runs in a job object, and every half second
  the agent looks for top-level windows owned by a process in it that are marked visible and have a title bar (it
  reads the window's style, because on the service session's desktop, which is never displayed, Windows reports
  every window as not visible). Such a process is ended at once, and the
  agent writes a line into the terminal saying nothing could be shown and naming the ways forward (the matching
  panel, remote control with the user's OK, a maintenance window). Console programs and programs that run without
  showing a window (`msiexec /qn`) are unaffected, which a check of the program's subsystem alone would not allow.
  This keeps windows out of the service session's desktop as well as the user's.
- Windows 10 1809 and Server 2019 are the minimums. On Server 2016 the terminal falls back to command jobs and
  says so.
- An optional Just Enough Administration endpoint can offer a constrained PowerShell where policy wants one.

### Workspaces, leases, and revocation

- A workspace is an authorization context on the server and the agent, not a Windows session. States follow
  spec 12: Requested, Authorizing, Provisioning, Validating, Ready, Suspended, Reconnecting, Closing, Closed, Failed.
- Each grant binds the device, boot instance, workspace generation, technician, operation set, and expiry
  (default 4 hours, renewable).
- One technician holds the writer lease; others may observe if granted. Terminal input needs a live lease that
  the browser renews (5 seconds by default), so a closed tab stops input on the device even if the server
  cannot be reached.
- The writer can hand typing to an observer. The lease moves only when the observer accepts, and the change is
  audited.
- Revoke and End reach the agent ahead of other traffic. Running operations are checked again at checkpoints.
- On the device, a grant that no longer includes the terminal (also a refresh of the same generation) ends its
  running shells; a renew that arrives after the grant ran out is ignored; a close for an older generation leaves the
  newer grant open; and at most 16 workspaces are open at once.
- After a reconnect, the browser clears queued terminal input, reloads panel data, and asks for the outcome of any
  outstanding operations.
- The server enforces the grant on its own as well, not only through the agent:
  - A technician has at most one open workspace per device (a unique index); opening a new one closes the old one,
    on the agent too.
  - Workspaces are opened and used only from a signed-in browser session; API keys are refused.
  - Terminal input, the typing lease, and resizing are refused when the terminal kill switch is off, the workspace
    has no terminal, or the terminal has ended. Switching the terminal back on re-sends the grant to open workspaces.
  - After a policy, assignment, role, or approval change, open workspaces keep only what the device's policy still
    allows: panels, write access, terminal, and at most the policy's length from now. A narrowed grant goes to the
    agent as a new generation. A workspace closes when the policy turns Ghost Shell off or the device is no longer
    approved. Nothing is ever added to an open workspace.
  - The open dialog lists the client's open tickets only to technicians who may see tickets.
- Audit: every operation, launch, transfer, and state change is recorded with `a.Audit` and in the device's
  activity feed. New writes are refused when the audit write fails; End and cleanup never are (SEC-08).
  Keystrokes and terminal output are not stored by default.

## Server desktop

Unchanged in design from the earlier plan, and off by default until F2, F3, F4, and F9 pass (spec 8).

- **Preflight**: Server edition with Desktop Experience, RDP listener with network-level authentication, a
  firewall rule admitting 3389 from loopback only, Session Host role and licensing state, and capacity. With no
  Session Host role there are two administrative sessions; when both are taken the request fails with
  `SessionUnavailable`, and nobody is asked to disconnect. Domain controllers are refused unless a deployment
  configures a delegated domain account.
- **Setup** (turning on RDP, adding the loopback rule) is a separate audited job an administrator runs on purpose
  (spec 16).
- **Account**: a local account `itkj-gs-<random>` per workspace with an expiry, Remote Desktop settings with drive
  and printer mapping off, deleted with its profile at close.
- **Binding**: boot ID, Windows session ID, account SID, logon time, and workspace generation. Session events from
  the agent service drive the lifecycle; a disconnected session is logged off after 15 minutes.
- **Transport**: an ITKJ Remote tunnel to `127.0.0.1:3389` only, opened by the viewer, which starts `mstsc` with
  redirection off and a credential that is deleted after sign-in.

### Changes to RustDesk (Server desktop only)

Host tools change nothing in the fork. All of these wait for the Server desktop to be approved.

| # | Change | Where |
|---|---|---|
| H1 | Permission defaults: done (client patch 0028) | `src/itkj.rs` |
| H2 | Tunnel allow list per session: a tunnel opens only to the target the agent granted (`itkj-ghost-grant`), matched by the session's audit reference; the `RDP` shorthand resolves to the granted target; checked on every multiplexed `open` | `connection.rs` `connect_port_forward_if_needed`, `normalize_port_forward_target`; `port_forward_mux.rs` |
| H3 | A Server desktop connection is a tunnel and nothing else: any other login is refused for its grant | `connection.rs` login handling |
| H4 | Server desktop sessions are left out of session selection (`itkj-ghost-sessions`), so ordinary remote control can never land in one; `share_rdp` becomes a policy setting, default off | `src/platform/windows.rs` |
| H5 | No connection window on the user's desktop; the tray helper shows a notice that takes no focus | `connection.rs` `try_start_cm` |
| H6 | Reports name the connection kind and target | `src/hbbs_http` |
| V1 | `itkj-remote-viewer://ghost/...` link that opens an RDP tunnel, with the same server and key pinning as `connect` | `flutter/lib/common.dart`, `src/core_main.rs`, `src/itkj.rs` |
| V2 | The workspace credential is redeemed once, stored with `CredWriteW` for the logon session, and deleted after sign-in or 60 seconds; never `cmdkey` on a command line, never saved in peers | `src/port_forward.rs` `run_rdp` |
| V3 | `mstsc` starts from a generated, signed `.rdp` file with clipboard, drive, printer, smart card, audio capture, camera, USB, and WebAuthn redirection off | `src/port_forward.rs` |
| V4 | Labels: ghost icon, device, "Server session", account and privilege, time left, End | Flutter port-forward page |
| V5 | Ghost icon asset | `remote/client/assets` |
| S1 | `Perm::bitmap` denies unless set: done (server patch 0006) | `src/itkj.rs` |
| S2 | Token `mode`: a `ghost` token is accepted only for RDP and port-forward connections, a `remote` token never for them | `src/itkj.rs`, `src/rendezvous_server.rs` |

## Changes outside RustDesk

### Agent

- Typed operation providers for the panels above, each with its declaration, preconditions, and limits.
- The pseudoconsole terminal and its lease.
- Workspace grants with local expiry, durable operation records, and reconciliation at startup.
- Staged transfers (`TransferArtifact`): through the server, size- and hash-checked, authorized after path
  resolution.
- The tray helper's notice to the device's user, when policy asks for one: "<MSP> is working on this computer in
  the background", the ticket, and the technician. It is an ordinary Windows notification that takes no focus
  (Windows decides how long it stays on screen), and the tray icon's tooltip says so until the workspace closes.
- Server desktop provider (later): preflight, setup job, account, binding, lifecycle, cleanup.
- New protocol messages `ghost` (server to agent: `open`, `renew`, `close`) and `ghost_state`, the new job kinds,
  terminal frames, and a `ghost` section in policy, all documented in agent-protocol.md.

### IT-Kajigger server

- `ghost_workspaces` table: ID, generation, device, technician, profile, purpose, grants, state, expiry, lease
  holder, binding, cleanup status.
- API under `/api/v1/rmm`: create, inspect, renew, close; run an operation; terminal stream; transfer; active
  workspaces for administrators with revoke. Errors per spec 14: `UnsupportedEdition`, `EntitlementUnverified`,
  `SessionUnavailable`, `OwnershipMismatch`, `ControlExpired`, `PolicyDenied`, `ResourceBudgetExceeded`,
  `CleanupIncomplete`.
- Policy: Ghost Shell on or off, which panels and which writes, terminal allowed and as which identity, impact
  notices and change authorization, how the device's user is told (nothing by default, or a tray notice), session
  limits, Server desktop on or off.
- Kill switches per provider and per Windows build (spec 16); turning off the Server desktop leaves Host tools up.

### Web UI

- A **Ghost Shell** button on the device page (lucide-react's `Ghost` icon) opening `/devices/:id/ghost` and
  `/c/:clientId/devices/:id/ghost`.
- Header: device, state, client, OS, who is signed in on the device, the account the work runs as, Renew, End.
- Panels as listed, the terminal, and "Open Server desktop" on servers that qualify; otherwise a reason.
- **RMM › Ghost Shell workspaces**: open workspaces across clients (administrators can revoke any), recent Ghost
  Shell activity, and for administrators the kill switches and the unmet-requirements list. The Ghost Shell policy
  section lives with the other policy sections in Automation › Policies. The Server desktop setup job runs from the
  device page.

## Alternatives considered

Ways to get closer to "real Windows tools" without a desktop on the device. Each is judged against the mechanism
boundary above; anything new still goes into the F9 review package before release.

| Alternative | How it works | Advantages | Drawbacks | Verdict |
|---|---|---|---|---|
| **Open in my own tools** | The agent exports an artifact and the technician opens it in Windows' viewer on their own computer: an event log archived with its display information (`wevtutil epl` then `wevtutil al`) in Event Viewer, a registry key export, a Performance Monitor capture (`.blg`) of a data collector set, an `msinfo32` report, a `gpresult` HTML report, a crash dump in WinDbg | Microsoft's own viewers with full fidelity; no GUI on the device; works on Home and Server Core; fits staged transfers | A snapshot, not live; read only; the technician needs Windows; artifacts can hold sensitive data, so they are audited and expire | **Recommended** as an action on the panels |
| **Generic CIM panel** | One engine renders allow-listed CIM classes as tables (printers, print jobs, devices, tasks, shares, adapters, reliability records) and allow-listed methods as actions | Broad coverage quickly; still typed data | WMI can be slow and spike `WmiPrvSE`; some classes do harm (`Win32_Product` triggers installer repairs, never allowed); each method's side effects must still be declared; generic tables are less pleasant than built panels | **Recommended** for the long tail behind the built panels |
| **Text tools in the terminal** | Full-screen text tools in the pseudoconsole: `Out-ConsoleGridView` (Microsoft's ConsoleGuiTools module for PowerShell 7), `sconfig` on Server, `diskpart`, `netsh` | Interactive and fast, a character stream only, works on Server Core | Not GUI, keyboard only, and it is the full shell capability | **Included** with the terminal |
| **Silent runs** | Installers and fixes with their unattended switches, as jobs | Most installs and updates need no GUI at all | Not every program has silent options; failures say less | **Included** (existing jobs) |
| **Per-application adapters** | Typed operations for common line-of-business programs' settings, services, and data folders | Covers what clients actually ask for | One adapter per program, and each needs upkeep | **Later**, driven by tickets |
| **Microsoft remote management over a tunnel** | The session grants a tunnel to the device's own WinRM only; the technician uses Windows Admin Center or PowerShell remoting from their computer | Microsoft's tools, live and writable; no desktop on the device | WinRM is off on workstations, and turning it on changes the device. Local accounts get filtered tokens over the network, and lifting that weakens a security control for every remote sign-in, so it needs domain accounts or a constrained endpoint. A raw protocol tunnel is not a typed channel (spec Part 2), the technician needs Windows, and Admin Center's own installation rules need checking | **Not now**; reconsider for domain clients |
| **Jump host** | A Server desktop on the client's own domain server, running the Windows tools against workstations over the network with domain sign-in | The real tools against every domain workstation, live, nothing installed on the workstations | Only for clients with a domain and a server; waits on the Server desktop's review; workstations need remote-management firewall rules and services (Remote Registry is off by default); no help for workgroup or cloud-only clients | **Later**, as a use of the Server desktop |
| **Nobody at the console** | When nobody is signed in, an ordinary remote session signs in at the console | Any GUI program works | Visible on the monitor; only when nobody is signed in; the user's return switches the technician out. A maintenance window (spec A), not Ghost Shell | **Existing remote control**, by policy |

Rejected, because they cross the mechanism boundary or the noninterference contract:

- **A separate desktop in the user's session** (the second version's Ghost desktop): an alternate desktop, which
  spec 4 excludes in any session, and window capture, which spec 10 keeps out.
- **A desktop in the service session**: the excluded mechanism itself.
- **A virtual display or a moved monitor**: changes the console's display layout (NI-01).
- **Concurrent Remote Desktop on client editions** (patched session limits): unsupported, and the specification
  rejects it (spec 3).
- **Remoting real windows through UI Automation**: a remote widget tree (AT-20).
- **RemoteApp on a client edition**: still the one session, so the user is disconnected.
- **Any VM**: removed from the specification.

## Resource use on the device

Estimates, not measurements; phase 0 measures them against spec 15's targets (under 5 percentage points of CPU
while idle, under 10 percent slowdown of a foreground benchmark while working). Nothing runs while no workspace is
open.

| While open | Memory | CPU | Disk | Network |
|---|---|---|---|---|
| **Host tools** | Nothing new for panels (the agent is already running). The terminal: about 10 MB for Command Prompt, about 100 MB for PowerShell | Brief, per operation, inside job-object limits; event queries are paged on the device | None; staged transfers use a temporary folder that is deleted | A few KB per operation |
| **Server desktop** | 150 to 300 MB for the session with its Explorer shell, plus the tools | Like any administrative Remote Desktop session | A profile, 50 to 150 MB, deleted at close | Under 1 Mbps idle |

## Order of work

Following spec 16.

| Phase | Content | Rough size |
|---|---|---|
| 0 | The permission fix (done). F0 provenance ledger (public Windows documentation only; nothing from other vendors' binaries), F1 edition matrix, F3 console sentinel harness (records foreground window, cursor, input desktop, display layout, clipboard sequence), F4 and F5 tests for the first operations, F7 resource measurements, and the F9 review package (diagrams, process and session identities, message schema, lifecycle traces) | 1-2 weeks |
| 1 | Host operations in the agent: providers for Events, Services, Printers, Processes, Registry, Files; durable operation IDs and preconditions; workspaces, grants, revocation, audit on the server | 5-7 weeks |
| 2 | The workspace in the web UI: panels, the pseudoconsole terminal, writer and input leases, reconnect handling, "open in my own tools", then the remaining panels and the CIM engine | 4-6 weeks |
| 3 | Server desktop, only after the Server-specific F9 disposition and platform tests; off by default | 3-5 weeks |
| 4 | Nothing planned. Any capture or display extension needs a measured unmet need and every review again | — |
| 5 | Rollout: the lab, one consenting client, then rings of 1, 5, 25, and 100 percent of devices, at least seven days each | — |

Sizes are for one engineer who knows this code, before review and testing, and are estimates.

## Decisions to make

1. **Accept that arbitrary GUI programs on workstations are unmet** and handled by an attended session or a
   maintenance window (spec 17), with Host tools and "open in my own tools" covering the administration tools.
2. **Terminal identity**: SYSTEM (proposed, like the agent's scripts) or a configured account; and whether a
   constrained PowerShell endpoint is the default.
3. **Which writes ship first** in each panel, and which need a second approval.
4. **What the device's user sees**: decided 2026-11-29 that it is nothing by default, and a tray notice when the
   policy turns it on. An Accept prompt is still open. Administrators always see active workspaces.
5. **End-to-end encryption between browser and agent** (spec Part 2, "where practicable"): later hardening, or
   now. With it, the server routes payloads it cannot read and audits only metadata.
6. **Server desktop**: whether to pursue it at all, and the account model (short-lived local account or the
   technician's domain account).

## Acceptance

Spec 15 applies; the tests that matter most for this plan:

- AT-01 Noninterference: a person or script works at the console through 100 workspace cycles of every panel and
  the terminal. Nothing workspace-caused changes the foreground window, cursor, input desktop, display layout,
  lock state, or clipboard.
- AT-19 Mechanism exclusion: traces of open, use, and close show no session interactivity change, no desktop
  created, no display driver, and nothing reversed at close.
- AT-20 Viewer rendering: only typed data and terminal streams cross the Host tools channels; no window capture, no
  widget tree, no input injection.
- AT-21 GUI requirement gate: asking for an arbitrary GPU program on a workstation gives an explicit unsupported
  result, with no VM or session workaround.
- AT-13 and AT-15: replayed, stale, cross-tenant, and expired requests, reparse-point races, and oversized
  payloads are refused and audited; no mutation runs twice.
- AT-14: kill the agent, the server connection, and the browser in every state; after restart no grant, worker,
  or terminal is left, and nothing that is not Ghost Shell's is touched.
- AT-16: resource targets met under a named foreground workload.
- Server desktop, if enabled: AT-02 to AT-05, AT-12, and the earlier tunnel and token refusals.
