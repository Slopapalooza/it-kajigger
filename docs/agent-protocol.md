# IT-Kajigger agent protocol (v1)

This is the contract between the endpoint agent (`agent/`, Rust) and the server (`server/internal/rmm`, Go).
Change both sides together and keep this file current.

All agent traffic goes to `{server}/agent/v1`. The agent only makes outbound connections. JSON everywhere,
`snake_case` keys, timestamps in RFC 3339 UTC, sizes in bytes.

## 1. Enrollment

`POST /agent/v1/enroll` (no auth; the deployment ID or enrollment token is the credential)

```json
{
  "deploy_id": "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10",
  "reenroll": false,
  "previous_key": "kjd_42_<43 url-safe chars>",
  "earlier_keys": [],
  "machine_id": "stable id (Windows: MachineGuid from HKLM\\SOFTWARE\\Microsoft\\Cryptography)",
  "hostname": "BLUE-APP01",
  "os_family": "windows",
  "os_name": "Windows 11 Pro", "os_version": "25H2", "os_build": "26200.1234", "arch": "x86_64",
  "agent_version": "0.1.0",
  "role_hint": "workstation | server",
  "is_virtual": false, "manufacturer": "Dell Inc.", "model": "OptiPlex 7010", "serial": "ABC123", "domain": "corp.local"
}
```

Response `200`:

```json
{ "device_id": 42, "device_key": "kjd_42_<43 url-safe chars>", "approval": "approved | pending", "claim": false, "server_time": "...",
  "signing": { "install_trust": false, "publishers": [ ... ], "list": { ... } }, "it_folder": "%ProgramData%\\ITKJ" }
```

- `signing` is the publisher list of section 10, so `itkj-agent install` pins it before the agent first connects.
- `it_folder` is the IT folder for the device's client (section 15.1), which `itkj-agent install` creates and locks
  before the service starts. The server leaves it out when it cannot read it; the agent then gets it with its policy.
- The request carries exactly one of `deploy_id` and `token`:
  - `deploy_id` is the deployment ID of a client root or a folder: a GUID that every client and folder has, which never
    changes and is not a secret. A client root's ID places a new device by its class (the deepest folder whose
    `auto_classes` lists it, else the client root); a folder's ID places it in that folder. New devices are approved
    or wait for a technician by the client's approval setting.
  - `token` is an enrollment token (`kje_...`), from installations made before deployment IDs. Tokens keep working
    until they are revoked; a `token` that is a GUID is read as a `deploy_id` (older agents installed with
    `--token <deployment ID>`).
- `reenroll` is `true` when the agent enrolls again on its own, after `unknown_device` (below), and absent for an
  installation. The server refuses it (`device_removed`) for a device a technician removed, so a removed device does
  not come back by itself; an installation enrolls it again and clears the removal.
- `previous_key` is the device key the agent holds, or held last, and `earlier_keys` the ones before it, newest first:
  the proof of which device this computer is (section 1.1). Both are left out when the agent has none; the server
  looks at four keys at most. Agents before 0.1.44 never send them.
- **New clients and approval.** The client's approval setting (`clients.device_approval`) decides whether a new device
  waits for a technician; a pending device gets no policy, jobs, or library files until it is approved. A new client
  starts with the server's `client_defaults` setting: manual approval on servers installed from 0.1.24, automatic on
  servers that had clients before (an administrator changes it on any client's settings page). A deployment ID is not a
  secret, so with automatic approval anyone who has it can add an approved device to the client.
- **A known device keeps its key.** An enrollment for a device the server knows gets a new key for it only with proof;
  any other waits for a technician (section 1.1).
- **Enrollment bounds** (review B-05). A source address may add 200 new devices an hour, and a deployment ID (or an
  enrollment token) 1000; an enrollment beyond either is answered `429` with code `rate_limited`, which agents retry
  later. Only new devices count; enrollments that wait for a technician have limits of their own (section 1.1), and an
  enrollment that proves the device's key has none.
- **Size and time.** The request is at most 64 KiB (an agent sends a few KiB) and has 10 seconds to arrive. A larger one
  is answered `413` with code `too_large`, a slower one `408` with code `request_timeout`, and the connection is closed.
  Agents try again later, as after any answer that is not a refusal.

- Errors use `{ "error": "...", "code": "..." }` with status 401/403: `invalid_deploy_id`, `device_removed`,
  `invalid_token`, `token_expired`, `token_exhausted`. The agent does not retry any of them with the same value, with
  one exception (agent 0.1.41 and later): `invalid_deploy_id` in answer to its own re-enrollment (`reenroll: true`,
  with a deployment ID). The server may have been restored from a backup taken before the client was created (below),
  so the agent keeps the ID and tries again every 6 hours for 30 days from the first such refusal
  (`reenroll_refused_since` in `state.json`), then gives the ID up.
- **After a server restore** (docs/self-update.md, section 7) the database is back at the backup's time. Agents enrolled
  or given a new key after it get `unknown_device` and enroll again by themselves. For the two cases that would refuse
  them, the server relaxes its rules for a while after the restore (`settings` key `restore.last`) and lists the
  agents on Administration > Server backups:
  - A device removed before the backup (possibly installed again since): for 14 days its own re-enrollment is accepted
    despite the removal, if the removal is older than the backup. A removal made after the restore holds.
  - A deployment ID the server does not know (a client created after the backup): for 30 days the server lists the
    agents' re-enrollments with it. An administrator can give the ID to a client (`deploy_id_aliases`); its agents
    then enroll into that client's root on their next try and take the client's own ID from the `welcome`.
- Enrolling a `machine_id` that already exists under the same client is an enrollment for that device (section 1.1): it
  keeps the same `device_id` and, once proven or accepted, rotates the key. The exception is a request that evidently
  comes from another computer: both have serial numbers and they differ, or that device's
  agent is connected (or was in the last two minutes) under another host name. Computers installed from one disk image
  can share a machine ID; such a computer gets a device of its own, stored under `<machine_id>#host:<host name>`, and
  finds it again when it enrolls later (by that name, or by the device's current host name after a rename). This is
  settled before any key is looked at, so such a computer gets its own device even with a key copied to it.
- **Disk images with an installed agent.** A device key proves the device, not the hardware. If an image holds an
  installed agent, a computer made from it acts as the device when it connects with the copied key, which needs no
  enrollment, or when it enrolls with that key and nothing shows that it is another computer (above): the serial
  numbers are equal or missing, and the device's agent is neither connected nor was in the last two minutes, or has the
  same host name. Before making the image, run `itkj-agent uninstall --forget`: then there is no key in it, and each
  computer enrolls when the agent is installed on it.
- The agent stores `device_id`, `device_key`, the server URL, and what it enrolls with in
  `%ProgramData%\ITKJ\Endpoint Agent\agent.json`. The key (and an enrollment token) is protected with DPAPI (machine
  scope) and the file ACL allows only SYSTEM and Administrators. Every `welcome` names the deployment ID of the device's
  client (section 2); the agent keeps that one and drops an enrollment token it holds, so agents installed with a
  token move to the client's deployment ID.

Every later request sends `Authorization: Bearer <device_key>`. The server reads the device id from the key
(`kjd_<id>_<secret>`) and compares a SHA-256 hash. `401` with code `unknown_device` means the server does not take the
key (the device was deleted, its key was replaced, or the server was restored from a backup): the agent stops retrying
with that key, keeps it as proof, and enrolls again with its stored deployment ID (or enrollment token),
`reenroll: true`. When it holds neither, or the server refuses, it keeps running idle until it is installed again.
`403` means the key is known but may not do this: code `pending` while the computer waits for a technician, `rejected`
when a technician rejected it (section 1.1). The agent keeps the key and tries again later.

### 1.1 Proving which device it is

The machine ID and host name can be read by any user of a computer, and a deployment ID is not a secret, so they do not
show that an enrollment comes from the device they name. A device key does.

**Proof.** An enrollment for a known device replaces its key at once, and closes the connection of the agent before it,
when it offers (`previous_key`, `earlier_keys`)

- the device's current key; or
- the key before it, while the current one was never used (the answer with the new key was lost on the way).

It needs no proof when the device's record is less than an hour old, no agent ever connected with its key, and it has
the approval and the folder that this enrollment would give a new device: an installation that was cut short simply runs
again.

**After an uninstall** the key is proof for 30 days and nothing else. `itkj-agent uninstall` calls
`POST /agent/v1/uninstalled` with the device key (agent 0.1.44 and later), and the server ends the key: it answers a
connection or any other request with it `401` `unknown_device`, as for a key it does not know, and closes the connection
that is open with it. As `previous_key` or in `earlier_keys` the key still counts until 30 days after that call, by the
server's clock. After that it proves nothing, whoever still has it. An agent that comes back with an ended key (the
computer was restored to an earlier state) therefore enrolls again by itself within the 30 days, and waits for a
technician later. A server restored to a backup from before the uninstall does not know of it: there the kept key is the
device's again, and opens connections as well.

**Without proof** the enrollment waits for a technician. The device is unchanged: its key stays valid, its agent stays
connected, and its record, inventory, and approval are not touched, whatever the client's approval setting says. The
answer is a normal one with `"approval": "pending"` and `"claim": true`, the device's `device_id`, and a key of the
waiting computer's own. That key opens the WebSocket and nothing else: every other request gets `403` with code
`pending`. On the connection the server answers `hello` with a `welcome` with `"approval": "pending"` and
`"claim": true`, and sends pings. The `deploy_id` in that `welcome` is the one of the client the computer enrolled for,
also after a technician moved the device to another client. The server sends no policy, jobs, files, or remote control
requests, no lockdown state (`isolation_desired` is left out, so a computer in lockdown stays in it), and ignores what
the agent sends, except whether the computer is in lockdown (`isolation_actual` in `hello`).

What the agent does: it runs as any agent that waits for approval (section 2.2), logs why, and `itkj-agent status` and
the installer say that a technician has to accept the computer on the device's page. Agents before 0.1.44 ignore
`claim` and show a pending approval.

**What technicians see.** The device's page lists each waiting computer: host name, serial number, model, Windows
version, domain, and internet address beside the device's, which of them are the same, when it enrolled, whether it is
connected, and until when the device had the key it offered, if it ever had it. The device gets one alert (kind
`enroll_claim`): moderate, or major when the device's own agent is connected at the same time, since then there are two,
or when the device is in lockdown and a computer that waits is not or is not connected ("Lockdown" below).
A technician who may manage devices decides:

- **Accept.** The waiting computer's key becomes the device's. The connection of the agent before it ends, with open
  remote sessions and Ghost Shell workspaces. The device's approval stays as it is. The antivirus report of the agent
  before it is dropped, because it says nothing about this computer: the device counts as not having reported until the
  accepted agent sends its own. When none came two hours after it connected, the `av_health` alert follows, but not for
  an agent up to 0.1.43, which sends none while Defender is off (section 4.4). What the agent before it reported about
  configurations is dropped too (16.34), and missing updates count from the decision. The stored local administrator
  passwords stay (16.21), since this may be the same Windows: they are those of the computer before until the accepted
  one rotates its own.
- **Reject.** The key is answered `403` with code `rejected` from then on. Installing the agent again makes a new
  request.
- **Add as a separate device**, offered when the host names differ. The key is answered `unknown_device`, and the
  agent's own re-enrollment creates a record for that host name.

The first decision counts. Someone who decides about the same computer at the same moment, or on a page that was not
reloaded, gets `409` with who decided what. Removing the device drops its waiting computers too: they are refused
(`device_removed`) until the agent is installed on them again.

**Lockdown.** The order for a lockdown (section 4.1) belongs to the device's record; the firewall rules are on a computer.
An installation can part the two. After a reset of Windows the rules are gone, and the computer usually has a new machine
ID: it enrolls as a new device, which is not in lockdown. The server does not lock it down by itself. The order stays with
the device's record, and an alert tells technicians where a computer may be out of it:

- A computer that proves to be the device or is accepted as it gets the device's lockdown with the next `welcome`
  (`isolation_desired: true`). When the record orders none, a lockdown the computer still has ends there.
- A computer that waits, was rejected, or became a separate device is not under the device's lockdown. The device's page,
  the alert, and the record of the decision say so, also when the lockdown is ordered or released while a computer
  waits.
- When an agent connects to a new record for the first time and says in `hello` that it is in lockdown, the server
  takes that over as the record's order, also before the device is approved, instead of releasing it. The computer was
  in lockdown as another device: it became a separate one, or its record was removed or lost in a restore. An
  approved device gets the critical `lockdown` alert, and a technician releases it.
- The critical alert `lockdown_lost` (kind `lockdown`) on a device that is ordered to be in lockdown says that this may
  not hold any more. It is resolved when the device is in lockdown again or released. It is raised
  - after `POST /agent/v1/uninstalled`, since an uninstall releases the computer first;
  - when a new device of the same client has the serial number of the device (in the enrollment, or in the first inventory
    that names one). It links both devices. There is no alert while the device is connected, or when the serial number
    does not tell one computer from another: it is missing, a text the manufacturer never replaced or digits like `00000000`,
    also on another device that is connected, on more than three devices besides the new one, or a virtual machine's;
  - when a computer got a record of its own because it reports the device's machine ID under another host name, the
    device is not connected, and the serial numbers do not differ.

  One new device raises it once. During maintenance and before the device's approval it waits, and it comes when that ends.
  Nothing is noticed when an agent up to 0.1.43 is uninstalled or `uninstall --forget` is used, until the computer enrolls
  again, nor when the computer enrolls for another client.

**Limits.** At most 5 computers wait for one device, and at most 3 of them from one source address (for IPv6, one /64
network). An address that has 3 replaces its own that has been silent longest, never one that is connected. When all 5
places are taken, a computer from another address gets the place of one from the address with the most, even of a
connected one, if its own address then still has fewer than that one had; failing that, the place of one of its own
address that is not connected, or of any that has been silent for an hour. A source address may make 200 such
enrollments an hour, and 20 for one device. Beyond any of this the answer is `429` with code `rate_limited`, and the
agent tries again later. Many enrollments from one address therefore never keep a computer at another address from
waiting. A computer that waits and enrolls again with its waiting key goes on with the same request. A request without
contact for 7 days is dropped (a returning agent enrolls again), a decision after 90.

**Keeping the proof** (agent 0.1.44 and later). The agent stores its last three approved keys besides the current one,
sealed like it. The key of a computer that waits is not one of them until an approved `welcome` confirms it.

- An update changes no key and does not enroll.
- An installation over an existing one takes the keys from `agent.json`. They go only to the server they belong to,
  and never from an https address to one without it.
- `itkj-agent uninstall` has the server end the key (above) and then leaves it in
  `%ProgramData%\ITKJ\Endpoint Agent\reinstall.json`, sealed, in a folder only SYSTEM and Administrators can read. The
  next installation uses it if the machine ID, the host name, and the server are the same, and deletes the file when it
  completes. Without another installation the file stays, because nothing of the agent is left to delete it, but after
  30 days the server accepts the key in it for nothing. If the server does not confirm (it cannot be reached within 20
  seconds, is older, or does not know the key), nothing is left, and a technician decides about a new installation.
- When it left the key, the uninstall also keeps the record of what configurations changed on the computer (16.32), which
  it does not undo, in `configurations-kept.json` in the same folder: with the server, the machine ID, and the device ID of
  the key. Left out are the values from before a configuration that may be a secret, and what protects Wi-Fi passwords. A value that a
  configuration itself wrote stays in it, as it stays in the registry, so only SYSTEM and administrators can read the file. An installation that found no key it may use, and replaces no other
  installation, deletes the file. Otherwise the agent takes the record up at its first pass, which waits for an approved
  `welcome`, if server, machine ID, and device ID are the same, and deletes the file. So
  - a computer that waits keeps the file unused, and goes on with it once it is accepted;
  - a rejected one keeps it unused, too, for an installation that is accepted after all, until the agent is uninstalled;
  - one that became another device, or a separate one, deletes it and starts with an empty record;
  - so does an agent that has changed something already.

  An agent up to 0.1.43 leaves the file alone. A computer without one starts with an empty record.
- `uninstall --forget` leaves no file and does not call the server; use it on a computer that becomes a disk image or
  goes to someone else. An uninstall the server orders does the same.
- After a reset of Windows, a new disk, or a reinstall with an older agent there is no proof. A technician decides if the
  computer still has its machine ID; with a new one, as usual after Windows was installed anew, it is a new device.

**While the server is updated** to the first version with these rules, connected agents reconnect with the keys they
have. An agent that enrolls again in that time, because its key was replaced or the server was restored, waits for a
technician if it is older than 0.1.44, or if it offers a key the server never had.

## 2. WebSocket session

`GET /agent/v1/ws` upgraded to a WebSocket. Text frames; each frame is one JSON object with a `type` field.
Maximum frame size is 4 MiB. Unknown `type` values and unknown fields must be ignored by both sides. A frame of a known
`type` that the agent cannot read (a field of the wrong type, a required field missing) is ignored too; the agent
logs a warning naming the type, never the content. The agent sends nothing larger than 4 MiB, and a frame it cannot
write within 30 seconds plus one second per 4 KiB ends the connection (it reconnects with the usual backoff).
In a frame from the agent, and in the signed statement inside `jit_up`, the server reads a number of 1e30 or more as null
and one closer to zero than 1e-30 as 0.

The agent reconnects with exponential backoff (2 s doubling to 5 min, with jitter). The delay starts over at 2 s only
after a connection that stayed up for a minute past its `welcome`, or that the agent itself ended on purpose (a move
to another address, a reconnect to announce the JIT module); an enrollment, or a connection that is welcomed and then
dropped, does not reset it (agent 0.1.42 and later). If no frame arrives for 3 heartbeat intervals (on the agent's side
at least 90 seconds, above the server's 30-second ping interval), either side closes the connection. The inventory a
connection started ends with it.

### 2.1 Agent to server

**`hello`** (first frame after connect)

```json
{ "type": "hello", "agent_version": "0.1.0", "os_family": "windows", "hostname": "BLUE-APP01",
  "policy_version": 7, "isolation_actual": false, "safe_mode": false, "server_url": "https://rmm.example.com",
  "capabilities": ["script", "choco", "windows_update", "defender", "lockdown", "tray", "run_as_user", "remote", "ghost",
                   "ghost_user_context", "ghost_files", "ghost_files_tree", "ghost_files_scan", "ghost_files_saved",
                   "ghost_files_create", "snmp_relay", "bitlocker_enable", "software_icons", "desktop_preview", "server_address", "software_replace", "choco_business",
                   "file_library", "script_fields", "jit", "configurations", "config.wifi", "config.browser", "config.taskbar"] }
```

The server only sends a message that depends on a capability to an agent that announced it. `ghost` (section 11)
is such a message; an agent without the capability never receives one. `ghost_user_context` (agent 0.1.17 and later)
means a terminal can be opened with `context: "user"` (section 11.3). `snmp_relay` (agent 0.1.19 and later) means the
agent can relay SNMP traps (section 12). `bitlocker_enable` (agent 0.1.19 and later) means the agent reports
`readiness` in the `encryption` section and runs the `bitlocker_enable` job (section 3.2); the server sends that job
only to an agent that announced it. `software_icons` (also 0.1.19) means software items carry `icon` and the
agent answers `software_icons_wanted` (section 2.4). `desktop_preview` (also 0.1.19) means the agent takes
desktop previews when its policy asks and answers `desktop_preview_request` (section 13). `jit` (agent 0.1.24 and
later) means the agent relays for the JIT admin module's broker (section 14): it is in the list when the agent's relay
is linked to the broker or the module is installed at the time of `hello`. When the broker first links after a
`hello` without it (the module was just installed), the agent closes the connection once and reconnects, so the next
`hello` carries it. Unlike the other capabilities it is not in every `hello` of a given agent version.
`server_address` (agent 0.1.26 and later) means the agent moves to the server's https address when told
(section 2.5); `server_url` (also 0.1.26) is the address the agent uses, which the server keeps per device.
`ghost_files` (agent 0.1.32 and later) means the agent has the Ghost Shell Files panel: the `files.*` operations and
the `ghost_file` transfers (section 11.4). The server offers the panel only on agents that announced it.
`ghost_files_tree` (the release after 0.1.34) adds whole folders, copies, and moves to it: `files.summary`,
`files.delete` with `recursive`, `files.copy`, `files.move`, `files.jobs`, and `files.cancel`. The server refuses
those (409 `AgentTooOld`) for an agent that did not announce it: an older one would refuse them, and would read a
recursive delete as a plain one.
`ghost_files_scan` (agent 0.1.48 and later) adds the disk space scan, emptying temporary folders and the recycle
bin, and removing user profiles: `files.scan`, `files.scan_status`, `files.scan_list`, `files.scan_largest`,
`files.scan_places`, `files.scan_cancel`, `files.empty`, and `files.remove_profile`. The server refuses those the same
way for an agent that did not announce it.
`ghost_files_saved` (agent 0.1.49 and later) means the device keeps its finished disk space scans: `files.scan_open`,
`saved` in `files.scan_status`, and the nightly scan (`disk_scan` in the policy, section 11.4).
`ghost_files_create` (agent 0.1.50 and later) adds `files.create_folder`, which the server refuses the same way for an
agent that did not announce it. A new, empty file is a `files.upload` of 0 bytes, which every agent with the panel takes.
`software_replace` (agent 0.1.34 and later) means the agent runs the `software_replace` job (section 3); the server
creates that job only for an agent that announced it, or, while the device is offline, whose last reported version is
0.1.34 or later. `choco_business` (agent 0.1.35 and later) means the agent applies the `chocolatey` settings that
Chocolatey jobs carry (section 3); older agents ignore them. `file_library` (agent 0.1.38 and later) means the agent
keeps the IT folder and library files (section 15): it reads the policy's `library` section, the `files` of `script`
jobs, and runs `library_fetch`. The server sends jobs that name library files only to agents that announced it.
`script_fields` (agent 0.1.44 and later) means the agent gives scripts the custom field values in a `script` job's
`fields` (section 3). The server leaves `fields` out for an agent without it, which would ignore them.
`configurations` and `config.<type>` (agent 0.1.44 and later) mean the agent applies configurations (section 16).

`safe_mode` is true when the agent runs with `--safe` (development): it reports inventory and runs scripts but
refuses anything that changes system protection or installs software (see section 5).

**`heartbeat`** (every `heartbeat_seconds`, default 60; the server refuses a policy below 15)

```json
{ "type": "heartbeat", "ts": "...",
  "metrics": {
    "cpu_percent": 12.5, "mem_total": 17179869184, "mem_used": 9126805504, "uptime_seconds": 86400,
    "volumes": [ { "name": "C:", "label": "Windows", "fs": "NTFS", "total": 510000000000, "free": 210000000000 } ],
    "net_rx_bps": 12000, "net_tx_bps": 4000,          // bits per second
    "logged_in_users": ["CORP\\jsmith"], "last_user": "CORP\\jsmith",
    "reboot_pending": false, "idle_seconds": 754
  },
  "isolation_actual": false }
```

Each volume's `name` is its mount point without a trailing separator (`C:`, `D:\Mounts\Archive`, `/`). The server keys
per-volume settings on it (volumes a technician takes out of disk space monitoring), so it must stay the same from one
heartbeat to the next. The agent leaves out volumes Windows reports as removable (most USB flash drives).
A value in `metrics` of another type than above counts as not reported, and so does a volume without `name`, `total`, or
`free`. The rest of the heartbeat counts.

`idle_seconds` (agent 0.1.49 and later): how long ago anyone last used the device, as of this heartbeat. It is that of
the signed-in session used last. The agent leaves it out when nobody is signed in, and when it does not know the idle
time of a session someone is connected to, because that person may be working. Where it comes from:

- The session at the console: from a program inside it (`GetLastInputInfo`), because Windows gives the service only the
  time that session was connected. The tray answers over its link (`idle_request`, section 7.1). When none does within 2
  seconds, or the policy hides the tray, the service runs `itkj-tray.exe --idle-time` there with the user's token, which
  prints the milliseconds and exits (`0`; `4` when Windows does not say).
- A connected remote session: Windows' `LastInputTime` for it.
- A disconnected session: the time since it was disconnected.

Input that a program or a remote control session sends counts as use, and after 49.7 days without input the count
starts over.

**`inventory`** (one frame per section; sent after `welcome`, then every `inventory_minutes`, and after any job that changes it)

```json
{ "type": "inventory", "section": "system | remote | jit | software | patches | antivirus | threats | encryption | library | configurations", "data": { } }
```

`data` per section:

- `system`: `{ hostname, domain, os_name, os_version, os_build, arch, manufacturer, model, serial, is_virtual, chassis,
  cpu_model, cpu_cores, ram_bytes, timezone (IANA name such as "America/New_York" when it can be determined, otherwise the OS name),
  utc_offset_minutes (current offset from UTC, for example -300), last_boot_at, local_ips[], mac_addresses[],
  bios: {vendor, version, date}, disks: [{model, size, media_type, serial, health}],
  nics: [{name, description, mac, ips[], gateway, dns[], dhcp, speed_bps}], gpus: [{name, driver_version}],
  bitlocker: [{volume, protection_status}], tpm: {present, version}, secure_boot,
  firewall: {running, profiles: {domain, private, public}, products: [name]} }`.
  `firewall` (agent 0.1.44 and later): whether Windows Firewall's service runs, whether the firewall is on for each
  network profile as it is in effect (Group Policy included), and the other firewalls Security Center lists as on
  (workstations). Left out when it could not be read.
  The server stores the whole section for the device page up to 64 KiB (as JSON); a larger one updates the device's
  fields but leaves the stored section as it was. A device's own `system` reports start a NetBox synchronization at
  most every 10 minutes (enrollment and technician changes synchronize at once).
  `chassis` (from agent 0.1.37) is `"laptop"`, `"desktop"`, `"tablet"` (from agent 0.1.47; before, a tablet was a
  laptop), or `""` when the firmware does not say (rack servers, most virtual machines), read from
  `Win32_ComputerSystem.PCSystemType` and `PCSystemTypeEx` and from `Win32_SystemEnclosure.ChassisTypes`. The server
  shows it as the device's type, after a virtual machine and the server role; older agents leave it out.
- `software`: `{ items: [{name, version, publisher, install_date ("YYYY-MM-DD" or null), source ("registry"|"choco"|"appx"), package_id, size_bytes, icon}] }`.
  `icon` is the lowercase hex SHA-256 of the program's icon as a PNG, or null (section 2.4).
  This is the full list; the server replaces what it had.
- `patches`: `{ scanned_at, booted_at, failures, scans: { os: { state, error }, software: { state, error, not_found[] } }, missing: [{update_id, kind ("os"|"software"), kb, title, severity ("critical"|"important"|"moderate"|"low"|"unspecified"),
  category, size_bytes, released_at, current_version, new_version, reboot_required, optional}], recently_installed: [{update_id, kind, kb, title, installed_at}] }`.
  `category` is one of `security`, `critical`, `definition`, `rollup`, `service_pack`, `feature_pack`, `upgrade`, `driver`,
  `tool`, `update`, `other`, or `software`. `missing` is the full list of updates not yet installed. OS updates come from the Windows Update Agent
  (`update_id` = `Identity.UpdateID`); software updates come from `choco outdated` (`update_id` = package id).
  `optional` is true for an update Windows Update offers only on request (its `BrowseOnly` flag), such as a preview of the
  next cumulative update; the server keeps these apart from their category (policy setting `patching.approvals.optional`).
  It is false for software updates and when the Windows Update Agent lacks the flag. Agents older than this field leave it
  out, which the server reads as false.
  `booted_at` and `failures` (section 3.4) say when Windows last started and which Windows updates failed, by the device's
  clock. Agents older than these fields leave them out.
  `scans` (agent 0.1.44 and later) says how far the device could look, for each kind of update. `state` is `complete`
  (every source answered, so `missing` holds everything of that kind), `incomplete` (Windows Update or a package source
  did not answer, Chocolatey is not trusted, or its run did not finish), or `absent` (`software` only: Chocolatey is not
  installed). `error` is the reason as text, or null. The server treats any other state, and a missing entry, as
  `incomplete`. An update that a `complete` search no longer lists was installed or superseded: an approved or failed one
  becomes `installed`, and a pending or rejected one is removed. After an `incomplete` search the server stores what is
  listed and leaves every other update of that kind as it is, with its decision. Third-party updates have one exception,
  because the `software` inventory is read on the device itself: an unlisted update is closed when the inventory shows
  its package at the new version or a later one, and removed when the inventory lists Chocolatey packages but not that one.
  `not_found` lists the installed packages that no source has, by id, without the pinned ones. A search says nothing about
  them even when it is `complete`: a source that is a web page for the moment gives no error, only no packages, while
  another source answers. The server treats their updates as after an `incomplete` search, and the search counts as
  `complete` for the others, so one package that was installed from a file does not make every search `incomplete`.
  After `absent` the server removes the device's third-party updates that are pending, approved, or failed, because
  nothing can install them, and keeps the rejected ones for the day Chocolatey is back. So `absent` means only that:
  a Chocolatey that is there and not used, or not asked for any other reason, is `incomplete`. A `windows_only` scan
  (section 3) did not look, so it reports `incomplete`, never `absent`.
  While the server cannot read the Chocolatey license or a source password, it uses nothing a report lists as missing
  third-party updates, whatever the agent's version, and stores a `complete` search as `incomplete`: the device may have
  asked other sources than it should. `absent` and the `software` inventory still count, because they are about the device.
  A report without `scans` (agents up to 0.1.43, which send the same empty list when nothing is outdated and when no
  source answered) counts as `complete` for Windows and as `incomplete` for third-party updates.
  A device's `patch_summary` keeps the time of the last `complete` search of each kind and the latest `scans`.
- `antivirus`: `{ product: "Microsoft Defender", status: { am_service_enabled, antivirus_enabled, antispyware_enabled,
  realtime_enabled, behavior_monitor_enabled, ioav_enabled, nis_enabled, tamper_protected, running_mode,
  engine_version, product_version, signature_version, signature_updated_at, signature_age_days,
  quick_scan_at, full_scan_at }, preferences: { ...the settings in section 4.2 as currently applied... },
  asr_rules: [{id, action}], asr_exclusions: [{id, paths[]}] (both see section 4.2), other_products: [{name, enabled, up_to_date}],
  policy_locks: [{feature, source: "group_policy"|"mdm", setting}] }`. `policy_locks` lists the machine policies that keep
  a protection from section 3.1 off (Group Policy, or Intune and other MDMs through the Policy CSP); `setting` is the
  registry value as `HKLM\...\Name = value`. Agents older than this field leave it out.
  A value of another type than these counts as not reported, and an entry of a list without its texts is left out; the
  rest of the report counts. A report of more than 256 KiB (as JSON) is stored without
  `preferences.exclusions`, and without `asr_exclusions` too when that is not enough; one that is still larger is not
  stored, and the last one stays.
  `status` is null when Defender is not installed, and when it does not answer; then `status_error` says why (at most
  300 characters; agents up to 0.1.43 leave it out, see section 4.4). A Defender that is not running is reported with
  the values Windows gives (`running_mode` "Not running") and without a `signature_age_days`.
- `threats`: `{ items: [{threat_key, name, severity ("low"|"moderate"|"high"|"severe"|"unknown"), category,
  status ("active"|"quarantined"|"removed"|"allowed"|"failed"), resources[], process_name, user_name, action, detected_at}] }`.
  Detections from Defender's history of the last 30 days: active ones first, then the newest, at most 20 per threat
  ID and 500 in all. Text is cut (name 200, each resource path 1,024, process 260, user 128 characters; at most 20
  resources per detection), and resource paths share 400,000 characters, given out in that order, so the last
  detections of a long list may have none. `threat_key` = `<ThreatID>:<DetectionID>`.


The `encryption` section (agent 0.1.7 and later) reports BitLocker per volume:

```json
{ "supported": true, "escrow": true,
  "volumes": [ { "mount_point": "C:", "label": "Windows", "volume_type": "os | data | other", "protection": "on | off | unknown",
                 "status": "fully_encrypted | fully_decrypted | encryption_in_progress | decryption_in_progress | encryption_paused | decryption_paused",
                 "percent": 100, "method": "XtsAes128", "locked": false, "auto_unlock": false, "capacity_gb": 237.3,
                 "protectors": ["recovery_password", "tpm"],
                 "recovery_keys": [ { "id": "1B2C3D4E-0000-4A5B-8C9D-0123456789AB", "password": "111111-222222-...-888888" } ] } ] }
```

Agents with the `bitlocker_enable` capability add `readiness`: whether BitLocker can be turned on for the Windows
drive, check by check.

```json
"readiness": { "mount_point": "C:", "state": "ready | blocked | protected | in_progress | pending_restart", "ready": true,
               "policy_method": "XtsAes256", "policy_used_space_only": false,
               "checks": [ { "id": "tpm", "label": "TPM", "status": "pass | warn | fail | info",
                             "detail": "TPM 2.0 is ready.", "fix": "only when there is something to do" } ] }
```

| id | Fails when | Warns when |
|---|---|---|
| `edition` | Home edition (`EditionID` starting with `Core`), or the BitLocker cmdlets are missing (Windows Server without the BitLocker feature) | |
| `os_volume` | The Windows drive was not reported, is locked, has suspended protection (resume it instead), or is being encrypted or decrypted; or it has a TPM protector but is not encrypted and no hardware test waits for a restart (an earlier attempt that did not finish: remove the drive's key protectors and turn BitLocker on again) | |
| `tpm` | `Get-Tpm` finds no TPM, it is not ready (enabled, activated, owned), or it cannot be read; or the firmware still has a request about the TPM that would make Windows ask for the recovery key once BitLocker is on: to clear it, turn it off, or change what it measures (`Win32_Tpm.GetPhysicalPresenceRequest`). Any other such request is ignored. `Get-Tpm` shows all of them as `RestartPending`, and some firmware keeps one through every restart; agents before 0.1.46 failed the check for that alone | |
| `firmware` | Legacy BIOS with a TPM 2.0 (BitLocker needs UEFI for that) | Legacy BIOS with an unknown TPM version |
| `secure_boot` | | Off, or not available (Legacy BIOS) |
| `system_partition` | No system partition apart from the Windows partition (`bdehdcfg -target default` makes one) | The partitions could not be read |
| `winre` | | The Windows Recovery Environment is off (`ReAgent.xml`, else `reagentc /info`) |
| `group_policy` | Policy under `HKLM\SOFTWARE\Policies\Microsoft\FVE` requires a startup PIN or key or forbids the TPM alone, or forbids 48-digit recovery passwords | Policy requires a backup to Active Directory before BitLocker turns on |
| `boot_media` | A CD or DVD drive holds a bootable disc (`bootmgr`, `efi\boot`, `boot\etfsboot.com`, or `isolinux` at its root), such as a Windows setup ISO left in a virtual machine: Windows then refuses the TPM protector. Removing the disc is enough; no restart is needed | |
| `pending_restart` | | Windows Update or servicing waits for a restart |

`info` means a fact could not be determined; it does not block. `state` is `protected` when BitLocker already protects
the drive, `in_progress` while it is being encrypted or decrypted (or paused), `pending_restart` when BitLocker was
turned on with the hardware test and waits for the restart, otherwise `blocked` when any check failed and `ready` when
none did. `policy_method` (`EncryptionMethodWithXtsOs`) and `policy_used_space_only` (`OSEncryptionType`) are present
when group policy decides them. The facts are read without changing anything. The TPM state needs administrator rights,
so a foreground agent run by a normal user reports the TPM as unreadable. When the checks cannot run at all the section
is sent without `readiness`.

While a volume is `encryption_in_progress` or `decryption_in_progress` the agent sends the `encryption` section every
two minutes (also after a restart, once the first inventory shows it), so the console shows the progress.

`recovery_keys` lists every recovery-password protector by its key ID (uppercase, no braces: the "Key ID" Windows shows
on the recovery screen). The `password` is included only when the policy's `agent.escrow_recovery_keys` is true
(the default); with it false, `escrow` is false, keys are listed by ID only, and the agent does not read the
passwords at all. `supported: false` with a `reason`
means BitLocker could not be read (an edition without it, or the query failed); the server then leaves what it holds
untouched. The agent reads the passwords at collection time and keeps no copy: they are not logged, not written to
its state, and inventory frames are never stored in the outbox. The server seals each password with its master key,
keeps keys after their protector is removed from the volume and after the device record is deleted, and returns a
password only through an audited request (see `docs/api/rmm.md`).

**`job_update`**

```json
{ "type": "job_update", "job_id": 991, "status": "running | success | failed | timeout | canceled",
  "output": "text appended since the last update (at most 64 KiB per frame)",
  "exit_code": 0, "error": null, "result": { }, "final": true }
```

- Send `running` when the job starts, further `running` frames to stream output (at most one per second), and
  one frame with `final: true`. `exit_code`, `error`, and `result` are only meaningful on the final frame.
  The server appends the output of a `running` frame that arrives within 60 seconds after the job's final frame
  (agents 0.1.41 and older sometimes send the final frame first) without changing the job's status; that late output
  is only shown: its `KJ-FIELD` lines are not applied and their values are masked. Later `running` frames, and those
  for a job the server gave up waiting for, are ignored.
- Total output is capped at 1 MiB per job; after that the agent appends `\n[output truncated]` once.
- If the connection drops, the agent buffers final frames on disk and replays them after reconnecting.
- The final frame is stored only once the job's last `running` frames have left the send queue (waiting at most
  10 seconds), so it does not overtake them on a busy connection (agent 0.1.42 and later). A `running` frame lost
  with a dropped connection is not sent again.

**`event`** (things the agent noticed on its own)

```json
{ "type": "event", "kind": "threat_detected | condition | isolation_changed | user_logon | agent_updated | agent_update | agent_update_failed | reboot_initiated | server_address | library | configuration | policy_refused",
  "severity": "info | success | warning | error", "message": "human-readable", "data": { } }
```

Required `data` by kind:

- `condition` (agent-evaluated conditions, section 4.3): `{ "condition_id": "...", "state": "triggered" | "reset", "value": "..." }`
- `isolation_changed`: `{ "isolated": true | false, "source": "server" | "policy" | "startup" | "rollback", "reason": "..." }`.
  `source: "policy"` means the agent isolated itself under the `on_threat.lockdown` rule; the server then records
  `isolation_desired = true`. `rollback` means lockdown was attempted and undone (`isolated: false`, severity `error`).
- `threat_detected`: `{ "threat_key": "...", "name": "...", "severity": "..." }`
- `server_address` (section 2.5): `{ "state": "moved" | "waiting" | "failed" | "reverted", "from": "<url>", "to": "<url>", "error": "..." }`
  (`error` only with `failed` and `reverted`).
- `library` (section 15.7): `{ "action": "...", "file_id": 12, "version_id": 40, "name": "...", "path": "...", "detail": "..." }`.
- `configuration` (section 16.35): `{ "action": "...", "item_id": 71, "configuration_id": 7, "revision": 3, "name": "...", "key": "...", "detail": "..." }`.
- `reboot_initiated` for a configuration (stage 3, section 16.18): `{ "delay_seconds": 900, "reason": "configuration", "source": "configuration", "item_ids": [75, 76] }`
  (`delay_seconds` 900 with `at_time`, 60 with `when_idle`).
- `agent_update_failed` (severity `error`, section 10): `{ "component": "agent" | "tray", "version": "...", "reason": "..." }` for a
  downloaded build that was refused, or `{ "component": "signing", "reason": "..." }` for a publisher list that was
  refused (section 10.1).
- `policy_refused` (severity `error`, section 4): `{ "version": 1234, "kept_version": 1200, "reason": "..." }`. Sent once per
  version (stored with the other events, so it survives a lost connection).

The server keeps an event's `data` in the device's activity only up to 16 KiB (as JSON); larger data is recorded as
`{ "truncated": true, "bytes": n }` and the message is kept. It acts on the fields above as before.

Heartbeats also carry `"policy_version": <int>` (the version the agent has applied).

**`bitlocker_escrow`** (during a `bitlocker_enable` job, section 3.2)

```json
{ "type": "bitlocker_escrow", "job_id": 991, "mount_point": "C:", "protector_id": "1B2C3D4E-0000-4A5B-8C9D-0123456789AB",
  "password": "111111-222222-333333-444444-555555-666666-777777-888888" }
```

The recovery password the job just added. It travels only over the live connection: it is never stored in the outbox,
never logged, and never part of the job's output or result. The agent sends it again every 20 seconds until the
server answers, for up to two minutes. The server accepts it only for a `bitlocker_enable` job of this device that is
`sent` or `running`, for the job's drive, and with a well-formed key ID and password. Repeating it stores nothing new.

**`config_secret_request`** `{ "type": "config_secret_request", "id", "item_id", "secret_version" }`: the
agent asks for the secrets of one configuration part (section 16.33). Sent only on the live connection, never queued.

**`admin_password_escrow`** and **`admin_password_set`** (agents with `config.admin_password`): a local
administrator password the agent is about to set, and whether it set it (section 16.35). Only on the live
connection, never queued; the password is never logged.

**`jit_up`** `{ "type": "jit_up", "payload": { ... } }`: a frame from the JIT admin module's broker, relayed
unchanged (section 14.3). Only while the device is approved; never stored in the outbox.

**`pong`** `{ "type": "pong" }` in reply to `ping`.

### 2.2 Server to agent

**`welcome`** (reply to `hello`)

```json
{ "type": "welcome", "server_time": "...", "device_id": 42, "approval": "approved | pending",
  "policy_version": 7, "isolation_desired": false, "isolation_reason": null,
  "deploy_id": "0b6f2c1e-8d1a-4f43-9d0e-2a7c5b9e4f10" }
```

`"claim": true` comes with `pending` when the computer has to be confirmed by a technician as the device it enrolled as
(section 1.1); the field is absent otherwise.

`deploy_id` is the deployment ID of the device's client root (section 1), which the agent keeps for enrolling again.
It is the client's and not the folder's, so deleting a folder never leaves agents with an ID that no longer works.

While `approval` is `pending` the agent only sends heartbeats and `system` inventory, and runs no jobs. An approval
change reaches the agent as a new `welcome`: the server closes the session and the agent reconnects.

`isolation_desired` is acted on only while the device is approved. Absent, `null`, or not a boolean, it changes
nothing (the rest of the `welcome` still applies); a server or proxy that drops the field must never release an
isolated device. `false` releases an isolation the server ordered, or one the agent started itself under
`on_threat.lockdown` (section 4.2) once the server has confirmed it by sending `isolation_desired: true`. An
isolation the agent started itself that the server has not confirmed yet is released only by a `state` message
with `isolation_desired: false` that arrives after the agent's next heartbeat on the same connection; a `welcome`
never releases it. A server that repeats the release in answer to that heartbeat frees the device within about one
heartbeat interval. Sending `isolation_desired: true` while the device is isolated confirms the isolation, and a later
release then acts at once. The first `welcome` for a new record never releases (section 1.1, "Lockdown").

**`policy`** (sent after `welcome` when the agent's `policy_version` differs, and whenever the effective policy changes)

```json
{ "type": "policy", "version": 8, "config": { ...section 4... } }
```

A technician's **Refresh policy** sends the policy again with the version the agent already has. The agent handles it like
a new one and applies all of it again; with `configurations`, a `configurations_retry` without IDs follows, and when a
BitLocker part applies, an `inventory` job for `encryption`.

The agent persists the policy to disk, applies it, and reports the new version in its next `hello`/`heartbeat`
(`"policy_version": 8` may be added to heartbeats).

**`state`** (desired state changes outside policy)

```json
{ "type": "state", "isolation_desired": true, "isolation_reason": "Threat detected: Trojan:Win32/..." }
```

Every field is optional, and one that is absent changes nothing. `server_addresses` tells an isolated agent where the
server is (section 4.1).

**`job`**

```json
{ "type": "job", "job_id": 991, "kind": "script", "name": "Clear temp files",
  "run_as": "system | user", "timeout_seconds": 900, "payload": { } }
```

**`cancel`** `{ "type": "cancel", "job_id": 991 }` kills the job's process tree; the agent answers with a final `job_update` (`status: "canceled"`).

**`jit_down`** `{ "type": "jit_down", "payload": { ... } }`: a frame for the JIT admin module's broker, relayed
unchanged (section 14.3). Sent only to an agent that announced `jit`; an agent that is not approved ignores it.

**`bitlocker_escrow_ack`** (reply to `bitlocker_escrow`)

```json
{ "type": "bitlocker_escrow_ack", "job_id": 991, "protector_id": "1B2C3D4E-0000-4A5B-8C9D-0123456789AB", "stored": true, "error": null }
```

`stored: true` only after the server sealed the password with its master key, committed it, read it back, and opened
it again. Otherwise `stored: false` with an `error` that never repeats the password. An answer for a job or key the
agent is not waiting for is ignored.

**`ping`** `{ "type": "ping" }`

**`config_secret`** and **`configurations_retry`** (agents with `configurations`): a configuration part's secrets for the
agent's `config_secret_request`, and "apply configurations now" (sections 16.33 and 16.35).

**`admin_password_escrow_ack`**, **`admin_password_set_ack`**, and **`admin_password_rotate`** (agents with
`config.admin_password`): the server stored an escrowed password, recorded its outcome, or asks for a rotation now
(section 16.35).

**`server_address`** `{ "type": "server_address", "url": "https://rmm.example.com" }`: the server's address is now
this https URL; the agent checks it and moves there (section 2.5).

**`update`**

```json
{ "type": "update", "version": "0.2.0",
  "url": "/agent/v1/download/agent?os=windows&arch=x86_64&version=0.2.0", "sha256": "...", "signed": true,
  "tray_url": "/agent/v1/download/tray?os=windows&arch=x86_64&version=0.2.0", "tray_sha256": "...", "tray_signed": true,
  "allow_downgrade": false }
```

The server sends it whenever it decides the device should run a different version (section 2.3). `tray_url` and
`tray_sha256` are present when the server has the tray helper of the same version. `signed` and `tray_signed` are
present (true) when that build carries a signature (section 10). `allow_downgrade` is true only when the server
means to move the device to an older version. The agent downloads, verifies the hashes and the signatures, waits
until no job is running, swaps its binaries, and restarts its service.

### 2.3 Self-update

The server decides when: on every connect, about every five minutes while the agent stays connected, and when a
release, rollout, or policy changes, it works out the version the device should run (a technician's "update now",
a version pinned by policy, or the newest release whose rollout includes the device, inside the policy's update
window) and sends `update` if that differs from the version in `hello`. The policy's `agent_update` section is
acted on by the server and is not part of the policy sent to agents.

An offer stands for an hour on the connection it was sent on. Until then the server sends no other `update` on that
connection, for this version or another, unless the agent reports that the update failed or was rolled back. A new
connection is offered the update again. While the server registers the builds that came with its own update, it offers
nothing; it considers every connected device once when the last build is in.

The same message may still arrive again while an update is in progress; the agent must handle one at a time and ignore
the rest. Agents before 0.1.53 ignore only every other repeat: the third `update` that arrives during an update starts a
second one that writes to the same files, and one of the two then fails, for example with `the downloaded agent was
refused: Windows could not tell who signed the file`. This is why the server holds repeats back.

The agent decides whether it is safe, in this order:

1. The message must name a valid version and SHA-256. The running version is ignored. A version older than the
   running one is refused unless `allow_downgrade` is true, so a replayed old message cannot put an old build back.
   Versions are ordered as semantic versions, by agent and server alike: build metadata (`+...`) is ignored, a
   prerelease sorts before its release, and prerelease parts are compared dot by dot, numbers by value and before
   text, text as text. So `rc10` sorts before `rc9`: name prereleases with a dot (`rc.9`, `rc.10`).
2. Only an installed service updates itself. A foreground `run` ignores the message; safe mode refuses it.
3. The agent build is downloaded to `<agent>.new` and its SHA-256 checked against the message. A failed download
   is tried again after 30 seconds, 2 minutes, and 5 minutes. Then the tray helper of the same version is downloaded
   to `<tray>.new` and checked against `tray_sha256`; if that fails, the update fails and nothing is replaced. (With
   a server that sends no `tray_url`, the agent asks the tray download endpoint and trusts its `X-Kajigger-SHA256`
   header, as before; that path is best effort.) Each file that passed its hash check and is marked as signed
   (`signed`, `tray_signed`, or the `X-Kajigger-Signed` header) then has its signature checked against the agent's
   publisher list (section 10). Last, the build's own file version (major.minor.patch, from its version resource)
   must be the version the message names; prerelease and build metadata are not compared, and a build without a
   file version is accepted only with `allow_downgrade`. A file that is refused is deleted and not downloaded again;
   the update fails (reason, for example, `the downloaded agent was refused: the build is version 0.1.18, not the
   0.1.19 the update named`). A tray helper fetched without being named in the message is checked the same way, but
   one that fails there only stays out of the update.
4. The agent waits until no job is running (a script, a patch installation) and until 90 seconds have passed
   since the server first welcomed this process, for up to an hour; while it waits it sends one `agent_update`
   event with `state: "deferred"`. The 90 seconds keep a second update away from the restart helper of the update
   that started this process (step 6): that helper takes a stopping service for a new version that did not stay
   up. The server holds its offers back for two minutes after an update for the same reason, which also covers
   agents older than 0.1.18. When idle it records the pending update in `state.json`
   (first, so that a restart or power cut at any later point is reported by the next start), sends
   `state: "started"`, waits three seconds, and checks again. The server holds new jobs back for five minutes after
   `started`.
5. It renames the running binary to `<agent>.old` and the new one into place, does the same for the tray helper
   after ending the running helpers, and exits. A helper process (`itkj-agent restart-service`) starts the service
   again.
6. If the new version is not running one minute after the start, has stopped ten seconds later, or has not been
   welcomed by the server within five minutes, the helper puts `<agent>.old` back, starts the service, and leaves
   `update-result.json` in the data directory. An agent writes its version to `update-confirmed` in the data
   directory when it receives `welcome`; that file is what the helper waits for, so a build that runs but can no
   longer reach or satisfy the server does not stay. (The helper does not wait when the target is older than
   0.1.10, which never writes the file.) The previous binaries are removed ten minutes after a start, and only
   once the server has welcomed the agent.
7. The helper is one process, and a restart of the machine or a power cut ends it. So once the builds are
   downloaded and verified, before it waits for running jobs (step 4), the agent writes `update-recovery.json` in
   the data directory (the target version, the SHA-256 of the new agent binary, and the SHA-256 of the one that is
   running) and registers a scheduled task, "ITKJ Endpoint Agent update recovery": at system start, as SYSTEM,
   also on battery power, it runs `<agent>.old recover-update`. The task starts it through `cmd.exe`, because the
   Task Scheduler does not start a file whose name does not end in `.exe`. The record, the task's definition file,
   and the registry hive that holds the task are flushed to disk at once; without that, a power cut in the next
   seconds finds no task. That helper looks at what is on disk:
   - The installed agent binary is the new one and nobody removed the record: it does what the lost helper was
     doing (step 6), with ten minutes instead of five for the server's welcome, because a network can take longer
     to come up after a start. The reason it reports ends with "(checked after the device restarted during the
     update)".
   - The agent binary is missing and `<agent>.old` is there (power was lost between the two renames): it renames
     the previous binary back and starts the service. The agent reports the interrupted update as `failed`.
   - The installed agent binary is neither the new one nor the previous one, and `<agent>.old` is the previous
     one (the new file was damaged when the machine went down): it restores the previous binaries without
     starting the damaged one, reported as `rolled_back`.
   - Anything else (the swap never happened, the update was already confirmed, or no record): nothing to do.

   Then it removes the task and the record. They are also removed by the restart helper when it is done, by an
   agent when the server welcomes it, when the update fails before the swap, and by `uninstall`. If the task
   cannot be registered the update goes on without it and the agent logs a warning. None of these removes them
   while the agent binary is missing (agent 0.1.42 and later): a swap whose undo failed, or a rollback that could
   neither put the previous binary in place nor the failed one back, keeps the task, so the next system start puts
   `<agent>.old` back. A rollback that cannot restore the previous binary puts the failed build back in place and
   starts it instead of leaving no binary.

Reporting, all as `event` frames (durable: they are delivered after a reconnect):

| kind | `data` | When |
|---|---|---|
| `agent_update` | `{ version, state: "deferred", reason, from }` | Waiting for running jobs. |
| `agent_update` | `{ version, state: "started", from }` | About to replace the binaries. |
| `agent_update` | `{ version, state: "failed", reason, from }` | The download, verification, or swap failed; or at the next start, the device is still on the old version and nothing says why (a reboot or a stopped service in the middle). Downloads that were not put in place are removed. |
| `agent_update` | `{ version, state: "rolled_back", reason, from }` | At the next start: the helper restored the previous version. |
| `agent_updated` | `{ from, to }` | The first start of a different version. |

About a minute after it has an approved connection, an agent whose tray helper is not known to be its own version
asks `GET /agent/v1/download/tray?...&version=<its version>`, compares the `X-Kajigger-SHA256` header with the
installed file, and replaces the helper when they differ. This covers the update from 0.1.9 or older (those agents
ask for "the newest tray build", which is not always the version they are moving to) and a tray swap that failed.

The server treats the version in `hello` as success, and an `agent_updated` event only when it names the version
the connection said hello with (the event is durable, so one from a version that was rolled back can arrive late).
It counts a `started` update as failed when the device has not reported the new version 20 minutes later (whether
it is offline or back online on its old version without having said why), and an update that was offered 36 times
(when the device connects, then every hour) without the device ever starting on it as failed too.

A device that could not download the build does not count toward the number of failed devices that pauses a rollout
(`docs/api/rmm.md`, Pausing after failures). The server recognizes it by the `reason` of a `failed` event that no
`started` came before. It begins with one of these, for the tray helper after `the tray helper could not be downloaded: `:

- `the download could not be started`
- `the download was interrupted`
- `the download returned ` and the HTTP status

Agents must keep these texts, and must report `started` only once everything is downloaded and verified. A failure with
any other reason counts.

Known limits of the update flow:

- Pausing or halting a rollout stops new offers only. An agent that already has the offer still installs it, up to
  an hour later when it is waiting for running jobs. Offers to a stage `all` rollout go out a quarter of a second
  apart, so a large fleet can be fully offered before the first failure is known.
- Failures with a local cause other than a failed download (jobs that never finish, a full disk) count toward the number
  of failed devices that pauses a rollout, like a build that was rolled back. Administrators set that number, or turn
  the pause off, under Agent updates.
- A device that goes offline right after an offer and never returns is not counted as a failure.
- The recovery task for a restart of the machine (step 7) is only registered by agents from 0.1.18 on, and only
  where the Task Scheduler accepts it. Without it, a restart while the helper is waiting leaves the new binary in
  place whether it works or not. With it, a build that cannot run still keeps the device offline until the next
  system start has put the previous one back (plus up to ten minutes when the build runs but cannot connect). A tray helper whose own swap was cut between its two renames is put back only
  together with a rollback of the agent; otherwise the agent downloads it again about a minute after it connects.
- "Update now" to an older version does not hold while a rollout offers a newer one: the device is offered the
  newer version again two minutes later. Pin the version in a policy or a device override to keep it.
- Any technician who can write may use "update now" (also to an older build) and set `pin_version`; only
  administrators publish builds and manage rollouts.
- The download endpoint needs no credential, and with `version` it serves any published build.
- New installs get the most recently uploaded build, which is not always the highest version.

Limits to know about: the hash in the `update` message is only as trustworthy as the server and the connection to
it, and the downgrade guard does not stop someone who can forge messages (they can set `allow_downgrade`). Signature
verification (section 10) narrows the first: a build marked as signed must come from a publisher the agent was told
to accept. The file version check stops an older build from being passed off under a newer version number, so what
remains of the second is a forged message that sets `allow_downgrade` and names the older version openly.

### 2.4 Software icons

Agents with the `software_icons` capability draw each registry program's own icon: the one its uninstall key names
in `DisplayIcon` (`"C:\Program Files\App\app.exe",0`; a negative index is a resource ID), at 32 x 32 pixels, as an
RGBA PNG. An MSI-installed program (`WindowsInstaller` = 1) usually leaves `DisplayIcon` empty; the agent then reads
`ProductIcon` from the product's Windows Installer registration (`HKLM\SOFTWARE\Classes\Installer\Products\<packed
product code>`, or the user's `Software\Microsoft\Installer\Products` for a per-user install). The `software`
inventory gives each item the PNG's SHA-256 as `icon`. Equal icons produce equal bytes, so each icon is stored once
per server however many devices have it.

The agent treats these values as untrusted (per-user keys are writable by their user, and the agent runs as
SYSTEM). It opens only `.exe`, `.dll`, and `.ico` files on a fixed local drive (`X:\...`; no network, removable, or
`\\?\` paths, no device names such as `COM1.exe`, and no link or junction anywhere in the path), plus, for `ProductIcon`
only, files without an extension directly inside
`%SystemRoot%\Installer\{product}\` (where Windows Installer keeps them; only administrators can write there). It
reads them as resources only (no code from them runs), skips `.ico` and extensionless files over 1 MiB, and draws at most
500 files per scan within about 20 seconds. A path with a folder or file name that ends in a dot or a space is skipped
(Windows would open a different name than the one checked), and so is a file someone else holds open in a way that
would make the agent wait: one user cannot stall the inventory. Unchanged files are not drawn again. Chocolatey items have no `icon`.
From agent 0.1.42 the agent draws an icon only from a file that nobody but SYSTEM, Administrators, and
TrustedInstaller can change, in folders nobody else can change either (the check the agent makes before it runs a
program): Windows parses the file's icon resources inside the SYSTEM service, so a file whose content a user
controls is not handed to that parser. Programs installed into a user's own folders (a per-user install under
`%LOCALAPPDATA%`, for example) therefore have no icon.

After storing a `software` inventory, the server asks for the icons it does not have yet, at most 200 per message
(the next inventory asks for the rest):

```json
{ "type": "software_icons_wanted", "hashes": ["3f0a...", "9bc1..."] }
```

The agent answers with the icons from its last scan, up to 50 per frame, leaving out any it no longer has:

```json
{ "type": "software_icons", "items": [{ "hash": "3f0a...", "png": "<base64>" }] }
```

The server takes only icons it asked this connection for, whose SHA-256 matches `hash`, that are at most 16 KiB and
decode as a PNG of at most 64 x 64 pixels, and stores them re-encoded. Icons no device lists any more are deleted
by the daily prune. Neither message is sent while approval is pending.

### 2.5 Moving to the server's https address

When an administrator switches the server's address to https (Administration > HTTPS, `docs/https.md`), agents move
to it on their own. While the server address is `https://...` and an agent with the `server_address` capability
reports another `server_url` in `hello`, the server sends:

```json
{ "type": "server_address", "url": "https://rmm.example.com" }
```

It sends it after `welcome` (approved devices only), again about every 15 minutes while the agent stays connected and
still uses another address, and to every connected agent at once when the address is switched. The agent:

1. Ignores an address that is not `https://` (an agent never moves to plain http), that has a path (the server sends
   only scheme, host and port), that equals the one it uses, or that arrives while an earlier move is not settled yet
   (step 4).
2. Waits while the device is isolated (section 4.1): lockdown lets it reach only the address it uses. It reports
   `state: "waiting"` (at most once a day), and the server's next offer after the isolation ends moves it. The server
   refuses HTTPS only while an isolated device still uses another address.
3. Checks the address: `GET {url}/agent/v1/whoami` with its device key must answer `200` with this device's
   `device_id`, over a TLS connection that this machine trusts, without a redirect, within 30 seconds. The check
   sends the device key there, so the agent checks no more than three different addresses a day (the server only
   ever offers its own); from agent 0.1.42 the count is kept in `relocation-checks.json` in the data folder and
   survives a restart. When the check fails, the agent stays where it is, reports a `server_address` event with
   `state: "failed"` (at most once a day per address), and does not check that address again for an hour.
4. Saves the new address in `agent.json`, keeps the old one as `previous_server_url`, reports `state: "moved"`
   (delivered after reconnecting), closes the session, and connects to the new address. The move is settled when a
   session there is welcomed; `previous_server_url` is then removed.
5. Goes back to the old address when sessions at the new one keep ending without a welcome (at least three, over at
   least ten minutes, so a server restart right after the move does not count), or at once when the server there
   answers `unknown_device` (the device key is kept). It reports `state: "reverted"` and leaves the
   new address alone for a day. `previous_server_url` survives a restart, so a reboot in the middle changes nothing.

Agents older than 0.1.26 do not report `server_url` and stay on the address they were installed with. Plain http
keeps serving them until the administrator turns on HTTPS only, which refuses `/agent/` over plain http with `403`
and `{ "code": "https_only" }` (the body also names the address as `server_url`).

A plain http session is as trustworthy as the network path: someone who can change its frames can also send
`server_address`. Step 3 needs a certificate this machine trusts, but a name the attacker controls has one. Plain http
is for test setups (`install --allow-http`, section 8).

The session itself is authenticated by TLS alone: the agent accepts any certificate this machine trusts for the
server's name. Someone who obtains such a certificate (a taken-over DNS name, a lapsed domain, a root added to the
machine's store) can answer in the server's place for jobs and `server_address`; the pinned list key (section 10.1)
protects builds only.

## 3. Job kinds

| kind | payload | notes |
|---|---|---|
| `script` | `{ language: "powershell"\|"cmd"\|"python"\|"bash", content, variables: {NAME: "value"}, fields: {KJ_FIELD_KEY: "value"}, files: [...] }` | Written to a temp file, run with the variables as environment variables, deleted afterward. PowerShell runs with `-NoProfile -NonInteractive -ExecutionPolicy Bypass` (the file is UTF-8 with a byte order mark). A `cmd` script is written with CRLF line ends in the device's console (OEM) code page, which cmd.exe reads batch files in (agent 0.1.42 and later; earlier agents wrote UTF-8, which turned non-ASCII text into other characters); a character that code page cannot hold fails the job with a message naming it, so use PowerShell for such text. Python and bash files are UTF-8. Exit code 0 = success. `fields` (agents with `script_fields`) are the device's custom field values; see "Custom fields in scripts" below. `files` (agents with `file_library`) names library files the script uses; each is placed and checked first and its path set as a variable (section 15.3). |
| `software_install` | `{ package, version?, params? }` | Chocolatey. The agent installs Chocolatey first if it is missing. Followed by `software` inventory. |
| `software_uninstall` | `{ package }` | Chocolatey. Followed by `software` inventory. |
| `software_upgrade` | `{ packages: ["id"], all: false }` | `choco upgrade`. Followed by `software` and `patches` inventory. |
| (install, upgrade, replace) | | Packages out of step (agent 0.1.39 and later). Chocolatey 2 refuses to install or update anything on a device while an installed package requires a version of another that is not the one installed (or being installed), and names the pair: `'crystaldiskinfo.portable 9.7.2' is not compatible with 'crystaldiskinfo 9.9.2 constraint: crystaldiskinfo.portable (= 9.9.2)'`. When a run of `software_install`, `software_upgrade`, or the install step of `software_replace` fails with packages listed under "Failures" for that reason, the agent writes a line saying which packages are out of step, runs `choco upgrade` for both packages of each pair it names, and then, when that succeeded, writes `Running Chocolatey again for the packages it refused: <id>, <id>` and runs the job's command again for those packages (all of them except the pair just updated). It does this at most 3 times in a job, never for a pair it already updated. The job fails when any run failed for another reason. When updating a pair fails, the job fails with an error that names the pair after `Chocolatey is blocked on this device: ` (for `software_replace`, inside its `installing <package> failed (...)` error). The server reads which packages failed from all of the runs: a package named on a `Running Chocolatey again` line counts by what the runs after that line say. |
| (install, upgrade, replace) | | Packages that install a Windows app (agent 0.1.46 and later). Some packages install an MSIX or APPX app with `Add-AppxPackage`, which Windows refuses for the system account; one that used to install a program often stops earlier and asks for that program to be uninstalled first. When a run fails such a package, the agent installs the app for all users instead. It does so only when the package's install script adds an app and runs no installer, and the app is in the package; otherwise the failure stays as it is. In this order, so something that works is left wherever it stops: (1) `Add-AppxProvisionedPackage` with the app from the package Chocolatey downloaded (`lib-bad`), which Windows gives to who is signed in and to others when they sign in; (2) `Running Chocolatey again for the packages it refused: <id>`, then `choco upgrade <id> --version=<version> --skip-automation-scripts` from that same package file, so Chocolatey records it; (3) the program the version before installed is removed with its own uninstaller, as `software_replace` does, when Chocolatey's note for that version names exactly one. A step that fails is written as `Windows app package: <id>: <reason>`, which is also the job's error, and the server shows that reason for the package. Other failures of the run still fail the job. |
| (install, upgrade, replace) | | Packages that fail because of the file they install from (agent 0.1.47 and later). **The download changed**: a package that always downloads its publisher's newest file names the checksum of an older one until it is updated, and Chocolatey refuses the file (`Checksum for '...' did not meet '...'`). The agent installs the new file when it came over HTTPS, lies in the agent's own download folder, and carries a valid Authenticode signature whose organization is exactly the publisher the installed program names in the machine's uninstall registry (for `googlechrome` also `Google LLC`, which covers a first installation). A publisher can also go back to an older version: from agent 0.1.50 on, the agent does not install a file whose version is older than the program's on the device, changes nothing, and gives both versions as the reason. It compares the MSI's `ProductVersion` or the EXE's file version with the version in the uninstall registry, and for `googlechrome` the version in the MSI's comments with the one Chrome keeps for itself (`pv` under `Google\Update\Clients`); a version it cannot read does not count. It then writes `Running Chocolatey again for the packages it refused: <id>` and runs Chocolatey for that package with the SHA-256 of the file it checked (`--download-checksum`, `--download-checksum-x64`, and their types), so the checksum is still enforced; checksums are never switched off. **The script names a missing installer**: Windows Installer ends with 1619 because the MSI the script names is not in the package. When the same folder of the package (`lib-bad`) holds exactly one MSI for the same processor, the agent installs it with `msiexec /i <file> /qn /norestart` and the script's plain `NAME=value` options, then has Chocolatey record the package as for a Windows app. What does not fit exactly is left alone. The agent writes why as `Package problem: <id>: <reason>`, which is also the job's error, and the server shows that reason for the package. |
| (install, upgrade, replace) | | Packages Windows Installer fails (agent 0.1.49 and later). An exit code such as 1603 only says that something went wrong; the log the package's script had Windows Installer write (`/l*v "<file>"` on the `Running ["...msiexec.exe" ...] was not successful` line) says what, and it is gone when the agent starts again. When a run fails a package there and nothing above explains it, or when the publisher's new file of a changed download fails, the agent reads that log, only from its own download folder. It writes the lines up to the step that failed to the job's output, without command lines and properties, which can hold a password, and `Package problem: <id>: Windows Installer ended with exit code 1603: <reason>`. The reason is the message Windows Installer logged for the product, with the step and its own error number when the log has them; from agent 0.1.50 on, the package's own message goes before Windows Installer's 1720 to 1723, which only say that a step failed. A log that says nothing leaves the failure as it is. |
| (any Chocolatey job) | | Damaged package files (agent 0.1.49 and later). Chocolatey reads the package file of everything it installed (`lib\<id>\<id>.nupkg`) before it does anything, and one it cannot read stops it for every package: `'C:\ProgramData\chocolatey\lib\DotNet3.5\DotNet3.5.nupkg' is not a valid nupkg file.` The agent lists Chocolatey's packages before `software_install`, `software_uninstall`, `software_upgrade`, and `software_replace` change anything. For a file Chocolatey names that way it makes the file again from the description Chocolatey keeps beside it (`<id>.nuspec`): no download, no script, and the program and the rest of the package's folder stay as they are. When the description is damaged too, or Chocolatey refuses the new file as well, the agent renames the file to `<id>.nupkg.damaged`; Chocolatey then works and no longer lists that package, whose program stays. A file written in the last 15 minutes is left alone, since another Chocolatey may be writing it: the agent looks again for half a minute. The job's output says what was done; a file that stays damaged fails the job with `Chocolatey does nothing on this device, because its package file of <id> is damaged: <reason>`. `software_replace` also stops, with `nothing was removed, because the package could not be installed afterwards: <reason>`, when Chocolatey cannot list its packages for any other reason. The `software` and `patches` inventories put such files right in the same way, except in safe mode. |
| `software_uninstall` | | A package that installs a Windows app (agent 0.1.46 and later): the package's own script removes the app only for the account it runs as, so after Chocolatey uninstalled the package the agent removes the app for all users (`Remove-AppxProvisionedPackage`, `Remove-AppxPackage -AllUsers`). The job fails when Windows still lists it. |
| (install, uninstall, upgrade, replace) | | The agent's own folders (agent 0.1.40 and later). Before it runs Chocolatey for `software_install`, `software_uninstall`, `software_upgrade`, or `software_replace`, the agent creates the folders of the account it runs as (SYSTEM) that package scripts put shortcuts and files in, when missing: Desktop, Documents, Favorites, Start Menu and its Programs folder, Startup, SendTo, and Templates, through the known-folder API so a redirected folder lands where Windows puts it (one that is not on a fixed local drive is left alone). Windows makes them only when something asks for them, and a script that asks PowerShell for a missing one gets an empty path and fails (`Cannot bind argument to parameter 'Path' because it is an empty string`). It writes a line naming any folder it created. |
| (any Chocolatey job) | `chocolatey: { license, sources: [{ name, url, priority, username, password }], community }` | Chocolatey for Business settings, added by the server to every `software_install`, `software_uninstall`, `software_upgrade`, `software_replace`, and `patch_scan` once they are set up (never before). The agent applies them before it runs Chocolatey: `license` (the license file's text) is written to `<Chocolatey root>\license\chocolatey.license.xml` after the same folder checks as installing Chocolatey, and `chocolatey.extension` is installed when missing; an empty `license` removes a license the agent placed earlier. Each source is set with `choco source add` (which updates one of that name); sources the agent added earlier and no longer named are removed, and the community source `chocolatey` is enabled or disabled by `community`. Chocolatey keeps a source's password in `<Chocolatey root>\config\chocolatey.config`, protected only with machine-wide DPAPI, which any local user who can read the file can undo; so whenever the settings carry a source user name or password, the agent closes that folder and file to everyone but SYSTEM and Administrators (agent 0.1.42 and later), every time such settings come with a job (Chocolatey run by an ordinary user then cannot read its configuration). The password is also on `choco source add`'s command line while it runs, where process auditing can record it: the feed account should be able to read packages only, ideally one per client. The agent remembers a digest of what it applied (in its data folder, with the sources it added and whether it placed the license), so unchanged settings run nothing. For the install, uninstall, upgrade, and replace jobs a failure to apply them fails the job; a `patch_scan` notes it and scans anyway, and in safe mode applies nothing. |
| `software_replace` | `{ package, remove: [{ name, version? }], force: false }` | Removes other installs of an app, then installs its Chocolatey package. `remove` names at most 20 programs by the `name` and `version` the `software` inventory reported. The agent finds each in this machine's uninstall registry keys (system components and updates of other products, which the inventory leaves out, are not matched) and runs the command from there, never one from the server: `msiexec /x {product code} /qn /norestart` for a Windows Installer product, else its `QuietUninstallString`, whose program must pass the same trust check as any program the agent runs as SYSTEM. A program installed for one user only, or without a silent uninstall command, is not removed. Exit codes 1641 and 3010 count as removed (restart needed); 1605 (Windows Installer no longer knows the product) as already gone. After an uninstaller returns, the agent waits up to five minutes for the program to leave the machine's list, since some uninstallers hand over to a copy of themselves and return at once; one still listed then counts as not removed. Chocolatey is installed first if missing, before anything is removed. Then `choco install <package>`, or with `force: true` (the package is installed already) `choco install <package> --force --force-dependencies`, which puts back files a removed program shared with it; the install runs even after a removal failed. Fails when the install fails or any program was not removed. Result: `{ removed: ["name version"], not_installed: [...], failed: ["name version: why"], reboot_required }`. Followed by `software` and `patches` inventory. |
| `patch_scan` | `{ windows_only: false }` | Scan Windows Update and `choco outdated`, then send `patches` inventory. With `windows_only: true` the agent does not run Chocolatey: the server could not send its settings (see below). |
| `patch_install` | `{ update_ids: ["..."], reboot: { mode: "none"\|"if_required"\|"force", delay_minutes: 15, message }, windows_only: false }` | Windows Update Agent download + install. Final `result`: `{ updates: [{update_id, result: "installed"\|"failed"\|"not_found", hresult, code?, ended_at?, feature?, reboot_required}] }` (the optional fields: section 3.4). Followed by `patches` inventory, for Windows updates only when `windows_only` is true. |
| `update_repair` | `{ repair: "reset_update_files"\|"repair_system_files"\|"free_disk_space" }` | Repairs Windows Update (section 3.4). Followed by `patches` inventory. |
| `av_scan` | `{ scan_type: "quick"\|"full"\|"custom", path? }` | `Start-MpScan`. A `custom` `path` must be an absolute path on a drive of the device (`C:\Users`); network, device, and relative paths are refused. Followed by `antivirus` and `threats` inventory. |
| `av_update` | `{ }` | `Update-MpSignature`. Followed by `antivirus` inventory. |
| `av_threat_action` | `{ threat_key, action: "remove"\|"quarantine"\|"allow" }` | Sets the threat's default action (`Add-MpPreference -ThreatIDDefaultAction...`), prints `Applied: the default action for threat <id> is now <action>.` as soon as it took effect, then (`remove`, `quarantine`) runs `Remove-MpThreat`. A job stopped during `Remove-MpThreat` keeps that line: the default action stays set. |
| `av_enable` | `{ features: ["realtime_protection", ...], all: false }` | Turns Microsoft Defender protections back on (section 3.1). Followed by `antivirus` inventory. |
| `inventory` | `{ sections: ["system", ...] }` | Empty list = all sections. |
| `reboot` | `{ delay_seconds: 60, message, force: true }` | `shutdown /r`. A restart or shutdown that is already scheduled on the device, for example after updates, is called off first, and the job's output says so (agent 0.1.45 and later; earlier ones fail). |
| `shutdown` | `{ delay_seconds: 60, message, force: true }` | `shutdown /s`, as `reboot`. |
| `process_kill` | `{ pid }` | |
| `list_processes` | `{ }` | Final `result`: `{ processes: [{pid, name, user, cpu_percent, mem_bytes}] }`. |
| `uninstall_agent` | `{ }` | Removes the service, tray, and data, after sending the final update. Keeps no device keys (section 1.1). |
| `library_fetch` | `{ files: [...] }` | Places library files ahead of time (section 15.3). At most 100 files. |
| `bitlocker_enable` | `{ mount_point: "C:", encryption_method: "XtsAes128"\|"XtsAes256"\|"Aes128"\|"Aes256", used_space_only: true, hardware_test: false }` | Turns BitLocker on for the Windows drive, recovery key first (section 3.2). Final `result`: `{ mount_point, protector_id, status, protection, percent, method, used_space_only, restart_required }`. Followed by `encryption` inventory. |
| `bitlocker_resume` | `{ mount_point: "C:" }` | Turns suspended BitLocker protection of the Windows drive back on (section 3.3). Final `result`: `{ mount_point, status, protection, percent, method }`. Followed by `encryption` inventory. |

`run_as: "user"` runs the process in the active console session with the signed-in user's token
(`WTSQueryUserToken` + `CreateProcessAsUser`). If nobody is signed in the job fails with `error: "no user is signed in"`.

A job that runs past its `timeout_seconds` fails with `error: "the job timed out and its processes were stopped;
anything it had done by then may have taken effect, so check the device"`: stopping a job undoes nothing it already
did.

Unknown kinds fail immediately with `error: "unsupported job kind"`. A payload that cannot be read fails with
`error: "invalid payload: <what>"`, which names a missing field or says that a value has the wrong type or is not one
of the allowed choices, without repeating the value. `null` in place of a list or map (`variables`, `packages`,
`features`, `sections`) counts as empty, so `{ "packages": null, "all": true }` upgrades everything.

**Script variables.** At most 200, each value at most 32 KiB, and the script at most 2 MiB. A name is letters,
digits, and `_`, does not start with a digit, and has at most 128 characters. Names that decide what an interpreter or
Windows loads, or that the agent uses itself, are refused whatever their case (`variable name <name> is reserved`):
`PATH`, `PATHEXT`, `ComSpec`, `SystemRoot`, `windir`, `SystemDrive`, `ProgramData`, `ProgramFiles`, `ProgramW6432`,
`CommonProgramFiles`, `CommonProgramW6432`, `ALLUSERSPROFILE`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, `TEMP`,
`TMP`, `PSModulePath`, `PSExecutionPolicyPreference`, `__PSLockdownPolicy`, `NoDefaultCurrentDirectoryInExePath`,
`PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONHOME`, `PYTHONINSPECT`, `PYTHONUSERBASE`, `PYTHONNOUSERSITE`, `PYTHONSAFEPATH`,
`PYTHONEXECUTABLE`, `PYTHONPLATLIBDIR`, `PYTHONWARNINGS`, `PYTHONBREAKPOINT`, `PERL5LIB`, `PERL5OPT`, `PERLLIB`,
`RUBYLIB`, `RUBYOPT`, `NODE_OPTIONS`, `NODE_PATH`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`,
`BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PS4`, and every name starting with `KJ_`, `ITKJ_`, `KAJIGGER_`, `COR_`,
`CORECLR_`, `COMPLUS_`, `DOTNET_`, `LD_`, `DYLD_`, or `BASH_FUNC_`. A script that needs one of them (for example
`DOTNET_CLI_TELEMETRY_OPTOUT`) sets it itself.

**Custom fields in scripts.** `fields` of a `script` job holds the custom field values the script may read, by
environment variable: `KJ_FIELD_<KEY>` for the device's fields and `KJ_CLIENT_FIELD_<KEY>` for its client's. They are
apart from `variables`, where names starting with `KJ_` are refused. The server adds the values that are not secret to
every script job of the device, whether the script reads them or not, and a secret field's value only when the script's
`content` has the variable's name (whole, in any case). A value the agent cannot accept never fails the job: the agent
leaves it out and runs the script. It leaves out a name that is not one of the two forms, a value that is not text,
holds a null character, or is longer than 32 KiB, and everything past the first 200 (by name). When it left any out, the
final `result` is `{ skipped_fields: [{ name, reason }] }`, which the server shows with the job. The server sends at most
1 MiB of field values per job. Values can be secrets: they are never logged.
`docs/protocol-samples/script-job.json` is a complete job; the tests of both sides read it.

Agents without `script_fields` (0.1.43 and older) ignore `fields` and run the script without the values, so the server
does not send them any. The job then says that the script ran without the custom fields it reads, and the server does not
use the result of a script check that ran that way. A script that names a secret field is not sent to such an agent: the
server fails the job, so the script never runs with an empty password.

**Scans for Windows updates only.** When the server cannot read the Chocolatey license or a source's password, it does not
send jobs that install, update, or remove packages, but Windows updates go on: `patch_scan` and `patch_install` carry
`windows_only: true` and no `chocolatey` (`docs/protocol-samples/patch-scan-windows-only.json`; the tests of both sides
read it). Agents up to 0.1.43 ignore it and run `choco outdated` with the sources the device has, as they do for every
periodic inventory, and send an empty list when that fails. So until the settings can be read again, the server uses
nothing that any agent lists, or leaves out, as a missing software update (section 2.3, `scans`).

**Programs the agent finds on the device.** PowerShell and cmd are Windows' own. Python comes from `PATH`, or else from
the list of the Python launcher (`py -0p`; the launcher itself never starts the script), and bash is Git for
Windows' `bash.exe` under Program Files or one in `PATH`. Only `PATH` folders on a fixed local drive are searched
(`C:\Tools`, also written `C:/Tools`); network folders (`\\server\share`, or a letter mapped to one) are skipped
without being opened, so SYSTEM never signs in to another computer to look for a program. Chocolatey is `choco.exe`
in `%ChocolateyInstall%` or `%ProgramData%\chocolatey`. Each is used only when nobody but SYSTEM, Administrators, and
TrustedInstaller can change it, add files beside it, or rename a folder above it, it sits on a fixed drive, and no
folder on the way is a link or junction. A program, or a folder on the way, owned by a member of the local
Administrators group (directly or through a domain group) counts as owned by an administrator; this is how
Windows records what an administrator installs when it makes the installing account the owner. When that
membership cannot be checked (a domain account with no domain controller in reach), the program is refused. Any user may create folders under `%ProgramData%` and in many folders that installers add to `PATH`, so a
program that fails this is never run: the next candidate is tried, and when none is left the job fails with
`<path> is not used: <reason>` (for example `... can be changed by Users (S-1-5-32-545), who is not an
administrator`). A `choco.exe` that fails it also leaves the `software` inventory without Chocolatey packages, and
the agent does not install Chocolatey into an existing Chocolatey folder that fails it
(`Chocolatey will not be installed into <folder>: <reason>`). From agent 0.1.44 both also check every file and folder
directly in the Chocolatey folder, each by its own owner and permissions: an item that was there before the folder was
closed keeps its own. The agent does not change or remove such an item; an administrator has to look at it. Both messages
end with what to do about the item they name.

Whoever could change the item may also have put something in it, so the administrator looks at the content first, not only
at the name: `helpers` and `extensions` hold scripts that run as SYSTEM. An item that belongs to Chocolatey as a whole
(`lib` after an installation by someone who is no longer an administrator, for example) is given back in a command prompt
or PowerShell run as administrator:

```
icacls "C:\ProgramData\chocolatey\lib" /setowner "*S-1-5-32-544" /L
icacls "C:\ProgramData\chocolatey\lib" /reset /L
```

If in doubt, the item is removed and Chocolatey installed again. When the message names the Chocolatey folder itself,
`/reset` would be wrong: until the next command, every user could add files to it and to every folder in it, as in
`%ProgramData%`, and the agent does not look deeper than the items directly in the folder. So the second command replaces
all rules with those Chocolatey's setup gives the folder, in one step. It works in Windows PowerShell, run as
administrator, not in a command prompt:

```
icacls "C:\ProgramData\chocolatey" /setowner "*S-1-5-32-544" /L
$a = New-Object Security.AccessControl.DirectorySecurity; $a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)', 'Access'); (Get-Item -LiteralPath 'C:\ProgramData\chocolatey').SetAccessControl($a)
```

The commands also work when the account in the message was deleted. They change only the file or folder they name; what is
inside follows where it inherits. Do not add `/T`: it goes through links to other folders and would change those too. What
is deeper inside keeps its owner; when that is an account someone still uses, remove the item instead. On `logs`, `/reset`
also takes away the right of users to write to Chocolatey's log.

**The first installation of Chocolatey.** From agent 0.1.44 Chocolatey's folder is closed from the moment it exists:
administrators and SYSTEM change it, users read it. Chocolatey's installer makes the folder first and closes it a moment
later, and it installs nothing when the folder exists beforehand, even an empty one. So the agent makes the folder while
the installer runs. The installer gets a `TEMP` of its own, a new folder inside the agent's (section 4.4). It makes its
work folder there, `chocolatey\chocoInstall`, after it looked for an existing installation and before it downloads
Chocolatey. As soon as that work folder appears, the agent makes the installation folder in one step with its rules, and
checks it. When something else made the installation folder by then, or the installer uses it without its work folder, the
agent stops the installer with everything it started, and the job fails with `Chocolatey was not installed: <reason>`. The
installer also ends when the agent does. The folder the agent made is removed again when the installer left it empty. Any
other folder without a `choco.exe` stays, an empty one too, and the job fails and says that it is in the way. Jobs run side by
side, but only one at a time looks for Chocolatey and installs it: a second one waits, then finds Chocolatey, or installs it
itself when the first did not. The installation folder is the same as before, and an existing installation stays where it is.

Chocolatey's own installer stops when any `choco`
program is in `PATH` ("An existing Chocolatey installation was detected"), and another product may put its own copy of
Chocolatey there. From agent 0.1.36 the installer runs with a `PATH` that leaves out the folders holding a `choco`
program (any `PATHEXT` extension) and every folder not on a fixed local drive (not opened, as above); the job's output
names the folders left out. The other copy and its `PATH` entry stay as they are, the agent's own Chocolatey goes into
`%ChocolateyInstall%` or `%ProgramData%\chocolatey`, and the agent runs only that one, by full path. Earlier agents fail
with `Chocolatey was installed but its executable was not found`. The agent's own PowerShell scripts (inventory,
Defender, firewall, BitLocker) load modules only from `%ProgramFiles%\WindowsPowerShell\Modules` and Windows' own
module folder, and find Windows' programs before anything else in `PATH`; technician scripts run with the machine's
settings. A program that another program holds open in a way that would make starting it wait (any user can do this
to a file they may read, `powershell.exe` included) is waited for at most 10 seconds; then the job fails with
`<path> was not started: <reason>`, for example `... another program holds an opportunistic lock on it and does not
let go`.

### 3.1 `av_enable`: turning Defender protections back on

`features` lists protections to turn on (only its first 32 entries are read); `all: true` means every protection
below that is off on the device (with or
without `features`). The agent:

| feature | `Set-MpPreference` | counts as on when |
|---|---|---|
| `realtime_protection` | `-DisableRealtimeMonitoring $false` | `Get-MpComputerStatus` `RealTimeProtectionEnabled` |
| `behavior_monitoring` | `-DisableBehaviorMonitoring $false` | `BehaviorMonitorEnabled` |
| `ioav_protection` | `-DisableIOAVProtection $false` (downloaded files and attachments) | `IoavProtectionEnabled` |
| `cloud_protection` | `-MAPSReporting Advanced` | `Get-MpPreference` `MAPSReporting` is not 0 |
| `pua_protection` | `-PUAProtection Enabled` | `PUAProtection` is 1 (audit counts as off) |
| `network_protection` | `-EnableNetworkProtection Enabled`; on Windows Server first `-AllowNetworkProtectionOnWinServer $true`, without which Windows Server ignores the setting | `EnableNetworkProtection` is 1 (audit counts as off) |

1. Reads Defender's state and the machine policies for each protection (the registry values below). When Defender is
   not the active antivirus it changes nothing and reports why: not installed, not answering, in passive mode or EDR
   in block mode (`AMRunningMode`; another product is primary, and Defender's protections do not run in that mode
   whatever their settings say), or turned off because another product is registered in Windows Security Center
   (Windows turns Defender back on by itself when that product is removed).
2. Skips protections that are already on and calls `Set-MpPreference` for the rest, one at a time, so one refusal
   does not stop the others. A protection that a machine policy keeps off is still set locally, but nothing
   promises that local value survives once the policy goes away (on a Windows 11 test device network protection kept
   it, PUA protection came back in audit mode).
3. Waits up to 20 seconds for Defender to report them on (not for those a machine policy keeps off), reads them
   back, and judges each one. When step 2 does not finish within 180 seconds, the agent still reads the protections
   back: each one it tried is `turned_on` or `still_off` with `cause: "error"` ("the step that turns protections on
   did not finish"). A protection that
   stayed off is explained by, in this order: a machine policy that keeps it off (Group Policy or MDM; a local change
   does not override either), the `Set-MpPreference` error, tamper protection (Defender kept its own value), or
   "unknown" with advice to restart and look for another security product.
4. Adds a warning to a protection that is on when something will turn it off again: a machine policy that also sets
   it off (it may be turned off at the next policy refresh), or this agent's own policy (section 4.2) when it manages
   Defender and sets that protection off (`realtime_protection` / `behavior_monitoring` false, `cloud_protection`
   `disabled`, `pua_protection` / `network_protection` other than `enabled`): the agent sets it back when it next
   applies the policy, at the latest within a day.

Machine policies the agent reads (a value that keeps the protection off is a lock):

| source | key | values |
|---|---|---|
| Group Policy | `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` | `DisableAntiSpyware` = 1 (all of Defender, legacy), `PUAProtection` other than 1 |
| Group Policy | `...\Windows Defender\Real-Time Protection` | `DisableRealtimeMonitoring`, `DisableOnAccessProtection` (real-time), `DisableBehaviorMonitoring`, `DisableIOAVProtection` = 1 |
| Group Policy | `...\Windows Defender\Spynet` | `SpynetReporting` = 0 |
| Group Policy | `...\Windows Defender\MpEngine` | `MpEnablePus` other than 1 |
| Group Policy | `...\Windows Defender\Windows Defender Exploit Guard\Network Protection` | `EnableNetworkProtection` other than 1 |
| MDM (Policy CSP) | `HKLM\SOFTWARE\Microsoft\PolicyManager\current\device\Defender` and `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Policy Manager` | `AllowRealtimeMonitoring`, `AllowOnAccessProtection`, `AllowBehaviorMonitoring`, `AllowIOAVProtection`, `AllowCloudProtection` = 0; `PUAProtection`, `EnableNetworkProtection` other than 1 |

Final `result`: `{ features: [{feature, result, cause?, reason?, warning?}], notes: [], running_mode }`, in the order of
the table above. `result` is `turned_on`, `already_on`, `still_off`, or `not_supported`. `cause` (for `still_off` and
`not_supported`) is one of `group_policy`, `mdm`, `passive_mode`, `other_antivirus`, `defender_off`,
`not_installed`, `not_answering`, `error`, `tamper_protection`, `unknown`, `manual_only`, `no_setting`,
`unknown_feature`. `reason` and `warning` are sentences for the technician; the job output has one line per protection
too. The job succeeds when every protection it was asked for is on (or `all` found nothing off) and fails with
`error: "<n> of <m> protections are still off"` otherwise. `features` may be empty when `all` found nothing to do.

Not turned on by this job:

- `tamper_protection` (reported as `not_supported`, `cause: "manual_only"`): Windows does not let scripts change it
  ("You can't use PowerShell to configure tamper protection during normal operation", Microsoft Learn). It is turned on
  in the Windows Security app on the device by a local administrator, in an Intune antivirus policy for devices
  onboarded to Defender for Endpoint, or for the whole tenant in the Microsoft Defender portal. The server refuses a
  request for it with that guidance.
- `network_inspection` (`not_supported`, `cause: "no_setting"`): `Set-MpPreference` has no documented setting for it.
- Controlled folder access and attack surface reduction rules: opt-in hardening that can block legitimate programs;
  set them through the policy (section 4.2).

The kind is refused in safe mode (section 5).

### 3.2 Turning BitLocker on (`bitlocker_enable`)

The order is what makes it safe: the recovery key is on the server before anything is encrypted.

1. A job whose time limit (`timeout_seconds`) is under 180 seconds fails at once, because the key could not be
   stored on the server in time; nothing is changed. Otherwise the agent runs the `readiness` checks again
   (section 2.1, `encryption`). The job fails before any change when
   `mount_point` is not the Windows drive, `state` is not `ready`, or group policy on the device requires a different
   method or encryption type. A drive Windows already encrypted but never protected ("waiting for activation": fully
   encrypted, protection off, no protectors; common on Windows 11) is `ready`; its method and encryption type stay as
   they are, and Windows runs no hardware test for it, so `hardware_test` is ignored and step 4 protects it at once.
   (A bootable CD or DVD in a drive also stops it: Windows refuses the TPM protector then; see the `boot_media` check.)
2. It adds a recovery password protector (`Add-BitLockerKeyProtector -RecoveryPasswordProtector`). Nothing is encrypted
   yet. Warnings are switched off, so the password Windows prints as a warning never reaches any output.
3. It sends `bitlocker_escrow` and waits for `bitlocker_escrow_ack`. No answer within two minutes, `stored: false`,
   or a canceled job removes the new protector again (`Remove-BitLockerKeyProtector`) and fails the job: the drive is
   as it was. A job canceled or stopped at its time limit before that removal finished still has the key removed,
   by the agent after the job ended; until that is done, another `bitlocker_enable` fails with `Another job is
   turning BitLocker on right now; nothing was changed.`
4. Only then: `Enable-BitLocker -TpmProtector` with the method, `-UsedSpaceOnly` when asked, and `-SkipHardwareTest`
   unless `hardware_test` is true. With the hardware test, Windows checks at the next restart that the TPM unlocks the
   drive and starts encrypting after it (`state: "pending_restart"` until then). On a drive Windows already encrypted,
   `Enable-BitLocker` only adds the TPM protector and leaves protection off (the clear key stays), so the agent then
   runs `Resume-BitLocker`, which switches the protectors on and removes the clear key; the job succeeds only when the
   drive then reports protection on. If `Enable-BitLocker` or that last step fails while the drive is still as it was
   (unprotected, not being encrypted), the protectors the job added are removed again; if the drive changed, nothing
   is undone and the error says so (the key is stored either way).

The job's output describes each step (key IDs, never passwords). The server sends it only to an approved, connected
device whose agent announced `bitlocker_enable` and is not in safe mode, whose policy stores recovery keys
(`agent.escrow_recovery_keys`), and which has no other `bitlocker_enable` or `bitlocker_resume` job queued or running.
Data drives are not covered yet.

A technician's job may have waited in the server's queue for an offline device, for up to 30 days, so the `readiness`
the server saw when it queued the job can be that old. That is why step 1 runs the checks again and trusts nothing
from before. The server checks the agent (capability, safe mode) and the policy's key storage when the device
connects; a job that fails there is never sent.

### 3.3 Resuming BitLocker (`bitlocker_resume`)

For a Windows drive that is fully encrypted while its protection is suspended (protection off, protectors present).
Capability `bitlocker_resume` (agent 0.1.44 and later).

1. The agent reads the volume again. The job fails before any change when `mount_point` is not the Windows drive, the
   drive is not fully encrypted, or it has no TPM protector or no recovery password. When protection is already on the
   job succeeds and changes nothing.
2. It runs `Resume-BitLocker` and reads the volume: the job succeeds only when protection is then on.

It shares the lock of `bitlocker_enable` (one of either at a time), and the server queues it only when it holds a
recovery key for the drive. A configuration queues it once the device has restarted and a day has passed; a technician
queues it with the request that turns BitLocker on, at once or for an offline device as in section 3.2. Agents report
such a drive as `blocked` (the `os_volume` check); the server's API shows it as `suspended`.

### 3.4 Windows updates that fail

Capability `update_repair`. The agents that list it also send the fields below.

**The result of `patch_install`** has per update, besides `hresult`: `code`, the same number as people look it up
(`"0xC19001E1"`, left out when there was no error); `ended_at`, when its installation ended by the device's clock; and
`feature: true` for a new version of Windows. Such an update installs during the restart that follows, so `installed` only
says that it is ready for that restart. Microsoft requires a commit right before it (`IUpdateInstaller4::Commit`), once
only. The agent makes that call when it restarts the device itself, whether after `patch_install` or for a `reboot` job:
right away when the restart is at most 5 minutes away, otherwise 5 minutes before it. A restart that someone starts at the
device is not committed.

**The `patches` inventory** has `booted_at`, when Windows last started, and `failures`: the updates in `missing` whose last
installation failed, read from the System event log (provider `Microsoft-Windows-WindowsUpdateClient`, events 19, 20, and
43, the last 60 days). That includes installations Windows started by itself, and those that failed during a restart.
`failures` is left out when the log could not be read; an empty list means that none failed.

```json
{ "update_id": "…", "code": "0xC19001E1", "started_at": "2026-12-10T09:30:00Z", "failed_at": "2026-12-10T10:00:30Z",
  "times": 3, "first_failed_at": "2026-12-03T10:02:00Z",
  "evidence": { "free_bytes": 75161927680, "reboot_pending": true,
    "service_off": { "at": "2026-12-10T10:00:21Z", "times": 84 }, "setup_result": "0xC1900101",
    "setupdiag": { "rule": "DiskSpaceBlockInDownLevel", "failure": "…", "details": "…", "advice": "…" },
    "blocking_apps": ["…"], "blocking_drivers": ["oem12.inf"], "hold": "…", "log": ["…"], "note": "…" } }
```

`started_at` is left out when Windows did not write down the start of that try. `times` counts the failures since the
update was last installed. In `evidence`, what is not known or not the case is left out:

| Key | What it is |
|---|---|
| `free_bytes`, `reboot_pending` | Free space on the Windows drive, and whether a restart was pending, when the agent first saw the failure |
| `service_off` | The Windows Update service was set to disabled `at`, during the installation and at most a minute before the failure. `times` is how often in the 7 days up to the failure, as far as the log goes back |
| `setup_result` | The code Windows Setup itself ended with |
| `setupdiag` | What Microsoft's SetupDiag makes of Setup's logs |
| `blocking_apps`, `blocking_drivers` | What Setup's compatibility report says keeps it from going on |
| `hold` | Microsoft's safeguard hold for the version being installed |
| `log` | The last errors in Setup's log, at most 8. They need not be the cause |
| `note` | Why something could not be read |

All but the first three are for a new version of Windows only. The agent collects the evidence once per failure and keeps it,
since Windows deletes Setup's files; it uses only files that are newer than the start of that installation. When Setup left
no SetupDiag result, the agent runs the `SetupDiag.exe` that Setup put in `C:\$WINDOWS.~BT\Sources` (`/NoTel`, so it sends
nothing to Microsoft). It does so only when Microsoft signed that file and only administrators can change its folder, and never in safe mode.

**`service_off`** comes from event 7040 of the Service Control Manager, in the same log. It says that the start type became
"disabled", not who did it: usually a program, but a person can, too. `reset_update_files` only stops the service, which leaves
no such event. It is left out when the log does not show it for certain:

- The start of the installation (event 43) is not on record. The service may have been off already then, which is another problem.
- The log no longer goes back to the failure's minute. When it goes back less than 7 days, `times` is too low.
- The language of Windows is not English: Windows writes the start type in its own language, and the agent knows only the
  English word.

The server then explains the failure as if nothing had been found: `0xC19001E1` alone stays unknown.

**`update_repair`** does one of these. None restarts the device, and it never runs at the same time as `patch_install`.

- `reset_update_files`: stops Windows Update's services, renames `SoftwareDistribution\DataStore`,
  `SoftwareDistribution\Download`, and `System32\catroot2` to `<name>.itkj-old`, and starts the services again. Windows makes
  new folders and downloads what it needs again; the list of past updates in Windows' settings starts over. The old
  downloads are deleted, the other two folders stay until the next reset. When a folder is in use, the renamed ones get
  their names back and the job fails.
- `repair_system_files`: `DISM /Online /Cleanup-Image /RestoreHealth`, then `sfc /scannow`.
- `free_disk_space`: deletes files in `C:\Windows\Temp` that are older than a week, then
  `DISM /Online /Cleanup-Image /StartComponentCleanup`, without `/ResetBase`, so installed updates can still be uninstalled.

**What the agent leaves alone.** It never changes the start type of a Windows Update service and sets no Windows Update
policy. Only `reset_update_files` stops those services, for as long as it runs; if the agent itself is stopped
meanwhile, Windows starts them again when it needs them. With `patching.enabled` false the server starts no scans,
installations, or repairs by itself; a technician still can. After an uninstall, the folders `reset_update_files` set
aside stay, and so does what configurations changed (section 16.32). Of those, `compatibility_appraiser_off` can keep
Windows from offering a new version, and a `registry` part may have written Windows Update policies: take such
configurations off the device before the agent goes.

A `repair` the agent does not know fails the job. What an error means, and which repair can help, is for the server to say
(docs/api/rmm.md, "Windows updates that fail").

## 4. Policy config

The server sends the *effective* policy (parent chain already merged). Every key is optional; the agent
uses the defaults shown when a key is absent. `null` counts as absent (the default applies), and `null` items in a
list are left out. A value of the wrong type (a number as a string, a fraction where a whole number belongs) makes
the agent refuse the whole policy, and so does a value that crashes the code that reads it: it keeps the policy it had,
logs why on the device (`itkj-agent status` shows it too, section 8), reports a `policy_refused` event (section 2; the
device's activity shows it), and its heartbeats go on reporting the old `policy_version`. Keys the agent does not know
are ignored; `agent.trust_signing_certificate` (section 10) and `antivirus.on_threat.create_ticket` and `alert_severity` are for the server only.

```json
{
  "agent": { "heartbeat_seconds": 60, "inventory_minutes": 60, "threat_poll_seconds": 60, "escrow_recovery_keys": true },
  "tray": { "enabled": true, "help_request": true, "company_name": "Kajigger MSP", "support_phone": "", "support_email": "" },
  "antivirus": { ...4.2... },
  "lockdown": { ...4.1... },
  "conditions": [ ...4.3, agent-evaluated types only... ],
  "desktop_preview": { ...section 13, present only while previews are on... },
  "disk_scan": { ...section 11.4, "The nightly scan", present only while it is on... },
  "jit": { ...section 14.1, present only while the JIT admin module is on... },
  "library": { ...section 15.2... },
  "configurations": { ...section 16.1... },
  "chocolatey": { ...4.5, present only while a proxy is set... }
}
```

The agent takes back what a new policy no longer lists (configurations, library files, the JIT admin module), so the
server sends a policy only when it could read every part of it. While its database does not answer, it sends none: the
device keeps the policy it has, and the server looks again at the next heartbeat.

Scheduled scripts, software deployment, and patch windows are scheduled by the server, which sends ordinary
jobs when they are due. The agent does not need to understand those policy sections.

### 4.1 Lockdown (network isolation)

```json
"lockdown": {
  "allow": ["203.0.113.10", "10.0.0.0/8", "dc01.corp.local"],
  "allow_dns": true, "allow_dhcp": true,
  "message": "This computer has been isolated by IT because of a security issue. Contact support."
}
```

When `isolation_desired` becomes true the agent:

1. Saves the current Windows Firewall profile state (enabled flags and default actions) to `%ProgramData%\ITKJ\Endpoint Agent\lockdown-backup.json`.
2. Resolves the server host and every FQDN in `allow` to IPs (and re-resolves every 5 minutes while isolated). Only
   the first 1,000 entries of `allow` and the first 64 host names in it are used. Names are looked up side by side,
   within 20 seconds per round, at most 32 addresses each; a name that does not resolve keeps its last known
   addresses. A range broader than /8 (IPv4) or /7 (IPv6) is ignored, and so is a range that would bring the ranges
   before it in the list to more than eight /8s or eight /7s in all, since too little would be left to block.
3. Creates firewall rules in the group `ITKJ Lockdown`:
   - **Allow** rules, inbound and outbound, for the server IPs and the `allow` list.
   - **Block** rules for every address outside that allowed set. Windows Firewall evaluates block rules before allow
     rules, so this is what stops rules that already exist on the machine (Remote Desktop, file sharing, per-application
     outbound rules) from bypassing isolation; changing the default action alone does not. The agent computes the
     complement of the allowed addresses as address ranges (IPv4 and IPv6) and blocks, for those ranges:
     outbound TCP (all remote ports, except 53 when `allow_dns`), outbound UDP (all remote ports, except 53 when
     `allow_dns` and 67 when `allow_dhcp`), inbound TCP, inbound UDP (all local ports, except 68 when `allow_dhcp`),
     and ICMPv4, ICMPv6, GRE, ESP, and AH in both directions. `allow_dhcp` also exempts DHCPv6 (remote UDP 547 out,
     local UDP 546 in). Other IP protocols are stopped by the default Block action only. When an allowed address is IPv6, link-local and multicast
     ICMPv6 (neighbor discovery) stay allowed so the allowed address remains reachable.
   - Loopback is never blocked. With `allow_dns`, outbound port 53 is open to every address, so a program on the
     device could tunnel through isolation over DNS; where that matters, turn it off and put the DNS servers the
     allowed host names need on the allow list.
   - Rules are split at 500 addresses each, and the resolved allow list is capped at 500 addresses (the server's own
     addresses are never dropped by the cap).
4. Enables all three firewall profiles and sets default inbound **and** outbound action to Block. If Group Policy
   or MDM keeps the firewall off, or makes it ignore local rules, for the profile of a network in use, the change is
   rolled back and reported as an error (`lockdown was rolled back: a policy keeps the firewall off for the Domain
   profile`); such a policy on profiles of networks not in use is only logged. While isolated the agent checks this
   every 5 minutes and reports a problem once, as an `isolation_changed` event with severity `error`
   (`Isolation does not hold on the networks in use now: ...`), and again only when the problem changes or after
   isolation held in between. A round in which the agent could not tell which networks are in use reports nothing.
5. Verifies it can still reach the server. If it cannot within 60 seconds, it rolls the change back and reports
   `event` `isolation_changed` with severity `error`. The agent must never strand a machine it can no longer manage.
6. Reports `isolation_actual: true` and an `isolation_changed` event; the tray shows `message`. When allow-list
   entries were left out (too broad, not resolvable, past a limit, not an address or host name), the event says so,
   for example `Device isolated: <reason>. 2 allow-list entries were ignored: "0.0.0.0/0" (broader than /8);
   "nas01.corp.local" (does not resolve).`: up to three by name, the rest counted. That is the first place to look
   when an address on the allow list cannot be reached during isolation.

Releasing isolation removes the `ITKJ Lockdown` rule group and restores the saved profile state. When the saved
state is missing or unreadable, Windows' defaults are restored instead (firewall on, inbound blocked, outbound
allowed) and the release is reported with an error. When restoring the profiles fails, the lockdown rules stay and
the device stays isolated, so the agent can still reach the server. A release that restored the firewall but could
not record that on the device is reported as not isolated, with an error that says so; if the agent restarts before
the record is corrected, it applies isolation again until the server's `welcome` or `state` releases it. An
isolation attempt cut off by a restart is undone at the next start (`isolation_changed`, severity `error`: `An
interrupted lockdown attempt was undone at startup`). A release cut off after the firewall was restored is finished
at the next start (`isolation_changed`, severity `warning`, source `startup`, `isolated: false`: `An interrupted
release of device isolation was finished at startup`); one cut off before that leaves the device isolated, and
isolation is applied again.
While isolated, the agent rebuilds the rules whenever the resolved address set changes (FQDN re-resolution, server address change).

An isolated agent needs no DNS to come back. It connects to the server's allowed addresses directly, for the
WebSocket as well as for uploads and downloads, and looks the server's name up only when a WebSocket connection fails
at all of them. TLS still checks the certificate against the server's name.

When the lockdown blocks DNS, the agent cannot see that the server's address changes. While an isolated agent is
connected, the server therefore looks up its own name and sends the addresses in a `state` message
(`{ "type": "state", "server_addresses": ["203.0.113.10"] }`): at a heartbeat, every 15 minutes, and only to an agent
that uses that name. The agent keeps up to 8 of them (no loopback, link-local, or multicast address) and allows them
next to those its own lookup found last, but only as long as a lookup of the name gives nothing. A new list replaces the
one before.

The address in use stays allowed, and is tried first, whatever a lookup or the server says: the end of the connection
on which the server last welcomed the agent, over https with a certificate valid for its name. It closes once the server
has welcomed the agent at another address, unless a lookup or the server still names it. When that other address is one
from the message, the message's list also takes the place of what the last lookup found: the addresses from before the
isolation close too, unless the server still names them. A lookup that works decides again.

A private address (RFC 1918, 100.64.0.0/10, or fc00::/7) is another computer in every network but the server's. The agent
takes one from the message only when its own lookup found it or it is the address in use. A device isolated in the
server's own network therefore keeps working at the server's private address, also after a restart.

Two changes of address leave an isolated device without a way to the server until it can look the name up: one while the
device is not connected, and one to a new private address. The same happens to a laptop that was isolated in the office
at the server's private address and has since reached the server from home at the public one: the private address is
closed, because it may belong to another computer later, so back in the office the laptop connects only if the public
address works from inside. With `allow_dns` off, put DNS servers the devices can use in each of these networks on the
allow list, or release them before such a change. Agents up to 0.1.43 ignore the message, and they find the server
only by name: they need those DNS servers, or an isolated agent does not come back after its connection ends.

Lockdown state survives reboots: the agent re-applies it at startup before connecting, whatever the firewall shows,
and reports `Device isolation re-applied at startup` (severity `warning`), followed by the ignored allow-list
entries as in step 6.

Someone with administrator rights on the device can remove the lockdown from the firewall. The agent puts it back
rather than treating the device as released:

- At a refresh (every 5 minutes): when neither lockdown rules nor a blocking profile are left, it applies the whole
  lockdown again and reports `isolation_changed` with severity `error`, `isolated: true`, source `server`: `Isolation
  does not hold on the networks in use now: the lockdown had been removed from the firewall (...); the agent applied
  it again`. When only the rules are gone while a profile still blocks, it creates the rules again.
- At startup: the `Device isolation re-applied at startup` event then begins with `The lockdown had been removed
  from the firewall ...`.

A release the server asks for is never undone this way.
In `safe_mode` the agent never changes the firewall; it reports an `isolation_changed` event with severity
`warning` and message `lockdown skipped: agent is in safe mode`.

### 4.2 Antivirus (Microsoft Defender)

```json
"antivirus": {
  "manage": true,
  "realtime_protection": true, "behavior_monitoring": true, "cloud_protection": "advanced | basic | disabled",
  "sample_submission": "safe | all | never | prompt", "pua_protection": "enabled | audit | disabled",
  "network_protection": "enabled | audit | disabled", "controlled_folder_access": "enabled | audit | disabled",
  "scan_archives": true, "scan_removable_drives": false, "scan_network_files": false, "scan_email": false,
  "quick_scan": { "enabled": true, "time": "12:00" },
  "full_scan": { "enabled": true, "day": "sunday", "time": "02:00" },
  "signature_update_hours": 4, "cpu_load_percent": 50,
  "exclusions": { "paths": [], "extensions": [], "processes": [] },
  "threat_actions": { "low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "remove" },
  "asr_rules": { "56a863a9-875e-4185-98a7-b882c64b5ce5": "block", "d4f940ab-401b-4efc-aadc-ad5f3c50688a": "audit" },
  "asr_allow_own_programs": true,
  "on_threat": { "lockdown": "never | severe | high | any" }
}
```

`asr_rules` maps an attack surface reduction rule GUID (lowercase) to `block`, `audit`, `warn`, or `off`. The agent
applies each listed rule with `Add-MpPreference -AttackSurfaceReductionRules_Ids <ids> -AttackSurfaceReductionRules_Actions <n>`
(`off` = 0, `block` = 1, `audit` = 2, `warn` = 6), which sets those rules and leaves every other rule on the machine
as it is. A rule that is not listed is not managed: the agent never changes it, including when it was listed in an
earlier policy version. GUIDs must be validated as GUIDs before use; unknown GUIDs are passed through (Microsoft adds
rules over time) and a rule Defender rejects is logged and skipped without failing the rest. The `antivirus` inventory
reports what the machine has: `asr_rules: [{ "id": "<guid lowercase>", "action": "block" | "audit" | "warn" | "off" }]`
from `Get-MpPreference` (`AttackSurfaceReductionRules_Ids` / `_Actions`; action 5 or anything unknown is omitted).

`asr_allow_own_programs` (default `true` when absent) concerns one rule, `01443614-cd74-433a-b99e-2ecdc07bfc25`
("Block executable files from running unless they meet a prevalence, age, or trusted list criterion"). Defender
decides that rule by how often and how long Microsoft's cloud has seen a file, not by its signature, so it blocks every
new agent build and ITKJ Remote module however they are signed. While `asr_rules` sets that rule to `block` or `warn`
and this is true, the agent exempts its own folders from that rule only, with
`Add-MpPreference -AttackSurfaceReductionRules_RuleSpecificExclusions_Id <rule> -AttackSurfaceReductionRules_RuleSpecificExclusions <folder>`:
the agent's program folder (`%ProgramFiles%\ITKJ\Endpoint Agent\`), its temporary folder (`<data dir>\tmp\`, where
builds and setup files are downloaded), the temporary folder of the programs it starts as SYSTEM
(`%ProgramData%\ITKJ\Temp\`, section 4.4; agent 0.1.42 and later), ITKJ Remote's program folder (`%ProgramFiles%\ITKJ-Remote\`), and the folder the
module's setup file unpacks itself into (`%LOCALAPPDATA%\itkj-remote\` of the service account, LocalSystem; a
foreground run exempts no folder of its own account's profile). Only
administrators and the system can write to them. The exemptions are added before the rules are applied, so switching
the rule to block never stops the agent. When the rule is set to anything else, is not listed, or this is false, the
agent removes those folders again (only those; exemptions made another way are never touched). The rule's other
exemptions, and every other rule, stay as they are. After changing the rule's exemptions the agent renews the rule:
it sets it briefly to `audit` (or `off`, for a rule in `audit`) and back to its mode, because Defender was seen to
stop enforcing the rule, while still reporting it as `block`, after several of its exemptions were removed in a row.
The `antivirus` inventory reports every per-rule exemption on the
machine: `asr_exclusions: [{ "id": "<guid lowercase>", "paths": ["C:\\...\\"] }]` from
`AttackSurfaceReductionRules_RuleSpecificExclusions_Id` / `_RuleSpecificExclusions` (Defender keeps one rule's
folders as one `|`-joined string). A device whose rule is already on block before the agent is installed blocks the
installer too; install it first, or turn the rule to audit until the policy has been applied once.

When `manage` is true the agent applies these with `Set-MpPreference` whenever the policy changes and once a
day to correct drift, then sends `antivirus` inventory. Exclusions are replaced, not merged. When Defender takes none of
them, or stops answering on the way (error `0x800106ba`, while it starts or updates itself), the agent (0.1.45 and later)
tries again 10 minutes later, then after 20, 40, and so on, up to once a day. When `manage` is
false the agent only reports status. In `safe_mode` it never calls `Set-MpPreference`.

The agent polls Defender detections every `threat_poll_seconds`. A new active threat sends a `threat_detected`
event immediately followed by `threats` inventory. If `on_threat.lockdown` matches the threat's severity
(`severe` = severe only, `high` = high and severe, `any` = everything), the agent isolates itself at once without
waiting for the server, and reports it; the server then records `isolation_desired = true`.

### 4.3 Agent-evaluated conditions

The server evaluates CPU, memory, disk, offline, reboot-pending, antivirus, and patch conditions itself from
heartbeats and inventory. These types are evaluated by the agent because they need local polling:

```json
{ "id": "c1a2", "type": "service", "params": { "name": "Spooler", "state": "stopped", "duration_minutes": 2 } }
{ "id": "d3b4", "type": "process", "params": { "name": "backup.exe", "state": "not_running" | "running", "duration_minutes": 5 } }
{ "id": "e5c6", "type": "event_log", "params": { "log": "System", "source": "disk", "event_ids": [7, 11], "count": 3, "window_minutes": 60 } }
```

The agent checks these once a minute and sends an `event` with `kind: "condition"` when a condition becomes
`triggered` and again when it `reset`s. It does not repeat events while the state is unchanged. It checks at most
256 conditions; the rest of a longer list are not checked (logged on the device).

### 4.4 Agent behaviors worth knowing

- `threats` inventory is sent whenever the detection list or a threat's status changes, not only for new active threats.
- When Defender does not answer (during a platform update, for example), the agent tries four times and then holds the
  `antivirus` section back, so a short outage does not replace good data. It asks for this section alone once more 20 to
  25 minutes later, whatever `agent.inventory_minutes` is, and sends the answer as it is: with `status: null` and
  `status_error` if Defender still does not answer. The question waits for a connection and survives a restart of the
  agent. Time asleep does not count: after waking, the agent waits for what was left, and at least 5 minutes. After a
  start of the computer the 20 minutes begin again, because Defender starts too, so a computer that is always shut down
  sooner never sends this report; the server shows its last one as overdue. The section is sent at once when another
  antivirus is on. Agents up to 0.1.43 hold it back for as long as Defender does not answer.
- While Defender replaces its own platform it can also answer that it is not running (`running_mode` `Not running`, or
  `am_service_enabled` false). The agent (0.1.45 and later) holds the first such report back too, but asks again after only
  5 minutes, and sends that answer as it is. From then on every inventory says so at once, until Defender runs again. The
  section is sent at once when another antivirus is on.
- The server notes when a device last reported its `antivirus` section. The report counts for two inventory intervals
  (`agent.inventory_minutes`) and two hours, four hours by default. After that the server shows the device's protection
  as not known, the compliance check no longer passes, and the `av_health` condition raises an alert once the device has
  been connected for two hours: enough for a scan for updates and a first report that was held back. A device that was
  away when the report became overdue keeps its last answer, shown with the date of its last contact, for up to 30 days:
  the server compares the times it noted itself, the last frame it received and when the report was due. Once the
  device is back, the answer stays for two hours of connected time. The server adds up the connections, so a computer
  that wakes for a minute at night keeps its answer, and one that is connected for two hours in all without a report does
  not, until it reports. When the interval becomes shorter, the device has the new limit from that moment, or what was
  left of the old one if that is less. A longer interval does not make an overdue report current again; only the next
  report does.
- Agents up to 0.1.43 send no `antivirus` section while Defender is off, which is how Windows leaves it beside another
  antivirus product. An overdue report of such an agent raises an alert only when Defender was the active antivirus in
  the last report, no other product is known, and that report arrived after the server began to note the time of reports
  (migration 0325). Otherwise the server shows the other product, or that the agent must be updated to see the state. So a
  Defender that was already off before that server update is shown as not known, without an alert, until the agent is
  updated. An agent from 0.1.44 is alerted about in any case.
- Another product is known from the last report (`other_products`, when on) or from the `software` section, for eight days
  after it was last seen there. A program in the software list counts as an antivirus when Windows Security Center lists
  it by that name (version, architecture, and a closing "Antivirus" aside) on an approved device of the same client, and
  the device itself did not report it as off. Windows Server has no Security Center, so `other_products` is empty there;
  with any agent, the software list stands in while Defender is off, passive, or does not answer.
- When the online Windows Update scan fails (an isolated or offline device), `patches` inventory reports Windows
  Update's local results instead of an empty list, with `scans.os.state` `incomplete` (agent 0.1.44 and later). When the
  local search fails too, no `patches` inventory is sent.
- `choco outdated` ends with exit code 0 whether its sources answered or not. The agent (0.1.44 and later) reads its
  output for sources that did not answer. When it says that not one installed package was found, something answered in the
  source's place (a sign-in page of a guest network, for example), and the search counts as `incomplete` too. When only
  some were not found, they are named in `scans.software.not_found` (section 2.3). The reason
  names the source by its host only.
- `reboot_pending` comes from the Windows Update and Component Based Servicing markers; pending file rename operations
  alone do not count.
- With tamper protection on, Defender silently ignores some preference changes (the threat default actions in
  particular). The agent reads settings back and logs the ones that did not apply.
- Engaging lockdown takes about 12 seconds; an isolated agent rebuilds its rules at service start before it connects.
- Programs the agent starts as SYSTEM (scripts, Chocolatey and its installer, every other helper) get `TEMP` and
  `TMP` set to a folder only SYSTEM and Administrators can use, `%ProgramData%\ITKJ\Temp\<8 hex characters>`, made
  fresh at each service start (what earlier starts left there is removed), never `C:\Windows\Temp`, where any user
  may prepare folders. Chocolatey's package cache (`--cache-location`) is inside it. The path has no spaces, since
  package scripts often use `$env:TEMP` unquoted. When the folder fails its check before a start, the data folder's
  private `tmp` is used instead. Scripts run as the signed-in user keep that user's own `TEMP`. The folder is exempted
  from the Defender prevalence rule like the agent's other folders, and removed when the agent is uninstalled.

### 4.5 The proxy for Chocolatey

```json
{ "chocolatey": { "proxy": { "address": "proxy.example.com", "port": 8080 } } }
```

The HTTP proxy Chocolatey uses on the device (agent 0.1.50 and later; earlier ones ignore the section). `address` is a
host name or an IP address and nothing else, `port` is 1 to 65535. `docs/protocol-samples/policy-chocolatey-proxy.json` is
a complete section; the tests of both sides read it. When the section is absent, or either value is not of that form, the
agent does what it did before: Chocolatey uses the proxy set on the device, if there is one.

- The agent adds `--proxy=http://<address>:<port>` to every Chocolatey command that may need the network: installs,
  upgrades, uninstalls, replacements, `choco outdated`, and the licensed extension. Chocolatey then uses it for the package
  sources and hands it to the package scripts, before a proxy in its own settings. A script that downloads without
  Chocolatey's functions may ignore it. Chocolatey itself goes around a proxy for local addresses, such as a server name
  without dots.
- The first installation of Chocolatey goes through it too: the agent's download of the installer, and the installer's own
  downloads (the environment variable `chocolateyProxyLocation`).
- Nothing is written to Chocolatey's settings. A proxy someone set there stays as it is. When the policy's proxy
  changes or goes away, that counts from the next Chocolatey command after the device got the policy.
- When Chocolatey's output shows that the proxy was the problem, the job's error starts with the reason: `Chocolatey could
  not reach the proxy <address>:<port>, set in this device's policy`, that its name could not be resolved, or that it asks
  for a user name and password, which the agent does not have. `choco upgrade` ends with exit code 0 even when the proxy
  kept it from every source; the agent fails the job then. A search for updates that failed this way is `incomplete` with
  the same reason (section 2.3, `scans`). The server recognizes these errors by `, set in this device's policy`.

## 5. Safe mode

`itkj-agent run --safe` is for development on a machine you care about. In safe mode the agent refuses the
job kinds `software_install`, `software_uninstall`, `software_upgrade`, `software_replace`, `patch_install`, `av_threat_action`,
`av_enable`, `reboot`, `shutdown`, `process_kill`, `uninstall_agent`, `bitlocker_enable`, `bitlocker_resume`,
`update_repair`, and `library_fetch` with
`status: "failed", error: "refused: agent is in safe mode"`, never changes Defender preferences, and never
touches the firewall. Scripts still run, as the user who started the agent, except scripts that name library files
(section 15), which are refused the same way.

## 6. HTTP endpoints

The size and time limits of section 1 are those of every request without a valid credential, whatever it calls. A help
request (`/tickets`) from an approved device has no time limit, so a screenshot gets through over a slow line.

| endpoint | auth | purpose |
|---|---|---|
| `POST /agent/v1/enroll` | deployment ID or enrollment token in body | section 1 |
| `GET /agent/v1/ws` | device key | section 2 |
| `GET /agent/v1/whoami` | device key | `{ "device_id": 42 }`: the device the key belongs to. Agents call it at a new server address before they move there (section 2.5). `401` as for the WebSocket. |
| `POST /agent/v1/uninstalled` | device key | `itkj-agent uninstall` calls it: the key ends, and for 30 days only proves which device a new installation is (section 1.1). Response: `{ "proves_until": "<time>" }`. `401` when the key is not the device's or has ended already, `403` for a computer that waits to be confirmed; servers before these rules answer `404`. |
| `POST /agent/v1/tickets` | device key | Help request from the tray. `multipart/form-data` with fields `subject`, `description`, `user_name`, `user_email` (optional), `phone` (optional) and an optional file part `screenshot` (PNG or JPEG, at most 10 MiB). Response: `{ "ticket_id": 7, "number": 1007 }`. The server keeps at most 300 bytes of `subject`, 20,000 of `description`, 200 of `user_name` and of `user_email`, and 60 of `phone`; text outside ASCII takes more than one byte a character, so it can end up shorter than the agent's limits (section 7). A `user_email` that is not one plain valid address is not stored as the requester; it is shown in the ticket text instead. The server also limits help requests on its own: at most 30 an hour and 100 a day from one device, and 500 a day for all devices of a client; over a limit it answers `429` with `code` `rate_limited` and creates nothing, and the agent keeps the request and tries again later. |
| `GET /agent/v1/download/{component}?os=&arch=&version=` | none | A build file: `agent`, `tray`, `remote` (the ITKJ Remote installer for devices), `viewer` (ITKJ Remote Viewer for technicians), or one of the JIT admin module's programs `jit_broker`, `jit_ui`, `jit_credprov` (the last is a DLL, served as `itkj_jit_credprov.dll`), with `X-Kajigger-Version` and `X-Kajigger-SHA256` headers. Without `version`, the newest published build, skipping an agent build whose rollout has halted (what the install script uses); with it, exactly that version (what updates use) or `404`. `404` too when no build is published. |
| `GET /agent/v1/library/{version_id}` | device key | A library file's content, with `X-Kajigger-SHA256` and `Range` support (section 15.4). `403` `not_in_scope`, `404`. |
| `GET /agent/v1/install.ps1` | none | Bootstrap script: downloads the agent and runs `itkj-agent.exe install --server <url> --deploy <deployment ID>`. Takes `-Deploy` (or `-Token` for an enrollment token), `-AllowHttp`, and `-Force`. Where the agent's service (`ITKJEndpointAgent`, or `KajiggerAgent` from before the rename) already exists, the script says so and returns without downloading or changing anything; `-Force` installs anyway, which replaces the agent and enrolls it again. It needs an elevated PowerShell (or SYSTEM) and stages the downloads in a new folder under `%ProgramFiles%` that it closes to everyone but SYSTEM and Administrators before downloading, and removes afterward; it never uses the temporary folder, which is `C:\Windows\Temp`, open to every user, when the script runs as SYSTEM. |

## 7. Tray helper and help requests

`itkj-tray.exe` runs in each user session (started at logon from an `HKLM\...\Run` entry and by the service
when a session appears). It never talks to the server. It exchanges files with the service:

- The tray status, in `%ProgramData%\ITKJ\Endpoint Agent\public\` (written by the service, readable by users):
  `{ "company_name", "support_phone", "support_email", "tray_enabled": true, "help_request": true, "isolated": false, "isolation_message": "", "device_name": "", "agent_version": "" }`.
  The texts come from the policy; the service cleans and cuts them when it writes the status, and the tray again
  when it reads it: company 100, phone 40, email 254, isolation message 1,000 (several lines), device 255, version 32
  characters, and the Ghost Shell notice's technician 100 and ticket 200. The tray reads the status every 5 seconds
  (at most 64 KiB). Without a status it shows its defaults; a status it cannot read changes nothing it already
  shows, so a damaged or oversized file never withdraws the isolation, background-work, or preview notices.

  The status is built so that no user of the device can freeze it for the others:

  - The service writes each status as a new file, `status-<20-digit sequence>.json`. Users can only read it, and
    nobody can lock it against the trays or the service. Sequence numbers only go up, across restarts too, and a
    tray reads the highest one.
  - The service removes older numbered files once nobody has them open; one that a user holds stays until they let
    go. It keeps the `public` folder open so that nobody can keep the trays from listing it.
  - `status.json` is still written, with the same content, for tray helpers from 0.1.19 and earlier. A current tray
    reads it only when there is no numbered file (a service from 0.1.19 or earlier) or when it is newer than the
    newest numbered file (an older service wrote it after a downgrade); if it cannot read it then, it reads the
    numbered file.
  - A tray never waits on a file that someone else holds: it passes it over and keeps what it shows, and does the
    same when the folder cannot be listed. A newest file that cannot be read never sends a tray back to an older
    one.
- `%ProgramData%\ITKJ\Endpoint Agent\spool\tickets\<uuid>.json` (written by the tray; the folder is writable by users):
  `{ "subject", "description", "user_name", "user_email", "phone", "screenshot": "<uuid>.png" | null }`, with the image beside it.
  The service uploads the request (limit 10 MiB, it treats every field as untrusted), then writes
  `<uuid>.result.json` `{ "ok": true, "number": 1007 }` or `{ "ok": false, "error": "..." }` and deletes the request
  files (a file the user still has open is left, and removed by a later cleanup). The service never waits on a file a
  user holds (agent 0.1.42 and later): a result is written under a temporary name and moved in without replacing
  anything, a file already under the result's name is removed first without waiting (when it cannot be, that answer
  is skipped), and each piece of file work is given up after 30 seconds. Answered requests are remembered in the
  private data folder for 8 days, so a request file that stays is never sent twice and costs no work; each scan
  starts after the request the previous one stopped at, so no set of requests can take every scan. The account a
  request counts against is the owner of the request file, read from the same handle as its content; a request whose
  owner cannot be read is refused. Any other name in the folder (not a request, a result, or the screenshot of a
  waiting request) is removed an hour after the service first saw it, whatever its time stamps say; results after a
  day.
  The tray shows the ticket number and deletes the result file. Requests wait in the spool while the agent is offline,
  for at most 7 days (`the request waited too long and was not sent`). The service cleans each text and cuts it:
  subject 200 characters (required), description 10,000, name 100 (`Unknown user` when empty), phone 40; an email
  must be at most 254 bytes and look like an address, or the request fails. It sends at most 10 requests per hour for
  each account (the owner of the request file), and the count survives a restart of the service or the device;
  further ones get `{ "ok": false, "error": "too many help requests
  were sent from this account in the last hour; please wait a while or contact support another way" }`. The name,
  email, and phone are what the user typed; neither the agent nor the server checks them against the Windows
  account, so a user of a shared computer can type a colleague's name and email. The server treats them as a
  claim: the ticket text says the name was typed, typed values are escaped so they show as written, and an email
  that matches a contact of the client links the ticket to that contact, which a technician should keep in mind
  before acting on a request that asks for account changes. The new-ticket acknowledgement is mailed to the typed
  address only when it is a contact of the client or has the email domain of one, and at most 10 times an hour for
  one device.

Tray menu: **Request support...** (form with subject, description, name, email, phone, and an "Attach a
screenshot" option that captures all monitors before the form opens), **About** (device name, agent version,
company contact details). When `isolated` is true the tray shows the isolation message as a notification.

The tray status also carries `"preview_notice": { "interval_minutes": 5 }` while the policy takes desktop previews and
asks the tray to say so (section 13); it is absent otherwise. The same program, started as `itkj-tray.exe
--desktop-preview`, takes one preview for the service and exits (section 13).

### 7.1 Tray link

The service also serves a named pipe that each tray connects to, so that it can ask a signed-in user's tray for what
only that user can see: the printers they connected for themselves, and the queues on those print servers, which
Windows opens with the user's own sign-in (section 11.2, users' own printers). It is the only way the tray and the
service talk besides the files above.

- Pipe `\\.\pipe\ITKJEndpointAgent.tray`, byte mode, local clients only. The service creates its first instance with
  `FILE_FLAG_FIRST_PIPE_INSTANCE`, so it never serves a name that another program created first; it tries again
  every 30 seconds.
- Security: `O:SY D:P(D;;GA;;;NU)(A;;GA;;;SY)(A;;0x0012018b;;;AU)`. SYSTEM owns the pipe and alone may create
  instances; signed-in users may connect, read, and write (`0x0012018b` leaves out `FILE_CREATE_PIPE_INSTANCE`), and
  network sign-ins are denied. An agent run by hand leaves the pipe to its own user and adds `(A;;GA;;;OW)`.
- The tray opens the pipe asking for exactly `0x00120083` (read and write data, read attributes, read control,
  synchronize), with identification-level impersonation (`SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION`): the
  service can learn who connected, but cannot act as them. Before it sends anything, the tray checks that the pipe's
  owner is LocalSystem (`S-1-5-18`), or its own user for an agent run by hand, and hangs up otherwise.
- The service takes the user (SID, account) and session from the client's token, by impersonating it for a moment
  after the first frame; nothing the tray says about itself counts. If it cannot stop impersonating, the agent ends.
- Frames are a 4-byte little-endian length, then that many bytes of UTF-8 JSON, at most 1 MiB; a longer one ends
  the connection.

| Direction | `type` | Fields |
|---|---|---|
| tray to service, first | `hello` | `{ version, features: ["printers", "settings"] }`, within 3 seconds of connecting (10 before agent 0.1.42) |
| service to tray | `printers_request` | `{ id, request }`. `request` is `{ op: "list" }`, `{ op: "jobs", printer }`, or `{ op: "job_control", printer, job_id, action: "cancel"\|"pause"\|"resume"\|"restart", expect: { document?, submitted? } }` |
| tray to service | `printers_answer` | `{ id, status: "ok"\|"stale"\|"failed", error, result }` |
| service to tray | `settings_changed` | `{ }`, to trays whose hello lists the feature `settings` (agent 0.1.44 and later), after values were written into that user's hive (section 16.35). No answer. Stage 2: `{ "wallpaper": true }` when the desktop wallpaper changed, for trays that also list `wallpaper` (16.11). |
| service to tray | `drives_changed` | Stage 3, feature `drives`: `{ id, connect: ["S"], disconnect: [{ letter, path }] }` (16.23, 16.35) |
| tray to service | `drives_result` | `{ id, results: [{ letter, ok, error }] }` |
| service to tray | `set_default_printer` | Stage 3, feature `default_printer`: `{ id, printer }` (16.24, 16.35) |
| tray to service | `default_printer_result` | `{ id, ok, error }` |
| service to tray | `idle_request` | Feature `idle` (agent 0.1.49 and later): `{ id }`. Asked of the tray in the console session, at each heartbeat (section 5) |
| tray to service | `idle_result` | `{ id, idle_ms }`: milliseconds since the last keyboard or mouse input in the tray's session; without `idle_ms` when it cannot tell |

- `list` answers `{ printers: [{ name, server, status: [..], jobs, driver, port, location, comment }], default }`:
  the user's connections (`EnumPrinters` with `PRINTER_ENUM_CONNECTIONS`) and their default printer.
- `jobs` answers `{ jobs: [..] }` as `printers.jobs` does (section 11.2), at most 500.
- `job_control` answers `{ }`, or `stale` with `{ id, exists: false }` or the job's `{ document, submitted }` when the
  job is gone or is not the one expected.

The tray answers only for printers in its own connection list, opens them with `PRINTER_ACCESS_USE`, and checks the
expected job before it changes it. The service treats every answer as untrusted: at most 200 printers, known status
words only, texts cut to one line, errors to 500 characters.

Limits on the service side: 64 connections, 4 for each user (their newest is asked), and 16 that have not said hello
yet; when those 16 are taken, the oldest of them is dropped to make room for a new one (agent 0.1.42 and later), so
connections that say nothing cannot keep the trays out. An answer counts only from the connection the request went to, and only while the service still waits for it
(list 8 seconds, jobs 15, job control 20, idle time 2); a connection holds at most 16 requests. A write that takes over 10 seconds
ends the connection, and so do more than 20 frames that answer nothing asked.

The tray connects only while `tray_enabled` is true in the tray status, and again 10 seconds after a connection ends.
While the policy turns the tray off, the service asks no tray, and a tray still connected answers a printer request with
`failed` and hangs up.

## 8. Agent command line

```
itkj-agent install --server <url> --deploy <ID>      Install to %ProgramFiles%\ITKJ\Endpoint Agent, register the service, enroll, start.
                                                      --token <kje_...> in place of --deploy for an enrollment token.
itkj-agent uninstall [--forget]                       Stop and remove the service, tray autostart, and data. The device's key stays
                                                      in one file, for administrators only, and proves for 30 days that a new
                                                      installation is the same device (section 1.1). What configurations
                                                      changed stays, and so does the record of it. --forget leaves no file.
itkj-agent service                                    Entry point used by the Windows service manager.
itkj-agent run --server <url> [--deploy <ID> | --token <kje_...>] [--data-dir <dir>] [--safe]
                                                          Run in the foreground (development).
itkj-agent status                                     Print connection and enrollment state.
```

`status` also prints `Refused policy:   version <n> at <time>: <reason>` for the last policy the agent refused
(section 4), until a policy at least as new is applied. That is the device-side answer to "why does the heartbeat
still report the old `policy_version`?".

Three more commands are started only by the agent itself and are hidden from the help text: `restart-service`
(after a self-update), `recover-update` (by a scheduled task, when the machine restarted during a self-update;
section 2.3), and `migrate-legacy` (the move from the old names, below).

Service name `ITKJEndpointAgent`, display name `ITKJ Endpoint Agent`, LocalSystem, automatic (delayed) start,
recovery: restart after 1 minute.

**Data folders.** Any user may create folders under `%ProgramData%`, and a folder made there in advance would give
that user control of the agent's files. So `install` moves aside a `%ProgramData%\ITKJ` or
`%ProgramData%\ITKJ\Endpoint Agent` that is a link or belongs to anyone but SYSTEM, Administrators, TrustedInstaller,
or the installing account (to `<name>.untrusted-<random>`, with a warning, and does not use it). It then makes the
Administrators group the owner of the data folders and of what it wrote in them, however the command ends.
`%ProgramData%\ITKJ` is readable by users. At every start the service checks its folders (`%ProgramData%\ITKJ`, the
data folder, `logs`, `tmp`, `outbox`, `public`, `spool`, `spool\tickets`) and everything directly in them except the
help requests. A link or junction, or an entry that belongs to an account other than SYSTEM, Administrators,
TrustedInstaller, or the owner of the program folder, stops the service with an error that names it and ends
`Remove <data folder> and install the agent again`; the service manager then tries again every minute. An entry that
belongs to a member of the Administrators group is accepted when its folder is closed to everyone else, and the
service makes SYSTEM its owner. The service also stops when it cannot set the access rules of its private folders
and other accounts can change them.

`uninstall` finishes from a copy of the agent, `%ProgramFiles%\ITKJ\itkj-uninstall-<random>.exe`, which Windows
deletes at the next restart. It also removes data folders an earlier `install` moved aside
(`Endpoint Agent.untrusted-*`); a `%ProgramData%\ITKJ.untrusted-*` is left for an administrator to look at.

The agent is listed under installed apps as **ITKJ Endpoint Agent** (registry key
`HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ITKJEndpointAgent`, with the version, the install
location, and `itkj-agent.exe uninstall` as its uninstall command). The entry is written by `install` and refreshed
each time the service starts, so it follows self-updates.

### 8.1 Installations from before 0.1.6

Until 0.1.6 the agent was installed as "IT-Kajigger Agent": service `KajiggerAgent`, programs `kajigger-agent.exe`
and `kajigger-tray.exe` in `%ProgramFiles%\Kajigger`, data in `%ProgramData%\Kajigger`, firewall rule group
`Kajigger Lockdown`. Nothing changes on the server side: the download endpoints and the `update` message are the
same, so such an agent updates itself to 0.1.6 or later as usual. On its first start under the old service the new
version moves the installation:

1. The old service starts `itkj-agent migrate-legacy` as a separate process and waits to be stopped.
2. That helper stops the old service and tray helpers, moves the data folder (the device keeps its id, key, policy,
   and lockdown state), copies the programs to the new folder under their new names, registers the new service and
   tray autostart, and starts the new service.
3. Once the new service has stayed up, the old service, autostart entry, and folder are removed. If it does not come
   up, the move is undone and the old service is started again.
4. After three failed attempts the agent stops trying and keeps running under the old names.

A `%ProgramData%\Kajigger` that is a link or belongs to anyone but SYSTEM, Administrators, TrustedInstaller, or the
installing account was not made by an installation of the agent and is never carried over: `migrate-legacy` fails
(the old service is started again), and `install` leaves it in place and says so.

Firewall rules in the old group are replaced the next time the rule group is built and removed when isolation is
released. `install` over an old installation replaces it (and enrolls again, as any install does, with the key of that
installation as proof); `uninstall`
removes anything an old installation left behind.

## 9. ITKJ Remote (remote control)

ITKJ Remote is a separate program (a rebranded, host-only fork of RustDesk; see `docs/remote-access.md` and
`remote/`) that the agent installs, configures, and arms. The agent never streams the screen itself. Agents that
support it list `"remote"` in `capabilities`. The messages below (`remote`, `remote_state`) and the `remote` inventory
section belong to sections 2.1 and 2.2.

On a device the module is the program `%ProgramFiles%\ITKJ-Remote\ITKJ-Remote.exe` and the Windows service
`ITKJ-Remote` (the installer rejects names with spaces, so the hyphenated name is what Windows shows). The agent
drives it only through its command line, run as LocalSystem with the installed program: `--silent-install`,
`--config`, `--option`, `--password` or `--password-stdin`, `--get-id`, `--uninstall`. It runs the program, and registers its service, only
when nobody but SYSTEM, Administrators, and TrustedInstaller can change it, add files beside it, or rename a folder
above it (the module's own installer leaves its folder that way; an owner who is a member of the Administrators
group counts as an administrator, as in section 3). Otherwise arming, configuring, and removing fail
with `ITKJ Remote's program is not used: <reason>`, which the `remote_state` answer and the inventory `error` carry.

### 9.1 Policy

```json
"remote": {
  "enabled": true,
  "access": "prompt_if_signed_in",
  "clipboard": true, "file_transfer": true, "audio": true,
  "server": { "rendezvous": "rmm.example.com:21116", "relay": "rmm.example.com:21117", "key": "<base64>",
              "api": "https://rmm.example.com/remote/v1/d/42.<credential>", "token_key": "<base64>" },
  "package": { "version": "1.5.3-itkj.1", "sha256": "<hex>", "url": "/agent/v1/download/remote?os=windows&arch=x86_64",
               "signed": true, "allow_downgrade": false }
}
```

- `enabled` (default false): the module is installed and kept configured. The server sends `enabled: true` only
  when remote access is set up for the instance, the policy enables it, and a package is published for the device's
  platform. `server` is always filled in by the server; `package` is left out when there is none.
- When `enabled` is false the agent disarms the module, and removes it if the agent itself installed it. A copy
  that was already on the device is disarmed and left alone.
- `access` (default `prompt_if_signed_in`): `unattended` (a technician connects without anyone at the device),
  `prompt` (the signed-in user must accept; with nobody signed in the request fails), or `prompt_if_signed_in`
  (prompt when someone is signed in, unattended otherwise).
- `clipboard`, `file_transfer`, `audio` (default true): what a session may use. The agent writes them to the
  module's settings; the rendezvous server also enforces them per connection from the session token.
- A policy's `remote` section may also hold `guest.links` (guest links, `docs/api/rmm.md`). Only the server reads
  it; it is never sent to the agent, and nothing changes on the device for guests.
- Whatever the policy says, the agent also writes `N` for `enable-terminal`, `enable-tunnel`, `enable-camera`,
  `enable-remote-printer`, `enable-remote-restart`, `enable-record-session`, and `enable-block-input`, and reads
  each one back: no session may use the module's terminal, open a TCP tunnel through the device, use its camera or
  the remote printer, restart the device from the viewer, record on the technician's side, or block the user's
  input. Session tokens deny the same per connection, and module builds from 1.5.3-itkj.6 on default them to `N`;
  the writes cover older builds, where an unset option means on. A module that does not keep one of them `N` is
  reported as not configured.
- `package`: the agent downloads `url` from its server (same origin only), checks the SHA-256 (and the signature,
  section 10), and installs or upgrades when the installed package version differs. `version` must match
  `[A-Za-z0-9.+-]{1,32}` and `sha256` must be 64 hex characters, or the agent refuses the package. A version older
  than the installed one (compared like semantic versions: `1.5.3-itkj.10` is newer than `1.5.3-itkj.9`) is refused
  unless `allow_downgrade` is true; the server sets it when another build for the platform has a newer version (a
  newer build was deleted, which keeps it as a withdrawn entry, or an older build was uploaded after it).
  A failed install is retried after 10 minutes, then 20, doubling up to 6 hours. Only the installed service installs
  or upgrades the module; a foreground run (`itkj-agent run`) reports `this agent runs in the foreground; only the
  installed service installs or upgrades ITKJ Remote`.
- `server`: applied to the module's settings after every install and whenever it changes. `rendezvous`, `key`, and
  `api` are required; `relay` may be empty. Without `api` the module sends no reports and no heartbeat, so the server
  could neither see a connection nor close one when a technician ends the session; the module is then not configured
  (inventory `error`: `ITKJ Remote was not configured: the policy has no report URL`). `api` is the device's own report address,
  `<server>/remote/v1/d/<device id>.<credential>`: the credential is an HMAC of the device ID that only the server can
  make, so the module's reports are accepted only from an address the server gave that device (`docs/api/rmm.md`,
  "Remote access"). Because `api` carries that credential, it must be `https://`; plain `http://` is accepted only
  when the agent's own server URL is `http` too. Otherwise the module is not configured (inventory `error`:
  `ITKJ Remote was not configured: the report URL in the policy is not valid`). None of the values may contain
  commas, quotes, or whitespace. The
  relay address given here must be the same string the rendezvous server announces, or the module ignores relay
  requests.
- `server.token_key`: the public key the module checks each session token with (the same standard, padded base64
  of a 32-byte Ed25519 key as `GET /remote/v1/token-key` serves), or `""`. The server sends the key only while the
  remote access setting `device_token_check` is on, which an administrator turns on once the rendezvous server
  forwards each verified token to the device (server fork, pass 2). The agent writes it with
  `--option itkj-token-key <key>`, or `--option itkj-token-key ""` to clear it, with the rest of `server`, then reads
  it back and requires the same value; otherwise the module is not configured (inventory `error`: `ITKJ Remote could
  not be configured: ITKJ Remote did not keep itkj-token-key ...`). A value that is not 32 bytes of standard base64
  leaves the module unconfigured (`ITKJ Remote was not configured: the session token key in the policy is not
  valid`). A module with the key refuses every connection request whose token it cannot verify (signature, `v`,
  its own ID, expiry); one without it, or a build from before the option, ignores it. The agent writes it whatever
  the module's version.
- Installing, upgrading, configuring, and removing happen only while the agent is connected and approved: when a
  policy arrives, on approval, and every 10 minutes.

The module is always left disarmed: it accepts no connection until the agent arms it for one session. Disarmed
means the module requires a password, no password is set (so every attempt fails), and it does not prompt.

### 9.2 Inventory section `remote`

```json
{ "type": "inventory", "section": "remote",
  "data": { "installed": true, "version": "1.5.3-itkj.1", "id": "123456789", "service": "running",
            "configured": true, "error": null } }
```

`service` is `running`, `stopped`, or `missing`. `id` is the module's rendezvous ID (digits; it can change, so the
agent reads it each time) and is null when it cannot be read. `version` is the package version the agent installed,
null for a module it did not install. `error` is the last install, configuration, or disarm failure in plain words
(in safe mode: `remote access skipped: agent is in safe mode`). Sent after `welcome`, after any install, upgrade, or
removal, after the agent writes new settings into the module even when no value changes (agent 0.1.23; the server
counts a device as having taken a settings change only once a report arrives after it), whenever one of the values
changes, and with the regular inventory; not sent while approval is pending.

### 9.3 Arming a session

Server to agent:

```json
{ "type": "remote", "action": "arm", "session_id": "7e0c...", "mode": "unattended", "password": "<random>",
  "ttl_seconds": 120 }
{ "type": "remote", "action": "disarm", "session_id": "7e0c..." }
```

Agent to server:

```json
{ "type": "remote_state", "session_id": "7e0c...", "status": "armed", "id": "123456789", "error": null }
```

- `arm`: the module must already be installed (arming never installs; the answer is then
  `failed: ITKJ Remote is not installed on this device`). The agent starts the service if it is stopped, configures
  the module if needed, and opens it for one session. `mode` is already resolved by the server to `unattended` or
  `prompt`. In `unattended` mode the agent sets the module's password to `password` (random, generated by the server
  for this session only). In `prompt` mode the module asks the signed-in user to accept; with nobody signed in the
  answer is `failed: nobody is signed in to accept the connection`. The server sends a one-session `password` in
  `prompt` mode too, and the agent sets it together with click approval: the module (client patch 0023) then asks
  the viewer for the password before it shows the Accept prompt, so the session token, which the rendezvous server
  sees, is not enough to reach the user. The agent sets the password first and then click approval, so the
  password of a session this one replaces never brings up the prompt. A `prompt` arm without a password is refused
  with `the server sent no password for this session, and ITKJ Remote only asks the signed-in user after the viewer
  gives one`: the module refuses every connection in click mode without one (client review pass 1). One whose
  password cannot be set (it has control characters, is longer than 128 characters, or is not a
  string) is refused with `the server sent a password for this session that cannot be used`, never armed with the
  prompt alone; in `unattended` mode such a password, or none, gets `the server sent no usable password for an
  unattended session`. The agent refuses
  `unattended` when the device's policy says `prompt`. It answers `armed` with the module's ID, or `failed` with
  `error`.
- The server takes the `armed` answer's `id` (6 to 20 digits) for the session's launch link. It fails the session,
  and sends `disarm`, when `id` is longer than 20 digits, or is not the ID this device last reported in its
  inventory but is the ID another device reports. When this device and another report the same ID (a cloned
  machine), the session goes ahead and the device's activity feed gets a warning. After the device's key was replaced
  (section 1.1), only the ID it reported before is taken until the agent has reported its `remote` inventory section
  with the new key; an answer with any other ID fails the session.
- Timing: the server waits 30 seconds for the answer; the agent gives itself 25. If an install or configuration is
  in progress the answer is `failed: ITKJ Remote is being installed or configured; try again in a few minutes`.
- After `ttl_seconds` (default 120, limited to 10 seconds through 1 hour), or on `disarm`, whichever comes first,
  the agent disarms and sends `status: "disarmed"`. A session that is already connected continues; disarming only
  stops new connections.
- A session that asks the device's user (`mode: "prompt"`) can only be accepted while the device is armed, and opening
  the viewer uses part of that time. So when the session's first connection arrives, the server sends `arm` for it once
  more, and the user has the whole time to answer. When such a session is answered `disarmed` before anyone accepted, the
  server ends it 10 seconds later instead of leaving the technician waiting. Both use the messages above: no agent change.
- One session is armed at a time. A new `arm` replaces the previous one, which is answered `disarmed`. A `disarm`
  for a session that is no longer the armed one is answered `disarmed` without touching the module.
- An `arm` may name a session that was armed before, also long after its time limit: that is how the server opens
  file transfer for a session that is still connected (`POST /rmm/remote/sessions/{id}/transfer`). The agent handles
  it like any other `arm`: the new password replaces the old one, the time limit starts again, and connections that
  are already open are not touched. An `arm` for the session that is armed right now is answered `armed` alone,
  without a `disarmed` before it. The agent keeps no record of past session IDs, so this needed no agent change
  (checked with 0.1.23).
- The server also arms a connected session again with its own password and `ttl_seconds: 3600`, as soon as the
  session connects and then every 40 minutes, so the device stays open to that session while it is connected: when
  the device's user signs out or switches users, the module starts again in the new Windows session and the viewer
  reconnects. When the session is over (ended by a technician, after 12 hours, or 3 minutes after its connection was
  lost without the viewer coming back), the server sends `disarm` for it. A device that was offline for that `disarm`
  disarms at the end of its time limit, at most an hour later. These are ordinary `arm` and `disarm` messages, so
  this needed no agent change either.
- The agent also disarms at startup, when it stops while a session is armed (waiting up to 15 seconds for whatever
  the module is busy with), after an arm that failed halfway, and when the policy reconfigures or disables remote
  access. A disarm that fails is reported as `failed` with
  `ITKJ Remote could not be disarmed: ...`, retried every minute, and shown in the inventory `error`.
- `session_id` must be 1 to 64 letters, digits, or `-`; other messages are ignored.
- An `arm` that waited in the agent's queue behind another one is not carried out when the device is no longer
  approved by then.
- `password` is never written to the agent's log or to disk by the agent. A module the agent installed from
  release `1.5.3-itkj.7` on gets it as the first line of standard input of `--password-stdin` (client patch 0052), so
  it is on no command line. An older module, or one the agent did not install (its version is unknown), only takes
  it as the argument of `--password`, where Windows process auditing with command lines (event 4688), where an
  administrator has turned that on, and security products that record command lines see it.
- Neither message is a job: nothing about a session's password is stored in the job tables.

### 9.4 Lockdown

While a device is isolated, the rendezvous and relay hosts stay reachable like the management server itself, so a
technician can still investigate. The server does this: it adds those hosts to the `lockdown.allow` list it sends to
devices whose policy enables remote access, and the agent builds its usual address-based allow rules from that list.
Consequences on an isolated device: sessions go through the relay (direct viewer-to-device connections are blocked),
host names resolve only when `allow_dns` is on, and the module's connection reports reach the server only if the
address in `remote.server.api` is the management server or one of those hosts.

### 9.5 Safe mode

Installing, configuring, arming, and removing the module are system changes. In safe mode `arm` (and `disarm`
while the module is installed) are answered `failed: refused: agent is in safe mode`, nothing is installed or
changed, and the inventory section says so in `error`.

## 10. Code signing

Each instance signs the builds it distributes (see "Code signing" in `docs/remote-access.md`). The server tells
every agent which publishers to accept, and the agent checks downloaded programs against that list before it
installs them. This is in addition to the SHA-256 check, which stays.

`welcome` and the enrollment answer (section 1) carry the list (agents that do not know the field ignore it), and
the server sends the same content as a message of its own whenever it changes while the agent is connected:

```json
"signing": {
  "install_trust": true,
  "publishers": [
    { "match": "certificate", "sha256": "<hex SHA-256 of the certificate>", "subject": "CN=Example MSP Code Signing",
      "subject_sha256": "<hex SHA-256 of the certificate's encoded subject name>",
      "certificate": "<base64 DER>", "self_issued": true }
  ],
  "list": { "key": "<base64 Ed25519 public key>", "statement": "<base64 JSON>", "signature": "<base64>" }
}
```

```json
{ "type": "signing", "install_trust": true, "publishers": [ ... ], "list": { ... } }
```

### 10.1 The signed list and the pin

The server signs every list with an Ed25519 key of its own, the list key (kept sealed in the database, separate from
the code-signing certificate, so replacing or uploading a certificate does not touch it). `statement` is the JSON
`{"v": 1, "seq": <number>, "key": "<the same base64 key>", "issued_at": "...", "publishers": [ ... ]}`, and
`signature` is the Ed25519 signature over the bytes `itkj-publisher-list-v1` and a newline (LF), followed by the
statement's bytes exactly as they are encoded in `statement`. Every change of the list gets a higher `seq` (at least
the time it was issued, in Unix seconds, so the numbers keep rising after the server's database is restored from a
backup); a list that comes back after a change gets a new number too. `publishers` beside `list` repeats the statement's publishers
for agents that do not check the signature.

- **Pinning.** The agent pins the list key the first time it receives a signed list it can verify: at
  `itkj-agent install` from the enrollment answer, or, for an agent that was enrolled before it knew about signed
  lists, from the first signed list it receives after the upgrade. The pin and the number of the newest list are kept
  in `signing-pin.json` (not secret).
- **Once pinned**, the agent takes the publishers from the statement only, and refuses a list that has no signature,
  whose signature does not verify, that another key signed, whose number is lower than the one it holds (or equal
  with different publishers), or that names no publishers while the agent holds some. A refused list changes nothing:
  the agent keeps the publishers it holds, logs the reason, and reports it once per reason as an `event` of kind
  `agent_update_failed` (severity `error`, data `{component: "signing", reason}`). A list whose pin cannot be written
  to disk (three tries within a fraction of a second) is refused the same way, reported each time, and taken when it
  comes again; so is a list that cannot be written after its pin was (agent 0.1.42 and later). The list under the
  pinned number is then still taken when it comes again: the "equal with different publishers" rule applies only
  while the list on disk is the signed list of the pinned number.
- **Files that cannot be read** (agent 0.1.42 and later). A missing `signing-pin.json` is no pin; one that exists but
  cannot be read or is damaged refuses every list (it is read again each time a list comes), so the agent never
  falls back to taking a list signed by any key. A `signing.json` that exists but cannot be read or is damaged
  refuses every build until the server's list is stored again (it comes in every `welcome`).
- **What replaces a pin.** Only `itkj-agent install`, run by an administrator on the device:
  it pins the list in the enrollment answer, or, if enrollment does not complete then, drops the pin so the service
  pins the first signed list it receives. From agent 0.1.42 an install whose enrollment fails for a moment keeps the
  pin when the device was installed for the same server host before (scheme and port aside); only an install for
  another server drops it then. A refused enrollment changes nothing. The service re-enrolling on its own (after `unknown_device`, section 1) only
  pins when it holds no pin; it never replaces one.
- **Losing the list key.** If the server's database or the vault's master key is lost, the server cannot sign with
  the old key anymore. An administrator makes a new one (`POST /api/v1/rmm/signing/list-key/replace`); agents that
  pinned the old key refuse every list from then on and keep checking builds against the publishers they hold, so a
  build signed with a new certificate is refused too. Each such device is brought back by running the install
  command again (by script, group policy, or another tool that reaches the device).
- **Before an instance signs anything**, the signed list is empty. The agent pins the key anyway, and builds pass on
  their SHA-256 until a list names a publisher.

- `match: "certificate"`: the signer's certificate must be exactly this one (`sha256`). Used for the built-in
  self-signed certificate and for uploaded certificates. `match: "subject"`: the signer's certificate must have this
  subject and chain to a root Windows already trusts; used for builds the operator signed with a publicly trusted
  certificate and for signing services whose certificates rotate. `certificate` is present for `certificate` matches.
  A server that signs through Azure Artifact Signing lists itself this way: the service issues a new certificate with
  the same subject every day, valid for 72 hours, and the server signs only with a timestamp, so a build stays
  accepted after its certificate expires (an expired certificate passes a `subject` match only with a timestamp from
  when it was valid). Such a publisher is not `self_issued`, so `install_trust` adds nothing for it.
- `subject_sha256` decides a `subject` match: it is compared with the SHA-256 of the signer certificate's encoded
  subject name, so no text is compared. `subject` is for people (the server writes it in RFC 2253 form). An agent
  falls back to comparing the text, attribute by attribute and ignoring case, only when the field is absent.
- The agent stores the list (it is not secret) and uses the newest one it accepted (section 10.1). A `welcome`
  without `signing` changes nothing. An empty list means the instance does not sign yet: the agent then relies on the
  SHA-256 alone. An agent that never received a signed list (a server without section 10.1) takes each list as it
  comes, an empty one included.
- `install_trust` (policy key `agent.trust_signing_certificate`, default true; absent in the message means false;
  always false for a device that is not approved): for publishers marked `self_issued`, the agent adds the
  certificate to the machine's Trusted Root Certification Authorities and Trusted Publishers stores so Windows shows
  a verified publisher. Before adding, the agent checks that the certificate matches its `sha256`, really is
  self-issued, allows code signing and nothing else, cannot issue other certificates (it has basic constraints or a
  key usage, and neither allows it: no CA flag, no certificate or CRL signing), and has an RSA key of at least 2048
  bits or an EC key of at least 256 bits; a certificate that fails is not added (logged only).
  Certificates the agent added are removed again when they leave the list, when they no longer pass these checks,
  when the setting is turned off, and when the agent is uninstalled. None of this affects verification: a build
  signed with a pinned `certificate` publisher still verifies whether or not its certificate is in the stores. The
  agent records what it added (`signing-trust.json`), never removes a certificate it
  did not add, and retries a store that refused at every connect. Only the installed service and the elevated
  uninstall change the stores; safe mode and foreground runs never do.

The `update` message and `remote.package` gain `"signed": true` when the build the server is offering carries a
signature (`"tray_signed": true` for the tray helper named in the same `update` message), and downloads of signed
builds carry the header `X-Kajigger-Signed: 1` (which covers a tray helper fetched without being named in the
message). For a build marked signed, the agent verifies before installing or running
it that the file has an intact Authenticode signature (the file was not changed after signing) and that the signer
matches a publisher in its list; otherwise it deletes the download, logs why, and reports the failure: an `event` of
kind `agent_update_failed` (severity `error`, data `{component: "agent" | "tray", version, reason}`) for updates
(followed, during an update, by the `agent_update` event with `state: "failed"` that every failed update sends),
and the `remote` (or `jit`, section 14) inventory `error` for the module, where the usual install back-off applies.
The JIT admin module's three programs (`jit.package`, section 14.1) are checked the same way, the Credential Provider
DLL included; one refused program means none of the three is installed.

What counts as acceptable:

| Result of the Windows check | `certificate` match | `subject` match |
|---|---|---|
| Valid and trusted (an expired certificate with a valid timestamp counts) | accepted | accepted |
| Intact, but the root is not trusted by Windows, or the certificate has expired | accepted | refused |
| No signature, changed after signing, explicitly distrusted, or revoked | refused | refused |

Only the first embedded signature is checked, catalog signatures do not count, and no revocation check is made.
While the agent holds no publishers, every build is installed on its SHA-256 alone. Once it holds some, a build that
is not marked signed is refused (with the same reports as a build that fails the check).

Downgrades: the agent refuses an agent update older than itself unless the `update` message has
`allow_downgrade: true`, an ITKJ Remote package older than the installed module unless `remote.package` has
`allow_downgrade: true`, and an admin access module package older than the installed module unless `jit.package` has
`allow_downgrade: true` (section 14.1). The server sets the ITKJ Remote flag when another build of the module for the
platform has a newer version: a newer build was deleted (deleting the module build that is in use while another
remains keeps it as a withdrawn, inactive entry), or an older build was uploaded after it. It sets the admin access
module's flag when the build it offers is older than the newest complete build ever published for the platform.

What this does and does not protect: the pin stops anyone who cannot use the server's list key (someone who altered
the stored build files, or who answers in the server's place without its database and vault) from making agents
accept builds signed by somebody else. The server builds the list from its database, so someone who can write the
publisher records in the database gets their publisher onto the next list it signs. It does not protect against the server itself, which can also send
scripts to run, and over plain `http://` anyone on the network path can do the same. That is why
`itkj-agent install` refuses an `http://` server unless `--allow-http` is given (the install script takes
`-AllowHttp`); `localhost`, `127.0.0.1`, and `::1` need no flag, and agents already installed over http keep
working.

## 11. Ghost Shell (Host tools)

Ghost Shell lets a technician work on a device in the background without touching the signed-in user's screen,
keyboard, focus, clipboard, or session (see `docs/ghost-shell.md`). On the device it is the agent and nothing else:
typed operations the agent runs itself through documented Windows interfaces, and a pseudoconsole terminal the agent
owns. Nothing here creates a desktop, captures a window or the screen, or sends input to anything but the agent's
own pseudoconsole. Agents that support it list `"ghost"` in `capabilities`. The messages below belong to sections
2.1 and 2.2; while approval is pending the agent ignores all of them.

### 11.1 Workspaces

A workspace is an authorization context, not a Windows session. The server opens it, renews it, and closes it:

```json
{ "type": "ghost", "action": "open | renew | close", "workspace_id": 17, "generation": 1,
  "technician": "Sam Ortiz", "ticket": "#2214 Front desk can't print", "seconds_left": 14400,
  "read": ["events", "services", "printers", "processes"], "write": ["services", "printers", "processes"],
  "terminal": "system", "notice": true, "reason": "ended by the technician" }
```

- `open` creates the grant: which panels may be read (`read`), which may change things (`write`, always a subset of
  `read`), and whether the terminal may be used (`terminal`: `"system"`, or absent for no terminal). A second `open`
  with the same `workspace_id` and `generation` refreshes the grant (the server sends one after every reconnect); one
  with a higher `generation` replaces it and ends what the old one had running. One with a lower generation is
  refused. Any `open` without `terminal` (also a refresh of the same generation) ends the workspace's running
  terminals. At most 16 workspaces are open on a device; an `open` for a further one is answered `failed` with
  `too many workspaces are open on this device`.
- `notice` (default false): while the grant is open, the tray helper tells the signed-in user that someone is
  working on the computer in the background (the company name from the tray policy, `ticket`, and `technician`).
  It is an ordinary notification that takes no focus, and the tray icon's tooltip says so until the last such
  grant closes. The agent writes it to the tray status (section 7) as `ghost_notice: { technician, ticket }`.
- `renew` sets a new `seconds_left` for the same generation; a `renew` for a grant whose time has already run out is
  ignored. `close` ends the grant; `reason` is for the log. A `close` for a generation older than the open one
  leaves the newer grant open (it is still answered `closed`).
- The agent keeps grants in memory only. It counts `seconds_left` on its own clock and closes a grant that is not
  renewed in time, so a server that stops talking cannot leave one open. A restart of the agent closes every grant.
  `seconds_left` is at most 12 hours.
- The agent answers every `open` and `close` with a `ghost_state` frame, and sends one by itself when a grant
  expires. `ghost_state` frames are durable (stored and sent after a reconnect, like final job updates):

```json
{ "type": "ghost_state", "workspace_id": 17, "generation": 1, "state": "ready | closed | failed", "error": null }
```

### 11.2 Operations

Every panel action is one typed operation. Reads are a request and an answer, never stored.
Changes carry an operation ID and are journaled.

```json
{ "type": "ghost_call", "request_id": "5f1c...", "workspace_id": 17, "generation": 1,
  "operation": "services.control", "op_id": "op-7q3a...", "check_only": false,
  "params": { "name": "Spooler", "action": "restart" }, "expect": { "status": "running", "pid": 4120 } }
```

```json
{ "type": "ghost_result", "request_id": "5f1c...", "workspace_id": 17, "op_id": "op-7q3a...",
  "status": "ok | stale | refused | failed | running | outcome_unknown | not_found",
  "error": null, "result": { } }
```

- The agent refuses (`status: "refused"`) a call whose workspace or generation it does not hold, whose grant has
  expired, whose panel is not in `read` (or, for a change, not in `write`), or, in safe mode, any change.
  `request_id` and `op_id` are chosen by the server, at most 64 characters of `[A-Za-z0-9_-]` each.
- **Reads** have no `op_id`. The answer is sent once and is lost if the connection drops; the server waits 30
  seconds, and 60 for `files.scan_list` and `files.scan_largest`, which look at many items on the disk. Results are
  bounded (each operation below states its limit) so a frame stays well under 4 MiB.
- **Changes** have an `op_id`. Before running one, the agent writes a record to `ghost-ops\op-<op_id in hex>.json` in
  its data directory (one file per ID: Windows file names ignore case); after it, the outcome. The answer to a change
  is durable. A call with an `op_id` the agent has
  seen is never run again: it gets the recorded outcome, `running` while it is still in progress, or
  `outcome_unknown` when the agent stopped part-way (the record says started, nothing says finished). With
  `check_only: true` the agent only reports (`not_found` when it has no record) and runs nothing. Records are
  removed after 7 days.
- `expect` is the state the technician saw. The agent checks it right before the change; when the state has moved
  on it changes nothing and answers `stale` with the current state in `result.actual`.
- `failed` means the change was tried and Windows refused or the operation did not finish; `error` says why.

| operation | change | params | expect | result |
|---|---|---|---|---|
| `events.channels` | | `{ }` | | `{ channels: [{ name, kind ("admin"\|"operational"), enabled, classic }] }`. Analytic and debug channels are left out. |
| `events.query` | | `{ channel?, query_xml?, levels?: [1..5], ids?: [n], providers?: [name], since_hours?, text?, before_record?, limit? }` | | `{ events: [{ record_id, channel, time, level, provider, event_id, task, keywords, computer, user, message }], more }`. Newest first, at most `limit` (default 100, at most 200). `query_xml` is an Event Viewer custom view (`<QueryList>`, also inside an exported view file) and replaces `channel` and the filters. It may query event channels only: inside `<QueryList>` only `Query`, `Select`, and `Suppress` elements, every `Path` an event channel name (never a log file, drive, share, or URL), and no comments, declarations, or character references; anything else is refused. `text` matches the rendered message, case-insensitively, among the first 5,000 events the filters select. `before_record` pages within one channel. Messages are cut at 4 KiB. |
| `events.detail` | | `{ channel, record_id }` | | `{ xml, message }` (the event as Windows renders it, at most 256 KiB). |
| `services.list` | | `{ }` | | `{ services: [{ name, display_name, status, start_type, account, pid, description }] }` |
| `services.control` | yes | `{ name, action: "start"\|"stop"\|"restart"\|"set_startup", startup? }` | `{ status?, start_type?, pid? }` | `{ status, start_type, pid }`. The agent's own service is refused, and so are drivers (anything `services.list` does not show): `failed`. |
| `printers.list` | | `{ }` | | `{ printers: [{ name, status: [..], jobs, driver, port, shared, share_name, location, comment, default_for: [user] }], spooler: { status, pid }, users: [..] }`. After the computer's printers come each signed-in user's own (below). |
| `printers.jobs` | | `{ printer, user_sid? }` | | `{ jobs: [{ id, document, owner, pages, size, submitted, status: [..] }] }` (at most 500). `printer` must be a printer the device lists; another name is answered `failed` with `there is no printer of that name on this device`. With `user_sid`, the queue of that user's own printer, read by their tray (below). |
| `printers.job_control` | yes | `{ printer, job_id, action: "cancel"\|"pause"\|"resume"\|"restart", user_sid?, user? }` | `{ document?, submitted? }` | `{ }`. `printer` as for `printers.jobs`; with `user_sid`, made by that user's tray. `user` is the account shown with the printer, for the audit text only. |
| `printers.restart_spooler` | yes | `{ }` | `{ pid? }` | `{ status, pid }` |
| `processes.list` | | `{ }` | | `{ processes: [{ pid, parent_pid, name, user, cpu_percent, mem_bytes, started_at, command_line }] }` (command lines cut at 1 KiB) |
| `processes.kill` | yes | `{ pid }` | `{ name?, started_at? }` | `{ }`. Critical system processes and the agent are refused. |
| `files.drives` | | `{ }` | | `{ drives: [{ name ("C:\\"), path, kind ("fixed"\|"removable"\|"cdrom"\|"ram"\|"other"), ready, label, file_system, size, free, error? }], refused: [{ name, why }] }`. Mapped network drives and `subst` drives are in `refused`, never opened. |
| `files.list` | | `{ path, offset?, limit?, sort? ("name"\|"size"\|"modified"\|"type"), desc?, q? }` | | `{ path, parent, protected, items: [{ name, path, kind ("file"\|"folder"\|"link"), folder, size, modified, created, attributes: [..], cloud_only, protected, link }], total, offset, truncated }`. Folders come first in any order. `limit` is 200 by default, at most 1,000; `q` keeps names that contain it (case-insensitive). A folder with more than 100,000 entries is cut there (`truncated`). |
| `files.properties` | | `{ path }` | | `{ path, name, kind, size, created, modified, accessed, attributes, cloud_only, links, owner, protected, link, version, signature, content }`. `version`: `{ file_version, product_version, company, description, product, original_name, copyright }` from the file's version resource. `signature` (files that can carry one): `{ state ("valid"\|"unsigned"\|"untrusted"\|"modified"\|"distrusted"\|"expired"\|"invalid"\|"not_checked"), source ("embedded"\|"catalog"), subject, issuer, thumbprint, timestamp, revocation: "not_checked" }`. Both are read through the agent's own handle; Windows fetches nothing for the signature. `content` says why they were not read. |
| `files.hash` | | `{ path }` | | `{ path, sha256, size, modified }`. The server waits up to five minutes; the agent stops hashing after four. |
| `files.download` | | `{ path, transfer_id }` | | `{ transfer_id, path, name, size, modified }`: the file is open and waits for `start` (section 11.4). Sent only by the server's download endpoint. |
| `files.create_folder` | yes | `{ path }` | | `{ path, kind: "folder" }`. A new, empty folder with the permissions of the folder it is made in. That folder must exist, and an item that already has the name is never replaced (`failed`). |
| `files.rename` | yes | `{ path, new_name }` | `{ kind, size, modified, sha256? }` | `{ path, old_path, kind }`. A new name in the same folder; an item that already has that name is never replaced (`failed`). |
| `files.delete` | yes | `{ path, recursive? }` | `{ kind, size, modified, sha256? }`; with `recursive`, `{ kind: "folder", files, folders, links, bytes }` from `files.summary` | `{ path, kind }`. A file, an empty folder, or a link itself (never what it points to). A folder with anything in it is `failed` unless `recursive` is true; then the folder goes with everything in it, if it still holds exactly the counts in `expect` (section 11.4). |
| `files.upload` | yes | `{ transfer_id, path, size, sha256 }` | `{ exists: false }`, or `{ kind, size, modified, sha256? }` of the file it replaces | `{ path, size, sha256, replaced, kept_old }`. Moves a staged upload into place (section 11.4). Sent only by the server's upload endpoint. |
| `files.summary` | | `{ path }` | | `{ path, kind, modified, files, folders, links, bytes, cloud_only, protected[], protected_count, kept_inside[], kept_inside_count, kept, system, truncated }`: what a folder holds, counted without entering links. The server waits up to five minutes; the agent stops counting after four or at 1,000,000 items (`truncated` says why). |
| `files.copy` | yes | `{ path, to, name }` | `{ kind, size, modified }` of the source (`{ kind: "folder" }` for a folder) | `{ path, from, kind, copied: { files, folders, links, bytes }, skipped[], skipped_count, failed[], failed_count, complete }`. A file or a folder with what it holds, copied into the folder `to` as `name`; never over an existing item. |
| `files.move` | yes | `{ path, to, name }` | as `files.copy` | `{ path, from, kind, across_drives, complete, left_behind?, ... }`. Within a drive a rename into `to`; across drives a copy, then the original is deleted item by item where unchanged. |
| `files.jobs` | | `{}` | | `{ jobs: [{ op_id, operation, path, phase, current, total_items, done_items, total_bytes, done_bytes, seconds, canceling }] }`: the workspace's copies, moves, and whole-folder deletes that are running. |
| `files.cancel` | | `{ op_id }` | | `{ op_id, canceled }`. Asks one of the workspace's jobs to stop after the current item. |
| `files.scan` | | `{ path }` | | `{ scan }` (section 11.4). Starts measuring what takes up the space in a folder or on a whole drive, and answers at once. It replaces the workspace's previous scan. |
| `files.scan_open` | | `{ path }` | | `{ scan }`: the latest saved scan that has `path` in it, now the workspace's scan (section 11.4, "Saved scans"). |
| `files.scan_status` | | `{ }` | | `{ scan, saved }`: the workspace's scan as it is now, or `null`, and the device's saved scans (section 11.4). |
| `files.scan_list` | | `{ scan_id, path?, offset?, limit?, sort? ("allocated"\|"size"\|"files"\|"modified"\|"name"), desc? }` | | `{ scan_id, path, parent, protected, kept, system, usage, items: [item], total, offset, truncated }`: one folder of the scan (the scan's own when `path` is left out), largest first unless `sort` says otherwise. An `item` is one of `files.list` plus `usage`, `counted_elsewhere`, `kept`, and `system`. `limit` is 200 by default, at most 1,000. |
| `files.scan_largest` | | `{ scan_id, path?, limit? }` | | `{ scan_id, path, items: [item], truncated }`: the largest files in `path` and below, by the space they take up. `limit` is 100 by default, at most 500. `truncated` says that the agent stopped before it had that many (section 11.4). |
| `files.scan_places` | | `{ scan_id }` | | `{ scan_id, seen_at, places: [{ path, kind ("windows_temp"\|"user_temp"\|"recycle_bin"), user, usage, min_hours }] }`: the folders of the scan that `files.empty` takes and that hold anything, largest first. `user` is the profile's folder name for `user_temp`, otherwise `null`. |
| `files.scan_cancel` | | `{ scan_id }` | | `{ canceled }`: whether that scan was running. What it measured so far stays. |
| `files.empty` | yes | `{ path, older_than_hours, seen_at }` | `{ kind: "folder" }` | `{ path, place, deleted: { files, folders, links, bytes }, newer_count, failed[], failed_count, left[], left_count, canceled }`. Deletes what is in a temporary folder or the recycle bin and keeps the folder itself (section 11.4). |
| `files.remove_profile` | yes | `{ path, sid, last_used }`, the last two as the item's `profile` has them | `{ kind: "folder" }` | `{ path, sid, account, deleted: { files, folders, links, bytes }, failed[], failed_count, left[], left_count, left_behind, canceled }`. Removes a user's profile from Windows with its folder and everything in it (section 11.4). The user's account stays. |
| `registry.list` | | `{ root ("HKLM"\|"HKU"\|"HKCR"\|"HKCC"), path, view? ("64"\|"32"), offset?, limit? }` | | `{ root, path, view, real, key: { subkeys, values, stamp, modified }, subkeys: [{ name, subkeys?, denied?, blocked?, link?, user?, classes?, signed_in? }], subkeys_total, more, values: [value], values_more }`, or `{ root, path, exists: false }` or `{ root, path, denied: true }` when the key is missing or Windows will not open it. Subkeys are sorted by name, `limit` (default 1,000, at most 5,000) from `offset`; at most 2,000 values (section 11.5). |
| `registry.value` | | `{ root, path, view?, name }` | | One `value` with `exists: true`, its data read up to 256 KiB of text or 64 KiB of bytes, or `{ exists: false }`. |
| `registry.search` | | `{ root, path, view?, query, keys?, values?, data?, max_results?, max_seconds?, search_id }` | | `{ matches: [{ path, kind ("key"\|"value"\|"data"), value?, type?, data? }], keys_scanned, denied, stopped (null\|"limit"\|"time"\|"canceled"), seconds }` |
| `registry.search_cancel` | | `{ search_id }` | | `{ canceled }`: whether a running search of this workspace had that ID. |
| `registry.create_key` | yes | `{ root, path, view?, name }` (`path` is the parent) | `{ exists: false }` | A registry change result (section 11.5). |
| `registry.set_value` | yes | `{ root, path, view?, name, type, data }` or `{ ..., type, hex }` | `{ exists: false }`, or `{ exists: true, type?, fingerprint }` of the value it replaces | A registry change result. |
| `registry.rename_value` | yes | `{ root, path, view?, name, new_name }` | `{ exists: true, type?, fingerprint }` | A registry change result. |
| `registry.delete_value` | yes | `{ root, path, view?, name }` | `{ exists: true, type?, fingerprint }` | A registry change result. |
| `registry.delete_key` | yes | `{ root, path, view? }` | `{ subkeys, values, stamp? }` of the key itself | A registry change result. |
| `registry.restore_key` | yes | `{ root, path, view?, keys: [{ path, values: [{ name, type, hex }] }] }` | `{ exists: false }` | A registry change result. Puts back a deleted key; sent only by the server's undo endpoint. |

Unknown operations are refused with `error: "unsupported operation"`. The panel of an operation is the part of its
name before the dot.

**Users' own printers.** A printer a user connected for themselves (`\\server\printer`) lives in their profile,
so the agent, running as SYSTEM, does not see it among the computer's printers. `printers.list` adds each signed-in
user's own printers after the computer's (one that is also the computer's is listed once, as the computer's), with
`server`, `user` (`DOMAIN\name`), `user_sid`, and `source`:

- `"tray"`: the user's tray helper listed them over the tray link (section 7.1), with status and job count.
- `"registry"`: no tray answered, so the agent read the user's connections from their loaded profile
  (`HKEY_USERS\<SID>\Printers\Connections`, at most 200) and their default from
  `...\Windows NT\CurrentVersion\Windows\Device`. `status`, `jobs`, `driver`, and `port` are `null`, and the
  printer has no queue or job actions.

`users` says how each signed-in user's printers were read: `[{ user, sid, source, reason, error }]`, where `reason` is
`null` for the tray, or why the registry was read: `tray_off` (the policy turns the tray off), `tray_outdated` (their
tray does not offer printers), `no_tray` (no tray of theirs is connected), `no_answer` (it did not answer in 8
seconds), or `tray_failed` (it answered with `error`). An agent older than the tray link sends no `users`, and lists
only the computer's printers.

`printers.jobs` and `printers.job_control` with `user_sid` go to that user's newest tray, which waits at most 15
seconds for the queue and 20 for a change; a user with no tray connected is answered `failed`. The tray opens the
printer with the user's own rights, so the print server usually lets them change only their own jobs. The agent never
opens a `\\server\printer` connection itself: as SYSTEM, Windows would sign in to that server as the computer, which
a relay attack can use against other servers.

### 11.3 Terminal

The terminal is a pseudoconsole (ConPTY, Windows 10 1809 and later) that the agent creates and owns. The shell runs
in the agent's account (SYSTEM), never as the signed-in user and never in their session.

```json
{ "type": "ghost_term", "workspace_id": 17, "generation": 1, "term_id": "t-1",
  "action": "open | input | resize | lease | close", "shell": "powershell | cmd", "context": "system | user",
  "cols": 120, "rows": 34, "data": "<base64 of UTF-8 input>", "lease_ms": 5000 }
```

```json
{ "type": "ghost_term_out", "workspace_id": 17, "term_id": "t-1", "seq": 12, "data": "<base64 of UTF-8 output>",
  "state": "open | exited | failed | closed", "exit_code": 0, "error": null, "user": "KJ-WIN11-TEST\\kjadmin" }
```

- **`context`** of `open` is `system` when absent. `user` (agents that list `ghost_user_context`) is still SYSTEM,
  with the signed-in user's surroundings: the agent finds the user as for `run_as: "user"` jobs and fails the
  terminal with `no user is signed in` when there is none. The shell starts in `%SystemRoot%\System32`, like the
  plain terminal: the user can write to their own folders, and a program run from there could load a library they
  planted. `ITKJ_USER_PROFILE` names the profile folder Windows registered for them (`ProfileList`, which only
  administrators change; not their own `USERPROFILE` variable), the note shown when the shell starts names it too,
  and going there is the technician's choice (`cd $env:ITKJ_USER_PROFILE`, or `cd /d "%ITKJ_USER_PROFILE%"` in
  cmd). The terminal fails with `the signed-in user's profile folder is not registered on this device` when there is
  none. In PowerShell `HKCU:` is their hive (`HKEY_USERS\<SID>`); the variables `ITKJ_USER` (`DOMAIN\name`),
  `ITKJ_USER_SID`, `ITKJ_USER_PROFILE`, `ITKJ_USER_APPDATA`, and `ITKJ_USER_LOCALAPPDATA` name them and their folders
  (the last two only when they are on a drive of the device, not a share), with
  `NoDefaultCurrentDirectoryInExePath=1` so nothing in the current folder runs by name. Everything else in the
  environment is the agent's own: the user's PATH, module path, and other variables are theirs to change, so a
  SYSTEM shell never takes them. The shell's first command does this from those variables alone, so nothing about
  the user is ever part of a command line. The `open` state frame names the user in `user`.

- `open` needs a grant with `terminal`. At most two terminals per workspace and four per device. `cols` is 20 to
  500 and `rows` 5 to 200.
- **Typing needs a live lease.** `lease` renews it for `lease_ms` (at most 10,000) on the agent's own clock, and
  `input` is dropped unless the lease is live. The browser renews it every two seconds through the server, so a
  closed tab, a lost connection, or a server that stops relaying stops typing on the device within the lease time.
- `ghost_term_out` frames are not stored. `seq` counts frames per terminal, so the server can tell a gap left by a
  dropped connection; output produced while the agent was offline is lost. Output is sent in chunks of at most
  32 KiB; after 50 MiB in total the agent stops forwarding output and says so once.
- A frame with `state` reports a change: `open` once the shell runs, `exited` with `exit_code`, `failed` with
  `error`, `closed` after `close`, after the grant ends, or when the agent stops. `input` or `lease` for a
  terminal the agent does not run (it restarted, or the grant ended) is answered with `state: "closed"` and the
  reason in `error`; the server sends a `lease` for each terminal it knows after every reconnect, so a terminal
  that did not survive is reported at once. A `lease` that arrives while the shell is still starting is kept and
  applied when it runs. When a `ghost_term` is refused because the workspace's grant no longer covers the terminal
  (terminal not allowed, workspace not open, grant expired, another generation), a shell running under that
  `term_id` is ended before the agent answers `closed` (`input`, `lease`) or `failed` (`open`), so the device never
  keeps running a shell the server shows as closed.
- **No windows.** The shell runs in a job object. Every half second the agent looks for top-level windows owned by
  a process in the job that are marked visible and have a title bar (it reads the window's style: on the service
  session's desktop, which is never displayed, Windows reports every window as not visible). Such a process is
  ended at once, and the agent writes a line into the terminal output saying that nothing could be shown and
  naming the ways forward. Console programs, and programs that run without showing a window (`msiexec /qn`, for
  example, whose helper windows are hidden), are unaffected.
- Ending the shell or closing the terminal ends every process in the job.

### 11.4 Files

Agents that list `ghost_files` have a `files` panel: the device's local drives as SYSTEM sees them, with nobody
signed in or with someone working. What it opens, and how:

- **Paths** are full paths on a drive letter (`C:\Users\sam\report.pdf`; `/` counts as `\`). Network paths
  (`\\server\share`, `\\?\UNC\...`), device paths (`\\?\`, `\\.\`, `\??\`), drive-relative paths (`C:name`), `.` and
  `..` components, alternate data streams (a `:` in a name), and characters Windows does not allow in names are
  refused before anything is opened. A drive letter is opened only when it stands for a local disk
  (`\Device\Harddisk...`, `\Device\CdRom...`, `\Device\Floppy...`): mapped network drives and `subst` drives are
  refused. As SYSTEM, Windows would sign in to a network server as the computer, which a relay attack can use against
  other servers (the reason the Printers panel never opens a `\\server\printer` either).
- **Links are never followed.** The agent opens a path one folder at a time from the drive's root, each folder as
  itself, so it never passes through a junction, symbolic link, or mount point, not even one a user puts in the way
  while the agent is on its way down. An operation whose path goes through one is `refused`, and `error` names the
  link's target. A link is listed with `kind: "link"` and `link: { type ("junction"|"symlink"|"mount"|"other"),
  target, follow, why_not }`: `follow` is the target as a path the panel can open (a relative symbolic link resolved
  against its folder, a mount point as its volume's drive letter), or `null` with the reason in `why_not` (a network
  target, a volume without a drive letter). The panel goes there only when the technician opens `follow`. Other
  reparse points (compressed system files, deduplicated files, files a sync client manages) are ordinary files and
  folders; their content is read through the driver that owns them.
- **Credential stores are listed, never read or changed**, and say why in `protected`: the registry hives and their
  backups in `System32\config` and `SysWOW64\config`, `Windows\repair`, `ntds.dit` and `NTDS` folders, user hives
  (`NTUSER.DAT*`, `UsrClass.dat*`, `NTUSER.MAN`), the keys and saved credentials under `Microsoft\Protect`,
  `Microsoft\Credentials`, `Microsoft\Vault`, and `Microsoft\Crypto`, the page, swap, and hibernation files at a
  volume's root, and the agent's own data folder. Before content is read, the check runs again on the file's full long
  name as Windows reports it for the open handle, and on every other name of a file with hard links.
- **Files only in the cloud** (`cloud_only`: the content is not on the device) are listed; their content is not read,
  since reading it as SYSTEM would download it.
- **Times** are UTC with all seven decimal places Windows keeps (`2026-12-12T08:30:15.1234567Z`). `expect.modified`
  is compared as text, so a file written again within the same second still counts as changed.
- **Changes** (`files.rename`, `files.delete`, `files.upload` over a file) take the item with a handle that keeps
  everyone else from writing to it or deleting it, check `expect` (a hash, when expected, is read through that same
  hold), and change that handle's file. `expect` may name `exists` (`false`: nothing may have the name), `kind`
  (`file`, `folder`, `link`), `size` (0 for folders and links), `modified`, and `sha256`; a change that could delete
  or overwrite something must name at least one, and the server sends what the technician's listing showed. `stale`
  answers carry `actual: { exists, kind, size, modified, sha256? }`.

**Transfers** move a file through the agent's own connection in chunks of at most 192 KiB (base64 in `data`), never
stored on the server. Files larger than 256 MiB are refused both ways.

```json
{ "type": "ghost_file", "workspace_id": 17, "generation": 1, "transfer_id": "tr-9f2c...",
  "action": "upload | data | start | ack | cancel", "seq": 0, "data": "<base64>", "size": 48213 }
```

```json
{ "type": "ghost_file_out", "workspace_id": 17, "transfer_id": "tr-9f2c...", "seq": 0, "data": "<base64>",
  "ack": 0, "state": "ready | staged | done | failed", "size": 48213, "sha256": "<hex>", "error": null }
```

- **Download.** `files.download` opens the file, with every check of a content read, and keeps it open for 60
  seconds. `start` (the grant must read `files`) sends it: `ghost_file_out` frames with `data` and `seq` counting from
  0. The agent keeps at most 8 chunks beyond the server's acknowledgment (`ghost_file` `ack` with the `seq` the server
  has passed on) and gives up when none comes for 60 seconds. The last frame has `state: "done"` with the `size` and
  `sha256` of what was sent.
- **Upload.** `upload` with `size` (the grant must write `files`) creates a staging file in the agent's data folder
  (`ghost-staging`), which only SYSTEM and administrators can open and which is deleted when the agent lets go of it,
  and answers `state: "ready"`. The server sends `data` chunks with `seq` counting from 0, at most 8 beyond the last
  `ack: <seq>` the agent sent. A chunk out of order, more data than `size`, or no data for 60 seconds fails the
  upload. With every byte written the agent answers `state: "staged"` with `size` and `sha256` and keeps the file for
  10 minutes, for one `files.upload` change: the content is copied into a temporary file in the target's folder (so it
  takes that folder's permissions) and checked against `size` and `sha256` again, then given the target's name only if
  the target is still as `expect` says. A file being replaced is renamed aside first and deleted afterwards (or put
  back when anything fails; `kept_old` names it when it could not be deleted). The staged file is used once: a failed
  or `stale` move deletes it.
- `cancel` ends a transfer, and so does the close, replacement, or expiry of its workspace; every chunk is checked
  against the grant. `failed` frames carry the reason in `error`; `start` or `data` for a transfer the agent does not
  hold is answered `failed`. An agent restart ends every transfer and deletes staged uploads.
- `ghost_file_out` frames are not stored, and the agent ignores `ghost_file` while approval is pending.

**Whole folders, copies, and moves.** Every item is opened as above (one component at a time, never through a
link), and the walks check for cancellation between items. An item whose name holds a backslash, a slash, or a colon is
never opened: Windows makes no such names, but another system may have written one to a drive, and it would lead
elsewhere.

- **Kept folders** are never deleted, moved, or renamed, by any change: a drive's root, the Windows folder (from
  `SystemRoot`) and its `Temp` folder, `Program Files`, `Program Files (x86)`, `ProgramData`, `Users` and every
  folder directly in it (the user profiles, `Public`, `Default`), `System Volume Information`, `$Recycle.Bin`,
  `Recovery`, `Boot`, `EFI`, and the folder of the agent's own program. `files.summary` names them in `kept`. A user's
  profile goes only through `files.remove_profile`.
- **System trees:** whole folders inside the Windows folder (except inside its `Temp` folder) and inside the agent's
  program folder are never deleted with what they hold, or moved. Single files and empty folders there are left to
  Windows' own permissions. `files.summary` names this in `system`.
- **Deleting a folder** (`files.delete` with `recursive`) counts what it holds first. It is `refused` when the folder
  holds a credential store or a kept folder, or more than 1,000,000 items, and `stale` (with `actual` counts) when
  the counts are not those in `expect`. Then it deletes the deepest items first: a link is deleted as a link (what it
  points to is left alone), and a file that cannot be deleted (in use, access denied) is noted and left. When anything
  is left, or the job is canceled, the answer is `failed` with the details in `result`: `deleted` counts, `failed[]`,
  `left[]`, `complete: false`, `canceled`. Files only in the cloud are deleted like any other, which deletes them from
  the cloud too; `files.summary` counts them in `cloud_only`.
- **Copying** never reads a credential store (a folder holding one is `refused` before anything is copied), never
  copies a link (it is `skipped`), and skips files only in the cloud. It checks for room first (what it copies plus
  one percent plus 64 MiB on the target drive). A file is copied into `~itkj-<op_id>.tmp` and a folder into
  `~itkj-<op_id>.partial` in the target folder, and takes `name` only when complete, never over an existing item
  (`failed`). A canceled copy is removed again. A copy keeps the original's last-write time and its read-only,
  hidden, system, and archive attributes; its permissions come from the folder it lands in, as when copying in
  Windows. Alternate data streams are not copied.
- **A folder with something open in it** is not renamed or moved by Windows, and a running scan keeps the folder it
  reads open. The agent tries again for 5 seconds and then answers `failed`. A finished folder copy waits for its name
  for up to 5 minutes, or until it is canceled, before it is removed again.
- **Items in use** hold up a delete for a moment only: up to 2 seconds to open one, up to 15 for a program to let go of
  it, and 5 minutes for all of them together. Then the rest that is in use is left at once.
- **Moving** within a drive renames the item into `to` (the same handle that was checked against `expect`). Across
  drives a link is `refused`; anything else is copied as above, and then only what was copied and is still as it was
  copied is deleted from the original. Anything else stays, and the answer is `failed` with `left_behind`. A move
  whose copy skipped or failed anything leaves the original in place.
- **Jobs.** Copies, moves, and whole-folder deletes are listed by `files.jobs` while they run, keyed by the change's
  `op_id`, with `phase` (`counting`, `copying`, `moving`, `deleting`, `deleting the original`, `cleaning up`) and
  counters. `files.cancel` stops one after the current item. The close, replacement, or expiry of the workspace
  cancels its jobs. A change runs as long as it needs: the server answers the browser `running` after its wait and
  stores the outcome when it arrives (section 11.2).

**Disk space.** Agents that list `ghost_files_scan` measure what takes up the space in a folder or on a whole drive.
The scan runs on the device in the background, one folder after another with short pauses, and only its results travel.

```json
{ "scan": { "scan_id": "s-4c1e...", "path": "C:\\", "state": "running | done | canceled | failed", "error": null,
  "started_at": "2026-12-26T14:02:11.0412345Z", "finished_at": null, "seconds": 12, "current": "C:\\Users\\sam",
  "drive": { "size": 510770802688, "free": 9663676416, "file_system": "NTFS" },
  "usage": { "allocated": 213909504000, "size": 220117073920, "files": 412233, "folders": 88120, "links": 61 },
  "hard_links": { "files": 91022, "allocated": 7516192768 }, "cloud_only": { "files": 1204, "folders": 0, "size": 9126805504 },
  "unreadable": [{ "path": "C:\\...", "why": "access is denied" }], "unreadable_count": 1, "truncated": null,
  "settling": false, "nightly": false } }
```

- **What is measured.** `allocated` is the space on the disk, which is what deleting frees; `size` is the length of the
  files. They differ for compressed and sparse files and for files only in the cloud, whose content takes up nothing
  here (`cloud_only` counts them). A folder that is only in the cloud is counted there and not entered: that would
  download its list. A file with several names (hard links, common in the Windows folder) is counted once, under the
  name the scan met first, and under another one when that goes; `hard_links` counts the other names, and an item that
  is one of them has `counted_elsewhere: true` (its own `usage` still says what the file takes up). The agent
  recognizes them on NTFS, for every file in the Windows folder and for files of 1 MiB and more elsewhere. Links are
  counted and never followed. A folder that cannot be read, or whose path is too long for Windows to open, is named in
  `unreadable` (up to 50 of them) and measured as far as the agent got.
- **`usage`** is `{ allocated, size, files, folders, links }`: for a folder what it holds with everything below it, for
  a file its own numbers. It is `null` for a folder the scan has no numbers for: one it has not reached (yet), one it
  could not open, one that is only in the cloud, one made since, or one that was met after the scan already kept 500,000 folders apart (its content
  still counts in the folders above it).
- **`drive`** is read anew for every answer, so `free` is what the drive has free now, not when the scan began. It is
  `null` when Windows does not say.
- **Results while it runs.** `files.scan_list`, `files.scan_largest`, and `files.scan_places` answer from the first
  second, with what has been measured so far. The folder itself is read anew for every `files.scan_list`, so its items
  are the ones that are there now, in the form `files.delete` and the other changes expect. `kept` and `system` say why
  an item may not be deleted whole, as in `files.summary`.
- **Long paths.** An answer holds about 2 MB of items. When their paths are very long, `items` is shorter than `limit`,
  `total` still counts them all, and the next page starts at `offset` plus the number of items that came.
- **Largest files.** A scan remembers its 5,000 largest files. Each is looked at again for the answer, and the ones that
  are gone since are left out. After 20 seconds, or when the answer is full, the agent stops there: `truncated` is
  then `true`, and `items` has the largest ones it got to.
- **Changes** made through the Files panel's operations are taken into the numbers before their answer is sent (when
  the scan is still running, before it is done): the folders they concern are read again, and what `hard_links`,
  `cloud_only`, and `unreadable` say follows. When many files with several names were deleted, counting them under
  their other names goes on after the answer: `settling` is `true` until that is done, and `usage` a little too low.
  What others change on the device shows after the next scan.
- **How long it lives.** A workspace has one scan at a time, in the agent's memory. It goes away when the workspace
  closes, expires, or is replaced, when another one starts or is opened, or after 30 minutes in which nobody asked for
  it and no change of the workspace ran. A `scan_id` the agent no longer holds is answered `failed` with
  `result: { "gone": true }`; a finished scan can be opened again from its saved copy. The agent holds at most three
  scans; one more is `refused`, as is a scan for a workspace that was replaced meanwhile. A scan stops after two hours
  (`truncated` says so).

**Saved scans.** Agents that list `ghost_files_saved` keep finished scans in their data folder (`disk-space`, which only
SYSTEM and administrators can read), so that the next workspace does not have to scan again. The results never go to
the server, except as answers to a workspace. `files.scan_status` lists them, the latest first:

```json
{ "scan": null, "saved": [{ "path": "C:\\", "started_at": "2026-12-26T08:21:04.1174210Z",
  "finished_at": "2026-12-26T08:33:47.5520413Z", "nightly": true, "truncated": null,
  "usage": { "allocated": 213909504000, "size": 220117073920, "files": 412233, "folders": 88120, "links": 61 } }] }
```

- **What is saved.** Every scan that ends as `done`, except one that lost part of what it had read. A scan that was
  canceled or failed is not saved. Each folder has one saved scan, the one that started last. A later scan of a drive
  takes the place of the older ones of its folders. A device keeps up to 12 scans of drives and 3 of folders, each for
  30 days, and saves none that would leave less than 256 MB free.
- **`files.scan_open`** makes the latest saved scan that has `path` in it the workspace's scan, with a new `scan_id`. It
  keeps the times of the original. When the workspace's own scan has `path` in it and is as late, that one is the
  answer. It is `failed` when nothing is saved for `path`, and while a scan of the workspace is running.
- **Changes** of any workspace are taken into saved scans too: at once in those that a workspace has open, and in the
  others when they are opened, with `settling` as `true` until they are counted. Changes from before the agent last
  started are not: an item that is gone since is missing from its folder's list, and its space is still in the sums.
- **When a saved scan is not used.** The file has a checksum and the drive's serial number. One that is damaged, comes
  from an agent with another format, or was made on another disk with the same letter is left out.

**The nightly scan** keeps the saved scans current. The policy asks for it with

```json
"disk_scan": { "enabled": true, "time": "03:00" }
```

which the server sends while Ghost Shell is on with the Files panel and the policy does not turn the scan off. `time`
is on the device's clock. Each device adds its own fixed share of an hour, taken from its ID, so that virtual machines
on one host do not all read their disks at once. The agent scans the fixed drives one after another, the Windows drive
first, at Windows' background priority. The results have `nightly: true`.

- It may start in the three hours after its time, whether or not somebody uses the device. A device that was off then
  scans later, once nobody has used it for 15 minutes or nobody is signed in.
- It does not start on battery, in safe mode, before the device is approved, or in the first 10 minutes after the
  agent started.
- It ends after five hours. When a technician scans the same drive, their scan goes first and the nightly one is tried
  again later.

**Emptying temporary folders and the recycle bin** (`files.empty`). The agent takes only these folders, `refused` for
any other:

| place | folder | `min_hours` |
|---|---|---|
| `windows_temp` | `Temp` in the Windows folder | 24 |
| `user_temp` | `AppData\Local\Temp` of a folder in `Users` on the Windows drive | 24 |
| `recycle_bin` | `$Recycle.Bin` on any local drive: what every user deleted there | 0 |

- An item stays (`newer_count`) when it was created, last written, or last changed in any other way (renamed or moved,
  for example) less than `older_than_hours` ago, or after `seen_at`: the time, from `files.scan_places`, at which the
  technician saw the numbers. A folder that was moved in or renamed since then stays with everything in it; any other
  folder is gone through whatever its age. When something was made or deleted directly in a folder after it was moved
  in, Windows no longer tells the two apart: it is gone through, and its items go by their own times. Fewer hours than the place's `min_hours` are `refused`, because a program that is
  installing or updating may still need what it unpacked; more than 8,760 (a year) are `failed`.
- In the recycle bin the time is when the item was deleted, which its record (`$I...`) says. A record goes only when
  its item (`$R...`) is gone. An item without a record goes by when it was moved there; on a drive that does not keep
  that time (FAT, exFAT) it stays (`left`), as does anything Windows did not put into the recycle bin.
- Folders go once they are empty and as old as that themselves. The place itself stays, and so do the recycle bin's
  folder for each user and the folders with a number for a name directly in a user's temporary folder, which Windows
  makes for their remote sessions.
- Items that a program has open are left without waiting for them (`failed`), as is everything the other changes never
  delete: links are deleted as links, and credential stores, kept folders, and the agent's own files stay (`left`).
- While a folder is gone through, nobody can move or delete it, so what is deleted is always inside the place.
- Items that stay are normal here, so the answer is `ok`. It is `failed` only when the change was canceled, with the
  same details in `result`. It is a job like a whole-folder delete: `files.jobs` shows it and `files.cancel` stops it.

**User profiles** (`files.remove_profile`). In the folder Windows keeps the profiles in (`ProfilesDirectory`, normally
`C:\Users`), an item of `files.list` and `files.scan_list` that is a profile has `profile`; every other item has none:

```json
{ "profile": { "sid": "S-1-5-21-...-1104", "account": "CONTOSO\\sam", "last_used": "2024-03-01T08:00:00.1234567Z",
  "leftover": false, "why": null } }
```

- Whose a folder is goes by Windows' own record (`ProfileList`), never by its name. `account` is `null` when Windows
  has no name for the SID (a deleted account, or a domain that cannot be reached within three seconds). `last_used` is
  when the profile was last loaded or unloaded, `null` when Windows did not note it.
- A folder Windows has no record of is a `leftover` (with `sid`, `account`, and `last_used` `null`) when it holds an
  `NTUSER.DAT` or an `AppData` folder, or has the name of what an earlier removal left behind.
- `why` says why a profile cannot be removed, and `files.remove_profile` is `refused` with it: the user is signed in or
  something runs as them, it belongs to Windows or a service or to a temporary administrator account, or more than one
  account uses the folder. A leftover also has one while Windows has a user's record whose folder cannot be made out,
  as that may be this one (not when its name says that a removal left it behind). `Public`, `Default`, links, and the folder that holds the agent are never removed.
- `sid` and `last_used` have to be what they were when the technician looked: a profile that was used since is `stale`,
  with `actual.profile`.
- The folder is first renamed to `<name>.removed-<8 hex digits>`, which Windows refuses while anything in it is open:
  the change is then `failed` and nothing was changed. After that Windows removes its record of the profile; when it
  does not, or the user signed in meanwhile, or the change is canceled before this step, the folder gets its name back
  and nothing was changed. Only then is everything in the folder deleted, credential stores included,
  as they are that user's, and files whose permissions leave Windows itself out. Links are deleted as links.
- The change is `failed` with `left_behind` when some items could not be deleted or it was canceled after Windows
  removed the profile. The rest is then in the renamed folder, a `leftover` that can be removed again.
- Removing a profile is a job like a whole-folder delete, with the phases `removing the profile` and `deleting`.
- The account is not touched, locally or in the domain. When the user signs in again, Windows makes a new profile.

### 11.5 Registry

The `registry` panel reads and changes the registry as SYSTEM sees it. Agents that list `"ghost"` and answer
`registry.*` operations have it; an older agent answers them `refused` with `unsupported operation`.

**Roots and views.** `root` is `HKLM`, `HKU`, `HKCR`, or `HKCC` (the long names `HKEY_LOCAL_MACHINE` and so on are
accepted too). `HKCU` is not a root: as SYSTEM it would be the SYSTEM account's own profile, so a user's settings
are opened through `HKU\<their SID>`. `path` is the key below the root (`\` or `/` between names, empty for the root
itself, each name at most 255 characters). `view` `"32"` opens what 32-bit programs see (`HKLM\SOFTWARE` and `HKCR`
through `WOW6432Node`); the default is `"64"`. Every listing names the key's `real` location, as
`HKEY_LOCAL_MACHINE\...` or `HKEY_USERS\...`, after Windows has followed links and the 32-bit view.

**Never read.** `HKLM\SAM` and `HKLM\SECURITY` hold password hashes and stored secrets. The agent refuses any
operation on them or below them, by name and by where a key really leads (a link, or `HKCR` merged from a profile,
cannot reach them either): `refused` with `HKLM\SAM and HKLM\SECURITY hold password hashes and stored secrets, so
Ghost Shell never reads them`. They are listed under `HKLM` with `blocked: true` and never opened; a search skips them.

**Subkeys.** Each subkey of a listing carries `subkeys` (its own count), or `denied` (Windows will not open it for
SYSTEM), `blocked` (above), or `link` (a registry link, such as `HKLM\SYSTEM\CurrentControlSet`; it is opened, and
listed, at the key it points to). Under `HKU`, a loaded profile carries `user` (`DOMAIN\name`, or `NT AUTHORITY\...`
for the built-in accounts), `classes: true` for its `<SID>_Classes` hive, and `signed_in: true` when that user has a
session on the computer.

**Values.** `value` is `{ name, type, size, format, data, fingerprint, truncated?, masked? }`. `name` is `""` for the
default value. `type` is the `REG_*` name, or `0x` and eight hex digits for a type Windows does not name. `format`
says how `data` is written:

- `"string"` (`REG_SZ`, `REG_EXPAND_SZ`, `REG_LINK`): the text, unexpanded, cut at 8,192 characters in a listing.
- `"multi"` (`REG_MULTI_SZ`): a list of lines, 8,192 characters in all in a listing.
- `"dword"` (`REG_DWORD`, `REG_DWORD_BIG_ENDIAN` of 4 bytes): a number. `"qword"` (`REG_QWORD` of 8 bytes): a number
  written as a decimal string, since it can exceed what JSON numbers hold exactly.
- `"hex"` (everything else, and the number types of another size): lower-case hex, cut at 4 KiB in a listing.

`truncated: true` marks data cut short; `registry.value` reads it in full (256 KiB of text, 64 KiB of bytes). A
listing holds at most 1 MiB of value data in all; after that, values carry `truncated` and no more data.

**Masked values.** A value whose name contains `password`, `passwd`, `pwd`, `passphrase`, or `secret` (for the
default value, the key's name), of type `REG_NONE`, `REG_SZ`, `REG_EXPAND_SZ`, `REG_BINARY`, or `REG_MULTI_SZ`, holds a
secret in plain text (the automatic sign-in password in `Winlogon\DefaultPassword`, for example). It is listed with
`masked: true` and `data: null`, its data is never searched, sent, or exported, and Ghost Shell never writes one:
`set_value` refuses to create one or overwrite one, `rename_value` refuses to rename one or to give a value such a
name, and `restore_key` refuses a tree with one in it. It can be deleted, which cannot be undone (below).

**Fingerprints.** A value's `fingerprint` is what a change to it must expect. `s1:` and 32 hex digits is the first 16
bytes of SHA-256 over the type (4 bytes, little-endian) and the data. A masked value's is `k1:` and an HMAC-SHA-256
with a key the agent draws at random when it starts, so the server never holds anything that could test a guess at the
secret; it changes when the agent restarts, and a change that expects the old one is then answered `stale`.

**Search.** `registry.search` walks the tree below the key, in name order, matching `query` (1 to 256 characters,
case-insensitive) against key names (`keys`), value names (`values`), and data (`data`); all three are on unless set
to false. Data means the text of string and multi-string values, and DWORD and QWORD values as decimal and as
`0x`-padded hex; masked values and binary data are not searched. A match carries the key's `path` (below the root),
the `value` name and `type` for a value or data match, and up to 200 characters of the matching `data`. The search
stops at `max_results` matches (default 200, at most 1,000) or after `max_seconds` (default 15, at most 20, below the
server's 30-second wait for a read), and says which in `stopped`. Links are not followed: what they point to is
searched where it really is. `denied` counts keys Windows would not open. `search_id` (at most 64 characters of
`[A-Za-z0-9_-]`) names the search, so `registry.search_cancel` with the same ID from the same workspace stops it; the
canceled search answers with what it had found. A device runs at most two searches at once; a third is `refused`.

**Changes.** Every change names what it expects to replace, and the agent checks it right before the change:

- `set_value`: `type` is a `REG_*` name or `0x` hex. `data` is text for `REG_SZ` and `REG_EXPAND_SZ`, a list of
  non-empty lines for `REG_MULTI_SZ`, and a number (or a decimal or `0x` hex string) for `REG_DWORD`,
  `REG_DWORD_BIG_ENDIAN`, and `REG_QWORD`; `hex` gives the exact bytes for any type instead (at most 1 MiB). `expect`
  is `{ exists: false }` for a new value, or the `type` and `fingerprint` of the value being replaced.
- `rename_value` and `delete_value`: `expect` is the value's `type` and `fingerprint`. A rename to a name already in
  use is `failed`; the default value cannot be renamed, and nothing is renamed to it.
- `create_key`: `name` is the new key below `path` (no `\`), and `expect` must be `{ exists: false }`. A key that
  already exists is `stale` (`actual: { exists: true }`).
- `delete_key` deletes the key with everything below it. `expect` is the `subkeys` and `values` counts of the key
  itself and, when given, its `stamp` (the last-written time as a decimal string of Windows file time). Before
  deleting, the agent reads the whole tree for the export; a tree with a key it cannot read, a link, more than 2,000
  keys, or more than 256 KiB of value data is not deleted (`failed` or `refused`, nothing changed).
- `restore_key` writes a deleted key back from its export: `keys` lists the key itself first (`path: ""`) and then
  the keys below it by relative path, each with its values as `{ name, type, hex }`. The key must not exist
  (`expect: { exists: false }`).

The agent refuses (`refused`) changes to a root or a hive's top key (`HKLM\SOFTWARE`, `HKU\<SID>`); to links; to the
agent's own service key (`HKLM\SYSTEM\CurrentControlSet\Services\<agent>`) and anything below it, and the deletion
of any key above it; and to the never-read keys. Each change opens the key with only the access it needs.

A registry change result is:

```json
{ "key": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Contoso", "before": { }, "after": { },
  "reg": "Windows Registry Editor Version 5.00\r\n...",
  "undo": { "operation": "registry.set_value", "params": { "root": "HKLM", "path": "SOFTWARE\\Contoso", "view": "64", "name": "Port", "type": "REG_DWORD", "hex": "50000000" },
            "expect": { "exists": true, "type": "REG_DWORD", "fingerprint": "s1:..." } },
  "masked_not_exported": 1 }
```

- `key` is the real location. `before` and `after` are the value as listed (or `{ exists: false }`), or for a key
  `{ exists, subkeys, values, keys? }` (`keys` counts the whole tree).
- `reg` is what the change replaced, exported before it was made, as a registration file (UTF-16 when saved, CRLF
  line ends): importing it puts the old state back. For a new value it removes the value (`"name"=-`); for a new key
  it removes the key (`[-HKEY_...]`).
- `undo` is the change that puts it back: an operation, its `params` (by the key's real location and the 64-bit
  view, so it finds the same key from any view), and the `expect` that holds while nothing else has changed it. The
  server sends it on request as a change of its own, with a new `op_id`. `undo` is `null` when the change cannot be
  undone: the deletion of a masked value, whose data was never exported.
- `masked_not_exported` counts masked values in a deleted tree. They are left out of `reg` and `undo` (the export says
  so in a comment), so undoing the deletion puts back everything except them.

## 12. SNMP trap relay

Backup products (Veeam Backup & Replication, NAS units, anything with "send SNMP traps") report to a receiver on
their own network. A backup monitor (`docs/api/rmm.md`, Backups) can name a device on that network as its relay:
that device's agent listens for traps and forwards each one over its connection, so nothing is opened to the
internet and SNMP v1/v2c, which is not encrypted, never leaves the client's network. The server decodes the SNMP
message; the agent only checks that a packet could be one.

**`snmp_relay`** (server to agent): the relay's settings.

```json
{ "type": "snmp_relay", "ports": [162], "allow": ["10.0.0.5", "10.0.1.0/24"] }
```

- `ports`: the UDP ports to listen on (at most 8). Empty: stop listening and remove the firewall rule.
- `allow`: the senders to accept, as addresses or ranges (at most 200; the rest of a longer list is left out). The
  relay listens only when it names at least one sender: with ports but no sender, it opens nothing and reports each
  port as not listening with the error `no sender is allowed: name the backup server's address on the monitor`.

The server sends it after `welcome` to every approved agent that announced `snmp_relay`, also when no monitor uses
the device (so a former relay closes its port), and again whenever a monitor that uses the device, or used it, is
created, changed, or deleted. `ports` is every port its monitors name; `allow` joins their sender lists (a
monitor must name at least one sender to use a relay; one saved without is left out, port and all). Settings that do not parse are left out entry by entry. The agent
saves them (`snmp-relay.json` in the data directory, not secret) and listens from the moment the service starts.
Settings equal to the current ones only bring a fresh `snmp_relay_state`. While approval is pending the message is
ignored.

**Listening.** The agent listens on every IPv4 address (`0.0.0.0:<port>`); IPv6 senders are not relayed. A port it
cannot open is reported and tried again every minute. On Windows, port 162 is often held by the Windows "SNMP Trap"
service while it runs (the bind fails with "access denied"); stop that service or use another port in the monitor
and in the backup product.

**What is forwarded.** A packet is kept when it is at most 16 KiB, starts with an ASN.1 SEQUENCE (`0x30`, as every
SNMP message does), comes from a sender in `allow` (IPv4-mapped IPv6 addresses count as IPv4), and fits within 50
packets a second, at most 25 of them from one sender (agent 0.1.42 and later; before, 50 for all senders together).
Everything else is counted as `dropped`. Kept packets wait in memory for an approved connection, at most 500; when
the queue is full, the oldest trap of the sender with the most traps queued goes (from agent 0.1.42; before, the
oldest of all), so one sender that floods does not push out the others' traps. A restart of the agent loses them. A trap that was on its
way when the connection dropped goes back to the front of the queue (`queued`) and is sent first once the
connection is back. While connected, a trap the connection does not take within five seconds is lost and counted
as `dropped`, not `forwarded`.

`allow` and the firewall rule judge a packet by its UDP source address only. Anyone on the network who can send
packets with a forged source address can therefore inject traps that the server records as coming from an allowed
sender; the community string, which the server checks and SNMP v1/v2c sends in the clear, is the only other check.
A trap is only as trustworthy as its source address: name single hosts in `allow`, such as the backup servers,
not a subnet that also holds the relay device or other computers users control.
In `snmp_trap`, `source` is the source address as received and `received_at` is the agent's clock.

**`snmp_trap`** (agent to server), one per trap:

```json
{ "type": "snmp_trap", "received_at": "2026-12-01T10:00:00.123456Z", "source": "10.0.0.5", "port": 162,
  "packet": "<the UDP payload, base64>" }
```

`received_at` carries microseconds: the server records the result at that time (it may have waited for a
connection; a time more than a minute ahead or a week behind is replaced by the time it arrived) and stores the
same trap from the same relay once. The server takes at most 600 traps a minute from one relay and decodes SNMP v1
and v2c traps (v3 is ignored). A relayed trap goes only to the monitors that use that relay, matched like a trap at
the server's own receiver (sender, community string, rules, job); one that no monitor claims is listed under
Unmatched with the relay's client and device. The relay's client is read when the trap arrives, so a device moved
to another client relays for its new client at once. A trap at the server's own receiver never goes to a monitor that
uses a relay.

**`snmp_relay_state`** (agent to server): sent after the relay starts listening with new settings, after a port
that failed opens, and in answer to settings that did not change.

```json
{ "type": "snmp_relay_state",
  "ports": [ { "port": 162, "listening": false,
               "error": "UDP port 162 is in use by another program (often the Windows SNMP Trap service, which holds it while it runs)" } ],
  "firewall": "ok | failed | skipped | unmanaged | none", "firewall_error": null,
  "received": 12, "forwarded": 10, "dropped": 2, "queued": 0 }
```

The counters run from the agent's start. `firewall`: `ok` (the rule is in place), `failed` (`firewall_error` says
why), `skipped` (safe mode), `unmanaged` (not Windows), `none` (not listening).

**Firewall.** On Windows the agent keeps one inbound rule in the group `ITKJ SNMP relay`, named
`ITKJ SNMP relay (UDP <ports>)`: UDP, the relay's ports, its own program, every profile, remote addresses `allow`
(never more: a rule without senders is refused). The new rule is made before the old one is removed. It is made again when the
settings change and at every start of the service (someone may have removed it), and removed when `ports` becomes
empty and when the agent is uninstalled. Safe mode never changes the firewall. A device in lockdown (section 4.1)
blocks the relay like everything else.

## 13. Desktop previews

When a device's policy turns them on, the agent sends a small picture of the console session's screen every
`interval_minutes`, and one more whenever a technician asks for it ("Capture now" on the device page). They are off
unless a policy turns them on. This is separate from Ghost Shell (section 11), which never captures the screen, and
from ITKJ Remote (section 9), which streams it only during a session.

**Policy** (section 4; the server sends the section only while previews are on, and an agent treats an absent or
malformed section as off):

```json
"desktop_preview": { "enabled": true, "interval_minutes": 5, "notify_user": false }
```

- `interval_minutes`: 2 to 60 (default 5); the agent clamps other values.
- `notify_user`: the tray tells the signed-in user (below). Off by default.
- The policy editor's `keep` (how many previews the server keeps, 1 to 12, default 1) is acted on by the server only
  and is not sent.

**Which screen.** Only the session attached to the physical console, and only while a user is signed in there and the
session is connected. Remote desktop sessions are never captured: on a computer whose user connected over remote
desktop the console has no user, and the agent reports `no_user`. No picture is taken while the session is locked
(the agent asks Windows for the session's lock state first), or while the sign-in screen or a UAC prompt is showing
(the helper checks that the desktop receiving input is the user's own `Default` desktop); the agent reports `locked`.

**How the picture is taken.** The service runs in session 0 and cannot see a user's screen. It starts
`itkj-tray.exe --desktop-preview` (the tray helper of section 7, next to the agent) in the console session with the
signed-in user's token (`WTSQueryUserToken`, `CreateProcessAsUser` on `winsta0\default`), inside a Job Object, with a
30-second limit. The helper does not take the tray's one-per-session lock and shows nothing. It captures every monitor
(the virtual screen, per-monitor DPI aware), scales the picture down to fit inside 1920 x 720 (a 1920 x 1080 screen
becomes 1280 x 720; it is never enlarged), encodes a baseline JPEG at quality 70, lowering the quality and then the
size until it is at most 1 MiB, writes it to its standard output (a pipe the service holds), and exits. Exit codes:
`0` the JPEG is on standard output, `2` arguments not understood, `3` locked or a secure screen is showing, `4` the
screen could not be read, `5` the picture could not be encoded small enough; a short reason goes to standard error.
Nothing is written to disk. The service checks that the output is a JPEG of at most 1 MiB with a readable frame header.
An agent running by hand as an ordinary user (development) runs the helper as itself.

**Timing.** The first preview is taken as soon as the agent is connected and approved with previews on, then every
`interval_minutes`. A preview is never queued: while the agent is offline or approval is pending nothing is taken.

**`desktop_preview_request`** (server to agent): take a preview now. Sent only to an agent that announced
`desktop_preview`.

```json
{ "type": "desktop_preview_request", "request_id": "5f0c2a9e41b7d3c8e6a1f4b2" }
```

The agent answers at once (requests that arrive while one is being answered share the next picture, with the last
`request_id`). With previews off in its policy it answers `disabled` without capturing anything.

**`desktop_preview`** (agent to server): one picture, or why there is none.

```json
{ "type": "desktop_preview", "request_id": "5f0c2a9e41b7d3c8e6a1f4b2", "status": "ok | no_user | locked | disabled | failed",
  "captured_at": "2026-12-01T10:05:00Z", "user": "CORP\\jsmith", "width": 1280, "height": 720,
  "image": "<the JPEG, base64>", "error": "the tray helper did not finish within 30 seconds" }
```

`request_id` is present when the frame answers a request. `image`, `width`, and `height` are present only with `ok`;
`error` only with `failed`; `user` when someone is signed in at the console. The frame is sent only while connected
(it is never stored in the outbox).

**Server.** A frame is taken only from an approved device whose effective policy has previews on; otherwise everything
the server kept for the device is deleted. The server decodes the JPEG (at most 1 MiB and 4096 x 4096 pixels) and
encodes it again at quality 80, so technicians' browsers only ever decode pictures the server produced. It keeps the
newest `keep` previews per device, never serves or keeps one received more than 24 hours ago, and deletes all of a
device's previews and its last status as soon as its policy turns previews off (after every policy change, when the
device's previews are next asked for, and hourly). `captured_at` more than a minute ahead or ten minutes behind the
server's clock is replaced by the time the frame arrived.

**Who sees them.** The `desktop_preview.view` permission ("See desktop previews"), which only administrators have
until an administrator adds it to a role, plus access to the device's client. The first picture a technician opens
for a device in each quarter hour is written to the audit log (`desktop_preview.view`), and so is every "Capture now"
(`desktop_preview.capture`). Pictures are sent with `Cache-Control: private, no-store`.

**Telling the user.** With `notify_user`, the tray status (section 7) carries `preview_notice: { interval_minutes }` and the
tray shows a notification once each time the user signs in ("<company> can see previews of this screen"), adds
"(screen previews on)" to its tooltip, and explains the previews in its About box. It needs the tray icon
(`tray.enabled`); the policy editor warns when that is off.

## 14. JIT admin module

Just-in-time admin ("Admin access" in the UI; `docs/jit-admin.md` is the build contract) runs in a separate module
the agent installs and talks for: two LocalSystem services (`ITKJJitBroker`, `ITKJJitSupervisor`), a per-session user
interface, and a Credential Provider. The agent takes part in no decision. It installs the module as the policy
says, reports on it, and carries opaque frames between the server and the broker, which never opens a network
connection of its own. The broker does not trust the agent: grants and policy are signed by the server with keys the
broker pins, and the broker signs what it sends.

On a device the module is `%ProgramFiles%\ITKJ\JIT\` with `itkj-jit-broker.exe` (services, installer),
`itkj-jit-ui.exe`, and `itkj_jit_credprov.dll`, and from agent 0.1.26 also `itkj_jit_elevprov.dll` (section 14.5). Only
SYSTEM and Administrators can change that folder; users can read and run what is in it.

### 14.1 Policy

The server sends the key only to Windows devices whose effective policy turns the module on; an absent key means off.

```json
"jit": {
  "enabled": true,
  "qr_login": false,
  "package": {
    "version": "0.1.24",
    "jit_broker":   { "url": "/agent/v1/download/jit_broker?arch=x86_64&os=windows&version=0.1.24",   "sha256": "<hex>", "signed": true },
    "jit_ui":       { "url": "/agent/v1/download/jit_ui?arch=x86_64&os=windows&version=0.1.24",       "sha256": "<hex>", "signed": true },
    "jit_credprov": { "url": "/agent/v1/download/jit_credprov?arch=x86_64&os=windows&version=0.1.24", "sha256": "<hex>", "signed": true },
    "allow_downgrade": false
  }
}
```

- `enabled` (default false). The policy author sets `enabled` and `qr_login` (policy editor, "Admin access (JIT)");
  the server adds `package`: the newest version for the device's platform whose three programs (release components
  `jit_broker`, `jit_ui`, `jit_credprov`) are all published and active. A version with one of them missing is never
  offered. Without a complete build `package` is left out, and the agent reports `no complete JIT admin module build
  (broker, user interface, and Credential Provider of one version) is published on the server` while keeping a module
  it already has.
- Each `url` names an exact version, so the three programs are always one build. The agent downloads each from its own
  server (same origin only), checks its SHA-256 and, when `signed`, its signature (section 10; the DLL is checked the
  same way), and installs nothing unless all three pass. `version` must match `[A-Za-z0-9.+-]{1,32}` and each
  `sha256` must be 64 hex characters. A version older than the installed one is refused unless `allow_downgrade` is
  true. The server sets it when the build it offers is older than the newest complete build ever published for the
  platform; it keeps a record of those (`jit_release_history`) that deleting builds does not erase.
- **No publishers means SHA-256 only.** While the agent holds no publishers (section 10: the server has not signed
  anything yet), each program is installed on its SHA-256 alone. That includes `itkj_jit_credprov.dll`, which
  Windows loads into the sign-in screen (`LogonUI.exe`, as SYSTEM). The SHA-256 comes from the policy over the
  agent's authenticated connection, so the module trusts the server exactly as agent updates do. To bind the module
  to a signer as well, set up code signing on the server before publishing the module.
- **What the server accepts as a build.** `jit_credprov` must be a Windows DLL and `jit_broker`/`jit_ui` Windows
  programs, built for the release's `arch` (AMD64 or ARM64), whose version resource (`ProductVersion`) equals the
  release `version`, build metadata (`+...`) aside. Anything else is refused at upload, before it is stored or
  signed.
- **Install and update.** The agent copies the three programs into the program folder (it sets the folder's access rules
  first and refuses a folder others can change), hashes each copy again there, and runs `itkj-jit-broker.exe install`,
  adding `--qr-login` when `qr_login` is true. An installed program that is running is renamed aside rather than
  overwritten, so an update never stops on a file in use; the replaced copies are deleted after the installer has
  restarted the services. `install` runs again whenever the version, a program, or `qr_login` changes, and when either
  service is missing, or is not running and `repair` (below) did not start it. It must end with exit code 0, leave both services running, and leave none of the registrations
  below missing; otherwise the failure (with the end of what the installer printed) is the inventory `error`, and it is
  tried again after 10 minutes, then 20, doubling up to 6 hours. When the installer ends well but a service is not
  running, the next attempt comes after 90 seconds, doubling up to 10 minutes. The installer may wait up to 30 minutes
  for active leases; the agent waits up to 40.
- **Repair.** When the programs, version, `qr_login`, and both services are right but something else the installer set
  up is missing or no longer as it wrote it, the agent runs `itkj-jit-broker.exe repair` (with `--qr-login` when
  `qr_login` is true), which rewrites only the registrations and never drains leases or stops the services. When the
  programs, version, and `qr_login` are right but a service has stopped, the agent runs `repair` too: it starts a stopped
  service (the supervisor first) and leaves a running one alone, so leases are not drained. If either service is still
  not running afterward, the agent runs `install` in the same pass, so a start that does not work is tried no more
  often than `install` is retried. Starting services is not counted as a repair below; after three starts within an
  hour the agent reports `"error": "the JIT admin module's services keep stopping after they are started"` until an
  hour has passed since the last one. When another program serves the broker's pipe (the agent checks who serves it
  and refuses anyone but the broker service) for three tries in a row, the agent reports `"error": "the agent refuses
  the JIT broker's pipe: ..."` with that program and its process ID until it links to the broker again (agent 0.1.42
  and later); the broker is cut off from the server meanwhile and cannot say so itself. Checked: the
  user interface's Run entry and the two context menu entries (each must run the module's own `itkj-jit-ui.exe`), the
  backstop task `\ITKJ\JIT cleanup` (as Task Scheduler reports it, from agent 0.1.42), the install state (`HKLM\SOFTWARE\ITKJ\JIT` `Version` and `QrLogin`), and the
  Credential Provider registration, which must name the module's DLL while `qr_login` is true and must be absent while
  it is false (and on a domain controller, where the broker never registers it). A repair that fails, or ends with
  something still missing, is tried again after 10 minutes, doubling up to 6 hours, and is not counted. After three
  successful repairs within 24 hours the agent reports `"error": "registrations keep being removed"` and from then on
  repairs at most once every 6 hours, so the backstop task and the Credential Provider registration are never left
  missing for long; the error stays in the inventory between those repairs (a failed one reports its own error instead),
  and the server raises a major `jit` alert for any reported `error` and resolves it once the error clears. A policy
  change that reinstalls the module (another build or `qr_login` setting), or its removal, ends the slow mode and starts
  the count again; a restart of stopped services does not. The count and the slow mode are kept in `jit-state.json` and
  saved as soon as they change, so they survive restarts.
- **Remove.** When the key is absent or `enabled` is false, the agent runs `itkj-jit-broker.exe uninstall` and then
  deletes the program folder. Never before the agent has received its first policy. A removal counts only once
  nothing of the module is left: the two services, the Credential Provider registration, the user interface's Run
  entry, the context menu entries, and the backstop task `\ITKJ\JIT cleanup` must all be gone, and the programs stay
  until they are. If the broker program is missing while any of those remain, the agent downloads the build it last
  installed (checked as for an install) and puts it back so its `uninstall` can run. Otherwise, a failed removal is
  the inventory `error` and is retried like an install. A file still in use is renamed to a name of its own and
  deleted at the next restart, so a module installed again later is never deleted at boot.
- **Agent uninstall.** `itkj-agent uninstall` stops the agent service and removes the module before anything else.
  If that fails (the uninstaller ended with exit code 3 because a lease could not be closed, it timed out, or parts
  of the module remain), the agent service is started again and the uninstall ends with the reason. The agent is not
  removed around a module it alone installs and relays for.
- Only the installed service installs the module; a foreground run reports `this agent runs in the foreground; only the
  installed service installs or updates the JIT admin module`. All of this happens only while the agent is connected
  and approved: when a policy arrives, on approval, every 10 minutes, and within a minute of either service stopping.

`qr_login` turns on QR technician sign-in: the broker's installer registers the Credential Provider only then.

### 14.2 Inventory section `jit`

```json
{ "type": "inventory", "section": "jit",
  "data": { "installed": true, "version": "0.1.24", "broker": "running", "supervisor": "running",
            "credential_provider": false, "error": null } }
```

`installed` is whether the broker program is in the program folder. `version` is the build whose installer last
succeeded, null when the module is not installed or that is not known. `broker` and `supervisor` are `running`,
`stopped`, or `missing`. `credential_provider` is whether the Credential Provider is registered with Windows. `error`
is the last install, update, or removal failure in plain words. Sent after `welcome`, after any install, update, or
removal, whenever a value changes, and with the regular inventory; not sent while approval is pending. The server
keeps the last report in `devices.jit`.

### 14.3 Relay

The agent connects to the broker's pipe `\\.\pipe\itkj-jit-agent` while the module is installed, and again within
seconds whenever the broker restarts. Before it sends anything it checks who serves the pipe: the server process must
run in session 0, be the process of the running `ITKJJitBroker` service, run as LocalSystem, and be
`%ProgramFiles%\ITKJ\JIT\itkj-jit-broker.exe`; the pipe is opened for identification only.
Pipe frames are a 4-byte little-endian length and that much UTF-8 JSON, at most 4 MiB.

| Pipe frame | Direction | |
| --- | --- | --- |
| `{"t": "hello", "agent_version": "0.1.24", "device_id": 42, "server_url": "https://..."}` | agent to broker | First frame. |
| `{"t": "link", "online": true}` | agent to broker | Second frame, then on every change: whether the agent is connected and the device approved. |
| `{"t": "down", "payload": {...}}` | agent to broker | The payload of a `jit_down` frame. Dropped when no broker is linked (the server sends again what the broker has not acknowledged). |
| `{"t": "up", "payload": {...}}` | broker to agent | Sent to the server as `jit_up` with the same payload. |

The agent never reads or changes a payload. It keeps at most 256 `up` frames and 16 MiB while it cannot send them
(offline, or not approved) and drops the oldest beyond either; the broker resends what the server has not acknowledged. A pipe
frame over 4 MiB, a frame that is not one of these, or a `hello`, `link`, or `down` from the broker ends the pipe
connection, and the agent connects again. A `down` frame that would exceed 4 MiB on the pipe, and an `up` frame too
large for a WebSocket frame, is dropped with a warning in the agent's log.

The agent queues `down` frames for the broker, at most 4096 frames and 16 MiB; its WebSocket reader never waits for
the broker. A `down` frame beyond either is dropped with a warning, and the agent reconnects so the server sends
everything open again (it does at every connect). It empties the queue at that reconnect, and forces such a reconnect
at most once a minute, so a broker that stopped reading cannot make it reconnect in a loop. `docs/jit-admin.md`
section 4.4 lists what the server sends again at connect.

### 14.4 Safe mode

In safe mode nothing is downloaded, installed, run, or removed. The `jit` inventory `error` is
`JIT admin module changes skipped: agent is in safe mode` whenever the policy asks for a change. The relay runs only
in the installed service: the broker accepts nothing else, so a foreground run does not connect to it.

### 14.5 The native route (agent 0.1.26)

The module's native route (`docs/jit-admin.md` D27 and section 11) adds an optional choice, "Request access from IT",
to a standard user's Windows elevation prompt. It needs a fourth program and a policy switch. Agents before 0.1.26 do
not know either; what this section describes starts with 0.1.26 and is not released yet.

```json
"jit": {
  "enabled": true,
  "qr_login": false,
  "native_uac": false,
  "package": {
    "version": "0.1.26",
    "jit_broker":   { "url": "...", "sha256": "<hex>", "signed": true },
    "jit_ui":       { "url": "...", "sha256": "<hex>", "signed": true },
    "jit_credprov": { "url": "...", "sha256": "<hex>", "signed": true },
    "jit_elevprov": { "url": "/agent/v1/download/jit_elevprov?arch=x86_64&os=windows&version=0.1.26", "sha256": "<hex>", "signed": true },
    "allow_downgrade": false
  }
}
```

- `native_uac` (default false) turns the native route on, separately from `enabled` and `qr_login`. The policy
  author sets it in the policy editor next to `qr_login`.
- `jit_elevprov` is the elevation provider, `itkj_jit_elevprov.dll` (release component `jit_elevprov`, a Windows DLL
  checked at upload like `jit_credprov`). Windows loads it into `consent.exe` as SYSTEM, so it is checked like the
  others (SHA-256, and the signature when `signed`) and installed only when all four pass. From the module version
  that first ships it, a build is complete only with all four programs; earlier versions stay complete with three.
  The server offers a four-program build only to agents at 0.1.26 or later; an older agent keeps the module it has
  until the agent itself is updated.
- **Install and repair** add `--native-uac` when `native_uac` is true. The installer registers the elevation provider
  only when the broker finds the route certified on the device (`docs/jit-capability-matrix.md`); otherwise it
  registers nothing, and the broker reports the route `unsupported` with its reason. `install` also runs again when
  `native_uac` changes. Repair checks one more registration: the elevation provider must name the module's DLL while
  `native_uac` is true and the route is certified, and must be absent otherwise. The install state gains `NativeUac`.
  From agent 0.1.52 the running broker also keeps `NativeUacReady` there: 1 while the route could be used if the
  provider were registered. With `native_uac` true, the agent repairs when it is 1 and the provider is not registered,
  so a setting that allows the route on a device takes effect without a new install (`docs/jit-admin.md` section 11.8).
  From agent 0.1.53 the broker then tells the server that the route is certified without a restart (section 12.1 there).
- **Remove** also needs the elevation provider registration gone.
- **Inventory** section `jit` gains `elevation_provider`, whether the elevation provider is registered with Windows.
  Whether the route is certified is not in the inventory: the broker reports it in its own signed registration,
  because the server refuses work based on it and the agent is not trusted for authorization.
- **Relay.** Unchanged. The module's frames are payloads like any other: the agent reads none of them, and the pipe and
  WebSocket limits are the same.

## 15. File library and IT folder

The file library delivers files that technicians upload to the server (installers, tools, configuration files) to the
devices of the clients that should have them, into a folder that only SYSTEM and Administrators can change. A script
names a file through a variable and gets its path; the agent checks the file against the SHA-256 the server recorded
before the script starts and holds it so nothing can change it while the script runs. Agents that support it list
`file_library` in `capabilities` (agent 0.1.38 and later). The server sends `script` jobs that name library files and
`library_fetch` jobs only to agents that announced it (for an offline device: whose last reported version is 0.1.38 or
later). Everything here applies only while the device is approved, and not in safe mode (section 5): there the agent
creates no IT folder, places no file, and refuses jobs that name library files (`refused: agent is in safe mode`).

### 15.1 The IT folder

The IT folder is a folder the MSP chooses (Administration › Settings › IT folder, which a client can override), by
default `%ProgramData%\ITKJ`. The agent keeps library files in its `Library` subfolder; the rest of the IT folder is the
MSP's own (logs, tools) and gets the same rules.

- **How the agent learns it.** The enrollment answer (section 1) carries `"it_folder": "%ProgramData%\\ITKJ"`, so
  `itkj-agent install` creates it before the service starts. Every policy carries it as `library.folder` (15.2), so
  installed agents create it when they first apply a policy after updating. The value is not expanded by the server.
- **Allowed values.** A path on a local drive (`C:\IT`), or one that starts with `%SystemDrive%`, `%ProgramData%`, or
  `%ProgramFiles%` (case ignored), which the agent expands from its own environment. After expansion it must be an
  absolute path on a fixed local drive and must not be: a drive root, a network or device path (`\\server\share`,
  `\\?\`, `\\.\`), under `%SystemRoot%`, under the profiles folder (`C:\Users`), `%ProgramData%`, `%ProgramFiles%`, or
  `%ProgramFiles(x86)%` itself (a folder inside them is fine), a folder at the root of a drive that Windows uses
  (`Windows`, `Users`, `Recovery`, `Boot`, `EFI`, `PerfLogs`, `System Volume Information`, any name starting with `$`)
  or anything under one, the agent's program folders (`%ProgramFiles%\ITKJ`, `%ProgramFiles%\ITKJ-Remote`) or under
  them, the agent's data folder (`%ProgramData%\ITKJ\Endpoint Agent`) or under it, over 200 characters, or a path with a
  `..` segment, a segment that ends in a dot or a space, a reserved device name (`CON`, `NUL`, `COM1`...), or one of
  `<>:"|?*%` and control characters (besides the drive's colon). The agent locks the folder it is given and resets the
  permissions below it, so a folder Windows or other programs depend on must never be accepted. The server refuses such values when they are saved;
  the agent checks again and, for a value it refuses, reports `folder.state: "problem"` (15.6) and places nothing.
- **Rules.** The IT folder and `Library` have a protected DACL (inheritance from above is broken): SYSTEM and
  Administrators full control, Users read and execute (`D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)`),
  owner Administrators. A program run from them cannot be made to load a DLL a standard user put beside it, because
  no standard user can write there. `%ProgramData%\ITKJ`, the default, is the agent's vendor folder: `install` and every
  service start already give it these rules (section 8), and the service's start check looks only at that folder
  itself and inside `Endpoint Agent`, so nothing the MSP keeps in the IT folder can stop the service.
- **Creating it.** A missing folder (and missing parents) is created with these rules from the first moment. The whole
  path must then pass the trust check of section 3 (no link or junction on the way, no folder above it that anyone but
  SYSTEM, Administrators, and TrustedInstaller can rename or change); otherwise nothing is placed and the folder state
  says why.
- **A folder that is already there.** A link or junction is never used. A folder owned by anyone but SYSTEM,
  Administrators, TrustedInstaller, or a member of the Administrators group (any user can create folders at the root
  of a drive) is renamed to `<name>.untrusted-<random>` and a new one is made; an `event` (15.7) says so. A folder owned
  by an administrator is adopted: the agent sets its rules and resets the inherited permissions of everything inside
  it, so what an administrator made there inherits them. Items with explicit permissions of their own keep them; the
  folder state lists up to 20 that still let accounts other than SYSTEM, Administrators, and TrustedInstaller write.
- **Drift.** When it applies a policy and once an hour, the agent checks the owner and DACL of the IT folder and
  `Library` and sets them back when they changed (`event`, severity `warning`).
- **Changing it.** When `library.folder` changes, the agent creates the new folder, moves its library files there
  (each checked again on arrival; a file that fails is downloaded again), and deletes the old `Library`. The rest of the
  old folder stays as it is; the event says so.
- **Uninstall** removes `Library`, the folders the library unpacked (15.4) and parents it created for them when they
  are then empty, and the IT folder when it is then empty and is not `%ProgramData%\ITKJ`.

### 15.2 Policy section `library`

The server adds this section to the policy of every device (whatever the policy says), so it is present for an agent
with the capability:

```json
"library": {
  "folder": "%ProgramData%\\ITKJ",
  "files": [
    { "file_id": 12, "version_id": 40, "name": "setup.exe", "sha256": "<hex>", "size": 734003200,
      "hidden": false, "unpack": "none" },
    { "file_id": 13, "version_id": 41, "name": "AcmeTool", "sha256": "<hex>", "size": 18874368,
      "hidden": false, "unpack": "library" },
    { "file_id": 14, "version_id": 44, "name": "Scanner", "sha256": "<hex>", "size": 5242880,
      "hidden": true, "unpack": "folder", "path": "%ProgramFiles%\\Acme Scanner" }
  ]
}
```

- `files` are the library files the device's policies keep on it, each at its current version. Only files available
  to the device's client are listed. When a version or setting changes, the policy changes and the agent acts on it.
- A file entry (the same shape in jobs, 15.3): `file_id` and `version_id` identify it; `sha256` (lowercase hex) and
  `size` are what the download must be. `name` is the name on the device: a file name in `Library` for `unpack:
  "none"`, the folder name in `Library` for `unpack: "library"`, and only a label for `unpack: "folder"`, where `path`
  (the IT folder's rules, 15.1, plus: not inside `Library`) is the folder to unpack into. `name` follows the segment
  rules of 15.1 and is at most 120 characters. `hidden: true` leaves out the Users entry: only SYSTEM and Administrators
  can read the file or folder.
- `unpack` other than `"none"` is sent only for a file whose name ends in `.zip` (15.4).
- When `library` is absent (an older server), the agent changes nothing it already placed and creates no IT folder.
  `files: []` means no file is kept by policy. A section the agent cannot read refuses the whole policy (section 4).
- **Downloads after a policy change** start after a random delay of 0 to 10 minutes per device, so a new version does
  not reach every device in the same second. A file that is already present at the right version is checked (15.5),
  not downloaded.
- **Removing.** A file the policy no longer lists is deleted, unless a job is using it (then after the job) or a job
  or `library_fetch` used it in the last 30 days (then 30 days after that use).

### 15.3 Jobs

The `script` job payload (section 3) gains `files`: library files the script's variables name.

```json
{ "language": "powershell", "content": "Start-Process $env:Installer -ArgumentList '/quiet' -Wait",
  "variables": { "Mode": "quiet" },
  "files": [ { "variable": "Installer", "file_id": 12, "version_id": 40, "name": "setup.exe", "sha256": "<hex>",
               "size": 734003200, "hidden": false, "unpack": "none" } ] }
```

- Before the script starts, for each entry the agent makes sure the file is in place at that version (downloading it
  when it is missing or another version, at once, without the policy's delay), checks it (15.5), and sets the
  environment variable `variable` to its full path: the file, or the folder of an unpacked archive. `variable` follows
  the variable name rules of section 3 (reserved names refused) and must not also be a key of `variables`; a payload
  that breaks this fails with `invalid payload`. At most 20 files per job.
- Every script job also gets `ITKJ_IT_FOLDER` and `ITKJ_LIBRARY` (the expanded IT folder and its `Library`), while the
  IT folder is usable. Technicians cannot define variables starting with `ITKJ_`, so scripts can trust them.
- The job's output starts with one line per file: `Installer: C:\ProgramData\ITKJ\Library\setup.exe (version 40,
  SHA-256 1a2b3c4d...) checked`. A file that cannot be placed or fails its check fails the job before the script
  starts, with `error` naming the file and the reason (`setup.exe could not be checked: ...`).
- A job with `run_as: "user"` that names a `hidden` file fails before it starts: the user cannot read it.
- **`library_fetch`** `{ files: [ <file entries> ] }` places files ahead of time (Send now). Final `result`:
  `{ files: [{ file_id, version_id, state: "present" | "failed", path, error }] }`; the job fails when any file
  failed. Files placed by a job are kept 30 days after their last use by a job.

### 15.4 Download, placement, and archives

`GET /agent/v1/library/{version_id}` with the device key returns the version's content (`Content-Length`,
`X-Kajigger-SHA256`) and supports `Range` requests (`206` with `Content-Range`), which the agent uses to resume after a
dropped connection; a `200` to a `Range` request starts the download over. A `X-Kajigger-SHA256` that differs from the
entry's `sha256` fails the file.
`403` (`code: "not_in_scope"`) when the device is not approved or the file is not available to the device's client,
`404` when the version does not exist (deleted, or a newer version replaced it and it was cleaned up). The agent runs
at most two library downloads at a time and does not start one that would leave the drive with less than 2 GiB free
(the file then fails with that reason).

**A file** (`unpack: "none"`) is downloaded into `Library\.staging` (same rules, same drive; created hidden), checked
for size and SHA-256 while it arrives and again once complete, and renamed into place. A previous version that is held
open (a program from it is running) is renamed aside to `~itkj-<random>.old` and deleted when it is let go, at the
latest at the next restart. A file a running job holds (15.5) is replaced only after that job ends. Its DACL is
inherited from `Library`; a `hidden` file gets the protected DACL without the Users entry.

**An archive** (`unpack: "library"` or `"folder"`) is downloaded and checked the same way, then unpacked into a new
folder beside the destination (`.<name>.itkj-new-<random>`), whose rules are set when it is created (the IT folder's
rules, without Users for `hidden`). Every entry is checked again while unpacking, whatever the server said: an entry
with an absolute path, a drive, a `..` segment, a `:`, a reserved device name, a segment ending in a dot or space, a
control character, a link (Unix mode), encryption, a method other than stored or deflate, a name that differs from
another only by case, more bytes than it declares, or a path over 200 characters fails the whole archive, and so does
more than 20,000 entries or 16 GiB unpacked. The agent records each unpacked file's relative path, size, and SHA-256
in its data folder (closed to users), swaps the new folder in by rename (the old one is renamed aside and deleted),
and deletes the zip.

- The destination belongs to the library: the agent unpacks only into a folder that does not exist yet or that it made
  itself (as recorded in its data folder). Any other existing folder is never touched, and the file fails with
  `<path> already exists and was not made by the file library`. Missing parents are created with the IT folder's
  rules; an existing parent must pass the trust check (15.1), or that file fails (the parent is never renamed). Two
  library files may not unpack into the same folder, or one inside the other: the later one fails. An unpack folder
  may not be the IT folder, contain it, or contain Windows, profile, program, or agent folders.
- Each new version replaces the whole folder; files added to it are not kept.

### 15.5 Check before use

At the start of a job that names library files, for each file (and for each unpacked file of an archive):

1. The path from the drive down to the IT folder, `Library`, and an archive's destination passes the trust check.
2. The file is opened without following links. It must be a regular file (not a link or junction), owned by SYSTEM,
   Administrators, or TrustedInstaller (a file owned by a member of Administrators is made SYSTEM's), whose DACL lets
   nobody else write, delete, or change its permissions.
3. It is opened for reading with sharing that allows others to read and run it but not to write, delete, or rename it,
   and its SHA-256 and size are computed through that handle. For a file it is compared with the entry; for an
   unpacked file, with the record made when it was unpacked. An unpacked file that is missing fails the check; files
   added beside them are listed in the inventory (`foreign`) and do not fail it.
4. The handle stays open until the job ends, so nothing can change the file between the check and the run, an
   administrator included.

When a check fails, the agent sets the file (or folder) aside, places the version again (downloading it), and checks
once more; when that fails too, the job fails before the script starts. A replaced file is reported (`event`, 15.7).

Besides checks before use, the agent compares each library file's size, last write time, and file ID with what it
recorded once an hour, and its SHA-256 once a day; a changed file is placed again and reported. A file another program
holds open for writing cannot be checked; after 10 seconds the job fails with `<path> is held open for writing by
another program`.

### 15.6 Inventory section `library`

Sent after each change the library makes and with the hourly inventory:

```json
{ "folder": { "configured": "%ProgramData%\\ITKJ", "path": "C:\\ProgramData\\ITKJ", "state": "ok | problem",
              "detail": "", "writable_by_others": [] },
  "files": [ { "file_id": 12, "version_id": 40, "name": "setup.exe", "path": "C:\\ProgramData\\ITKJ\\Library\\setup.exe",
               "state": "present | waiting | downloading | failed", "error": "", "sources": ["policy", "job"],
               "checked_at": "...", "last_used_at": "...",
               "signature": { "status": "valid | unsigned | invalid | untrusted", "signer": "CN=Example Corp, ..." } } ],
  "foreign": ["Library\\notes.txt"] }
```

- `state`: `waiting` while the policy's random delay runs, `failed` with `error` when it could not be placed or failed
  its check. `sources` says why the device keeps it (`policy`, `job`); it is empty for a file kept only until a
  running job ends.
- `signature` is the Authenticode signature of a kept file (not an archive), checked offline as in section 11.4, sent
  the first time the agent reports a version and absent afterward, and absent for file types that cannot carry a
  signature. A file that cannot be read at that moment is tried at the next report. The server keeps the first one it
  receives per version from a device whose client the file is available to, and shows which device reported it; a
  report for a file outside the device's scope is ignored.
- `writable_by_others` lists up to 20 items in the IT folder whose own permissions let other accounts write.
- `foreign` lists up to 50 items in `Library` (and in unpacked folders) that the library did not put there, relative to
  the IT folder, or as full paths for unpack folders outside it. The agent leaves them alone.
- In safe mode the section is still sent, with the folder's `state: "problem"` and a `detail` saying why.

### 15.7 Events

`event` with `kind: "library"` and `data: { action, file_id?, version_id?, name?, path?, detail }`:

| action | severity | When |
|---|---|---|
| `replaced` | `warning` | A placed file or unpacked folder was changed, missing, or failed its check, and was placed again. |
| `folder_fixed` | `warning` | The IT folder's or `Library`'s owner or permissions had changed and were set back. |
| `folder_set_aside` | `warning` | An existing IT folder owned by a standard user was renamed to `<name>.untrusted-<random>`. The vendor folder `%ProgramData%\ITKJ` is never renamed: the service's start check covers it. |
| `folder_problem` | `error` | The IT folder cannot be used (`detail` says why); nothing is placed until it can. |
| `folder_moved` | `info` | The IT folder changed and the library files moved; the old folder's other content stayed. |
| `failed` | `error` | A file kept by policy could not be placed (once per file and version, and again when the reason changes). |

## 16. Configurations

Configurations are Windows settings a technician defines once and policies apply (design:
`docs/plans/configurations.md`). A configuration is a named bundle, like a Group Policy Object: it holds 1 to 50
parts, each of one type (stage 1 has `wifi`, `browser`, and `taskbar`; 16.5 to 16.17 are the stage 2 contract and 16.18 to 16.31 the stage 3 contract; 16.36 to 16.40 came after), and policies and device overrides attach whole
bundles. The agent never sees the bundle as such: each part arrives as one item of its own, carrying the bundle's ID
and revision. The agent applies items, keeps them applied, undoes them when they are removed, and reports per item
(that is, per part) how it went; the server rolls parts up into their bundle.

Capabilities (agent 0.1.44 and later): `configurations` (the policy section, the inventory section, the events, the
secret messages, and `configurations_retry`), and one per type: `config.wifi`, `config.browser`, `config.taskbar`. The
server sends the section only to an agent that announced `configurations`, and an item only when the agent announced
its type; while the device is offline it goes by the last reported agent version (0.1.44 supports all three; `background_activity`,
16.41, needs 0.1.48).

### 16.1 Policy section `configurations`

The server adds this section for an agent with the capability, built from the policy's `configurations` list (merged
by `id`, like `files`) and the device's overrides:

```json
"configurations": {
  "items": [
    { "id": 71, "configuration_id": 7, "revision": 3, "type": "wifi", "name": "Office: Acme", "scope": "machine",
      "settings": { "ssid": "Acme", "security": "wpa2_personal", "auto_connect": true, "hidden": false },
      "secret_version": 2, "skip": [] },
    { "id": 72, "configuration_id": 7, "revision": 3, "type": "browser", "name": "Office: Chrome and Edge", "scope": "machine",
      "settings": { "browsers": ["chrome", "edge"],
                    "policies": [ { "name": "HomepageLocation", "value": "https://intranet.example", "level": "mandatory" },
                                  { "name": "ExtensionInstallForcelist", "value": ["aapbdbdomjkkjkaonfhkkikfgjllcleb"], "level": "mandatory" },
                                  { "name": "PasswordManagerEnabled", "value": false, "level": "recommended" } ] },
      "skip": ["edge:HomepageLocation"] },
    { "id": 91, "configuration_id": 9, "revision": 1, "type": "taskbar", "name": "Desktop: Taskbar and Start", "scope": "user",
      "settings": { "skip_admins": false,
                    "values": { "start_alignment": { "value": "left", "mode": "once" },
                                "search": { "value": "hidden", "mode": "enforce" } } },
      "skip": [] }
  ]
}
```

- Each item is one part of a configuration. `id` is the part's ID: unique across all configurations and stable
  across edits, so the agent's ledger, reports, events, secrets, and retries all go by it. `configuration_id` is the
  bundle's ID and `revision` the bundle's revision (it rises when any of its parts changes); all three are positive
  integers. An item without a usable `configuration_id` is reported `failed` and changes nothing. `name` (at most 200
  characters) is `<bundle name>: <part label>` (the label is the SSID for `wifi`, the type's name otherwise) and is
  for reports and logs only.
- `items` is ordered strongest first: bundles in the order the policy and overrides rank them, and each bundle's
  parts in the bundle's order. A bundle may hold several `wifi` parts (different SSIDs) but at most one `browser` and
  one `taskbar` part, and two parts of one bundle never share a conflict key; between bundles, conflicts are settled
  by `skip` as below. `scope` is `machine` or `user` and always
  matches the type (`taskbar` is `user`, the others `machine`).
- `skip` lists the conflict keys (named in each type's section) of this item that a stronger item sets; the agent leaves those alone
  for this item (it neither sets nor undoes them because of it). An item whose every key is skipped is not sent.
- `secret_version` (types with secrets) rises whenever the secret changes; the secret itself is never in the policy
  (16.33).
- **Absent section** (an older server, or a section the agent cannot read): the agent changes nothing, applies
  nothing new, and undoes nothing. A section it cannot read is logged, as for `library`, and does not refuse the rest of
  the policy. `items: []` means every configuration was removed.
- **Unknown type or bad settings:** the agent checks every item against the rules below. An item it cannot accept is
  reported `failed` (`detail` says why, `unsupported type "x"` for an unknown type) and changes nothing; the other
  items still apply.
- **When it acts:** at once when the policy changes, at service start, 5 seconds after a user signs in (user scope),
  when the server sends `configurations_retry`, and in an hourly check that reads what each item set and corrects what
  differs (drift). In safe mode nothing is applied or undone: each item is reported `failed` with `detail: "skipped:
  agent is in safe mode"`, and each configuration the ledger still holds changes for that is no longer in `items` is
  reported `removing` with the same detail. Both keep `applied_at` and the drift counters from the ledger.

### 16.2 Type `wifi` (machine)

```json
{ "ssid": "Acme", "security": "wpa2_personal | wpa3_personal | open", "auto_connect": true, "hidden": false }
```

- `ssid`: 1 to 32 bytes of UTF-8, no control characters. `security`: for a network in WPA2/WPA3 mixed mode use
  `wpa2_personal`. `auto_connect` (default true): connect automatically when in range. `hidden` (default false): the
  network does not broadcast its name. Secret `password` (all but `open`): 8 to 63 printable ASCII characters, or
  exactly 64 hex digits.
- The agent builds the WLAN profile XML itself from these fields (escaped; profile name = SSID; `WPA2PSK`/`AES`,
  `WPA3SAE`/`AES`, or `open`/`none`; `passPhrase` or `networkKey`; key not protected, Windows protects it when it stores
  it) and sets it as an all-users profile with `WlanSetProfile` on every wireless interface. Never `netsh`, so the
  password is never on a command line.
- Check: `WlanGetProfile` (with the plaintext key, as SYSTEM) on each interface; the fields must match and the key's
  HMAC-SHA-256 under the agent's own random ledger key must equal the one recorded when it was set. A difference
  is drift: the agent asks for the secret (16.33) and sets the profile again. The secret is asked for only when an
  interface needs the profile set; interfaces that already match are left alone.
- When `WlanSetProfile` fails on an interface, that interface waits 15 minutes before the next try, doubling after each
  failure up to 6 hours (the item is `failed` until then, `detail` naming the error and when it is tried again); a
  success ends the wait. So one broken adapter never spends the server's 10 requests an hour (16.33).
- No wireless interface, the WLAN AutoConfig service not running, or no WLAN support installed (a server without
  the Wireless LAN Service feature; the agent loads `wlanapi.dll` only when needed, so it starts there): 
  `not_applicable` (`detail` says which); an interface added later gets the profile at the next check.
- A profile of the same name that was there before is replaced (the ledger records that it existed). Undo deletes
  the profile from every interface it was set on. An interface that is not present then (an unplugged USB adapter, or
  every interface while the WLAN service is stopped) keeps the record, and the item stays `removing`, until it is
  back. 30 days after the removal began the interfaces still missing are given up, with an `info` event naming how
  many kept the profile.
- Conflict key: `wifi:<ssid in lowercase>`.
- Stage 3 adds enterprise networks (`wpa2_enterprise`, `wpa3_enterprise`, PEAP): 16.26.

### 16.3 Type `browser` (machine)

```json
{ "browsers": ["chrome", "edge"],
  "policies": [ { "name": "HomepageLocation", "value": "https://intranet.example", "level": "mandatory | recommended" },
                { "name": "IncognitoModeAvailability", "value": 1, "browsers": ["chrome"] },
                { "name": "InPrivateModeAvailability", "value": 1, "browsers": ["edge"] } ] }
```

- `browsers`: one or more of `chrome`, `edge`, `brave`. `policies`: 1 to 200 entries. Firefox is a type of its own (16.36).
- An entry's own `browsers` (optional) is a non-empty subset of the item's `browsers`; the entry is written only for
  those, and its conflict keys are only theirs. Absent means all of the item's browsers. It exists because some
  policies have different names in Edge, or exist in one browser only (`TorDisabled` in Brave). Names are unique per
  browser (case ignored), so a `HomepageLocation` entry for `chrome` and another for `edge` are both valid.
- `level` (default `mandatory`).
- `name`: `^[A-Za-z][A-Za-z0-9]{0,99}$`, and not `Recommended` (case ignored): a list policy of that name would be
  the `Recommended` subkey itself, and setting it would replace every recommended policy. `value`: text (at most 8,192 characters, no NUL), a whole number from 0 to
  4,294,967,295, `true`/`false`, or a list of 1 to 1,000 texts (each at most 2,048 characters, no NUL). Dictionary
  policies are given as their JSON text.
- Where it goes: `HKLM\SOFTWARE\Policies\Google\Chrome` (Chrome), `HKLM\SOFTWARE\Policies\Microsoft\Edge` (Edge), and
  `HKLM\SOFTWARE\Policies\BraveSoftware\Brave` (Brave); `level: recommended` uses the `Recommended` subkey of each. Text is `REG_SZ`, numbers `REG_DWORD`, `true`/`false`
  `REG_DWORD` 1/0. A list is a subkey named after the policy holding `REG_SZ` values `1`, `2`, ... in order; the agent
  owns that whole subkey while it sets the policy. Nothing outside those keys is ever written.
- When the policy changes level, the value at the old level is undone.
- Warning (not a failure): on a device that is neither joined to a domain nor Entra-joined, the item is `applied`
  with the warning `This device is not domain-joined or managed, so Chrome, Edge, and Brave ignore some policies here
  (for example the homepage and startup pages).`
- Conflict keys: `<browser>:<name in its given case>`, compared case-insensitively, one per browser the entry is
  written for (`chrome:HomepageLocation`), whatever the level.

### 16.4 Type `taskbar` (user)

```json
{ "skip_admins": false,
  "values": { "start_alignment": { "value": "left | center", "mode": "once | enforce" },
              "search": { "value": "hidden | icon | box | icon_label", "mode": "once" },
              "task_view": { "value": false, "mode": "once" }, "widgets": { "value": false, "mode": "once" },
              "copilot": { "value": false, "mode": "once" }, "start_recent_files": { "value": false, "mode": "once" } } }
```

At least one value. Each one, under `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\`:

| Key | Value | Data |
|---|---|---|
| `start_alignment` | `Explorer\Advanced\TaskbarAl` | left 0, center 1 (Windows 11 only; on Windows 10 that value is `not_applicable`) |
| `search` | `Search\SearchboxTaskbarMode` | hidden 0, icon 1, box 2, icon_label 3 |
| `task_view` | `Explorer\Advanced\ShowTaskViewButton` | false 0, true 1 |
| `widgets` | `Explorer\Advanced\TaskbarDa` | false 0, true 1 |
| `copilot` | `Explorer\Advanced\ShowCopilotButton` | false 0, true 1 |
| `start_recent_files` | `Explorer\Advanced\Start_TrackDocs` | false 0, true 1 |

All are `REG_DWORD`. After writing, the agent reads each value back; one Windows refused or changed back is reported
on that user (`failed`, `Windows refused the change to TaskbarDa`).

- **Mode `once`** (default): written once per user profile and revision; when a later revision changes that value it
  is written once again. Afterward the user may change it and the agent leaves it.
- **Mode `enforce`:** written, and at each check written again when it differs (drift).
- **Which users:** profiles in `ProfileList` whose SID starts with `S-1-5-21-` or `S-1-12-1-`, except the JIT admin
  module's temporary accounts and, with `skip_admins`, members of the local Administrators group. A profile whose
  hive is loaded (`HKU\<SID>`) is written at once; any other at its owner's next sign-in (`waiting_sign_in` until
  then). The agent never loads a user's `NTUSER.DAT` itself.
- **New users:** `once` values are also written into the default profile (`%SystemDrive%\Users\Default\NTUSER.DAT`,
  loaded under `HKU\ITKJ_Default` for the write and unloaded at once), so new profiles start with them. When the
  default hive cannot be loaded (in use), it is tried at the next check; this is a warning, not a failure.
- **Taking effect:** after writing to a signed-in user, the service sends `settings_changed` to that user's tray
  (16.35). Some values take effect only at the next sign-in; the agent never restarts Explorer.
- Conflict keys: `taskbar:<key>` (`taskbar:search`).

### 16.5 Stage 2 types: common rules

Sections 16.6 to 16.17 are the stage 2 contract. Agents that support a type announce it
(capabilities below), and the server sends an item of that type only to such agents, as in stage 1.

| Type | Section | Capability | Scope | `multiple` |
|---|---|---|---|---|
| `time` | 16.6 | `config.time` | machine | no |
| `registry` | 16.7 | `config.registry` | `machine` or `user` (from `settings.hive`) | yes |
| `script` | 16.8 | `config.script` | `machine` or `user` (from `settings.run_as`) | yes |
| `power` | 16.9 | `config.power` | machine | no |
| `screen_lock` | 16.10 | `config.screen_lock` | machine | no |
| `wallpaper` | 16.11 | `config.wallpaper` | `user` when `desktop` is set, else `machine` | no |
| `local_accounts` | 16.12 | `config.local_accounts` | machine | no |
| `explorer` | 16.13 | `config.explorer` | user | no |
| `hardening` | 16.14 | `config.hardening` | machine | no |
| `restrictions` | 16.15 | `config.restrictions` | machine | no |
| `password_policy` | 16.16 | `config.password_policy` | machine | no |
| `features_services` | 16.17 | `config.features_services` | machine | no |

- **`multiple`** says whether one bundle may hold more than one part of the type (stage 1: `wifi` yes, `browser` and
  `taskbar` no). Parts of one bundle still never share a conflict key.
- **Scope** is fixed per type, except where the table names the setting that decides it; the item's `scope` must
  match (16.1).
- **Settings.** In the settings below, an optional field that is absent (or `null`) means "leave this alone": the
  agent neither sets nor undoes it. At least one optional field per type must be set; the server refuses an empty
  part and the agent reports it `failed`. In stage 2 types unknown fields are refused (`failed`, naming the field),
  so a newer server's field is never silently ignored.
- **Machine settings are enforced** (applied on change, checked hourly, drift corrected and counted, 16.32). **User
  settings** take `mode: "once" | "enforce"` per value, as `taskbar` (16.4), default `once`, and reach users as
  `taskbar` does: loaded hives at once, others at sign-in, `once` values also into the default profile, JIT accounts
  left out, `skip_admins` where the type has it.
- **Goal states** (time zone, the Administrator account's new name) are set once per revision and never undone; the
  ledger records them only for the report.
- **New states** (stage 2 agents): `waiting_download` (a file from the library is on its way, 16.11) and
  `waiting_restart` (Windows applies the change at the next restart; undoing such a change waits for a restart
  too, and keeps a removed part in the report until then: registry values Windows reads at start, and places
  such as a feature whose undo returned 3010). A restart is told by Windows' boot counter, `BootId` under
  `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management\PrefetchParameters`, which rises at every
  start of Windows: the ledger records it with each change that waits, and the wait ends once it differs. The clock
  plays no part, so setting the time (the `time` type's own resync included) never passes for a restart. While
  the counter cannot be read, nothing counts as restarted. (Lab item: whether a start from fast startup, which
  is not a restart, raises the counter too; if it does, such a start ends the wait early.) `waiting_restart` does not set the heartbeat's
  `reboot_pending`, which keeps to Windows' own markers (section 4.4); the configuration's state says it. The agent
  never restarts a device for a configuration (stage 3: except `domain_join` and `device_name` parts that ask for
  it, 16.18). In the order of 16.34 they come after
  `waiting_secret`: `failed`, `waiting_secret`, `waiting_download`, `waiting_restart`, `waiting_sign_in`, `removing`,
  `applied`, `not_applicable`.
- **Edition and build checks** use `EditionID` and `CurrentBuildNumber` from `HKLM\SOFTWARE\Microsoft\Windows
  NT\CurrentVersion`. "Windows 11" means build 22000 or later.
- **Typed places.** Every registry value a typed configuration writes (the tables in 16.2 to 16.17) belongs to that
  type. A `registry` part (16.7) naming one is refused (`use the <type> type for <place>`), so each place has one
  owner and one conflict key.
- **Group Policy and MDM.** Where a type writes a value that domain Group Policy or MDM also sets, the hourly check
  finds it changed back and the key becomes `contested` (16.34), as in stage 1. Types that name a domain rule
  (`on_domain`) say so.
- **Secrets:** none of the stage 2 types has one.

### 16.6 Type `time` (machine)

```json
{ "time_zone": "W. Europe Standard Time", "automatic_time_zone": null,
  "ntp": { "servers": ["ntp.example.com", "pool.ntp.org"], "interval_minutes": 60, "on_domain": "skip" } }
```

- `time_zone`: a Windows time zone ID, the name of a subkey of `HKLM\SOFTWARE\Microsoft\Windows
  NT\CurrentVersion\Time Zones` (1 to 128 characters: letters, digits, spaces, and `.-+()`). The server checks it
  against the list it ships; the agent checks that the subkey exists on the device (else that key is `failed`: `this
  Windows does not know the time zone "<id>"`).
- `automatic_time_zone`: `true` (Windows sets the zone from the device's location) or `false`. With `time_zone` set,
  it must be absent or `false`; `time_zone` and `automatic_time_zone: true` together are refused.
- `ntp.servers`: 1 to 5, each a DNS host name (at most 253 characters, RFC 1123 labels) or an IPv4 or IPv6 address,
  unique. `ntp.interval_minutes`: 15 to 1,440, default 60. `ntp.on_domain`: `skip` (default) or `force`.
- **Applies.**
  - `time_zone`: the agent checks the zone's subkey and runs `tzutil.exe /s "<id>"` from System32 (which sets the
    zone with its dynamic daylight saving rules and holds the privilege it needs), and sets automatic time zone off
    (`HKLM\SYSTEM\CurrentControlSet\Services\tzautoupdate\Start` = 4) so Windows does not change it back.
  - `automatic_time_zone`: `tzautoupdate\Start` = 3 (on) or 4 (off). Windows needs location access for it; when
    `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location\Value` is `Deny`,
    or `restrictions.location` (16.15) turns location off, the key is `applied` with the warning `Location is off on
    this device, so Windows cannot set the time zone by itself.` The agent never changes location consent.
  - `ntp`: under `HKLM\SYSTEM\CurrentControlSet\Services\W32Time`: `Parameters\NtpServer` = the servers joined by
    spaces, each with `,0x9` (`REG_SZ`), `Parameters\Type` = `NTP`, `TimeProviders\NtpClient\SpecialPollInterval` =
    the interval in seconds (`REG_DWORD`), and `Start` = 2 (W32Time starts automatically; a workgroup device
    otherwise starts it only now and then). Then it starts W32Time if it is stopped and runs `w32tm.exe /config
    /update` and `w32tm.exe /resync /nowait` from System32.
- **Checks** (hourly): `GetDynamicTimeZoneInformation().TimeZoneKeyName`, the `tzautoupdate` and W32Time values.
  Once a day, and after each `ntp` change, the agent sends one SNTP request (RFC 4330, UDP 123, 5-second timeout) to
  the first server that answers, in list order; an offset over 60 seconds, or no server answering, is a warning on
  the item (`The clock is 95 seconds behind ntp.example.com.`, `No NTP server answered.`), not a failure.
- **Domain.** On a device joined to Active Directory with `on_domain: "skip"`, the `time:ntp` key is
  `not_applicable` (`joined to a domain; the clock follows the domain`). On a domain controller it is
  `not_applicable` whatever `on_domain` says.
- **Undo.** `time_zone` and `automatic_time_zone` are goal states (plan D3) and stay. `ntp` values go back to what
  they were (ledger rules, 16.32), then `w32tm /config /update`.
- Conflict keys: `time:time_zone` (for `time_zone` and `automatic_time_zone` alike), `time:ntp`.
- Typed places: the `tzautoupdate\Start` value and the four W32Time values above.

### 16.7 Type `registry` (machine or each user; `multiple`)

```json
{ "hive": "machine", "skip_admins": false,
  "values": [ { "path": "SOFTWARE\\Acme\\Client", "name": "Server", "type": "sz", "data": "app.acme.local" },
              { "path": "SOFTWARE\\Acme\\Client", "name": "Port", "type": "dword", "data": 8443 },
              { "path": "SOFTWARE\\Acme\\Client", "name": "Legacy", "action": "delete" } ] }
```

- `hive`: `machine` (`HKLM`, item scope `machine`) or `user` (`HKU\<SID>` of each user, item scope `user`).
  `skip_admins` (default false) only with `user`.
- `values`: 1 to 100 entries (up to 500 when they come from a `group_policy` part, 16.39; the agent accepts 500), each `{ path, name, action, type, data, mode }`; `(path, name)` unique within the part,
  compared case-insensitively.
  - `path`: key path below the hive, segments separated by `\`: 1 to 32 segments, each 1 to 255 characters, no
    control characters and no `|`, not `.` or `..`, at most 512 characters in all, no leading or trailing `\`.
    For `machine` the first segment is `SOFTWARE` or the path starts with `SYSTEM\CurrentControlSet\` (never
    `ControlSet00n`, `SAM`, `SECURITY`, `HARDWARE`, or `BCD00000000`). `SOFTWARE\WOW6432Node\...` names the 32-bit
    view directly; the agent always opens the 64-bit view (`KEY_WOW64_64KEY`).
  - `name`: the value name, 0 to 255 characters, no NUL; `""` is the key's default value.
  - `action`: `set` (default) or `delete` (the value is removed; the key is left).
  - `type` and `data` (`set` only):

    | `type` | Windows type | `data` |
    |---|---|---|
    | `sz` | `REG_SZ` | text, at most 16,384 characters, no NUL |
    | `expand_sz` | `REG_EXPAND_SZ` | text as `sz`; written unexpanded |
    | `dword` | `REG_DWORD` | whole number 0 to 4,294,967,295 |
    | `qword` | `REG_QWORD` | decimal text `"0"` to `"18446744073709551615"` (text, because JSON numbers lose precision past 2^53) |
    | `multi_sz` | `REG_MULTI_SZ` | list of 0 to 1,000 texts, each 1 to 16,384 characters, no NUL |
    | `binary` | `REG_BINARY` | hex text, even length, at most 4,096 digits (2,048 bytes), case ignored |

  - `mode`: `once` or `enforce` (default `once`), only with `hive: "user"`; machine values are always enforced.
- **Never written** (refused by the server when saved and by the agent, which reports that value `failed` and writes
  nothing else of it). This list protects IT-Kajigger itself, not the machine from its technicians: a `registry` part
  has the same power as a SYSTEM script, which `automation.edit` already grants, so anything left out here could be
  done by a script anyway. What it stops is a configuration quietly disabling, hijacking, or fighting the agent, or
  being an invisible second way to manage what another section owns.

  | Place (machine unless said) | Why |
  |---|---|
  | Any path segment or value name that starts with `ITKJ` (case ignored), anywhere: `Services\ITKJEndpointAgent`, `ITKJJitBroker`, `ITKJ-Remote`, `SOFTWARE\ITKJ\JIT`, `Uninstall\ITKJEndpointAgent`, the `ITKJEndpointAgentTray` Run value, the `ITKJJitRun` verbs, the JIT module's hidden `itkjjit_` accounts in `Winlogon\SpecialAccounts\UserList` | The agent's, the JIT module's, and ITKJ Remote's own registration |
  | `SOFTWARE\Classes\CLSID\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}` and `{e88e057a-1439-488b-be14-c3708acfcdef}`, and the same CLSIDs under `...\Authentication\Credential Providers` | The JIT module's credential and elevation providers |
  | `SYSTEM\CurrentControlSet\Control\Lsa` and everything below it | Authentication, notification, and security packages load code into LSASS; the JIT module and LSA protection (16.14) depend on it |
  | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon` values `Userinit`, `Shell`, `AppSetup`, `Taskman`, `VmApplet`, and its `Notify` and `GPExtensions` subkeys | Code that runs at every sign-in, before the tray |
  | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options` and `...\SilentProcessExit` (and their `WOW6432Node` twins) | A `Debugger` value there hijacks any program by name, the agent's included |
  | `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows` values `AppInit_DLLs`, `LoadAppInit_DLLs`; `SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls` | DLLs loaded into every process, the agent's included |
  | `SOFTWARE\Policies\Microsoft\Windows Defender` and `SOFTWARE\Microsoft\Windows Defender` (all below) | The antivirus section (4.2) manages Defender; exclusions written here would also be invisible to it |
  | `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy` | Lockdown (4.1) and the firewall section manage it |
  | `SOFTWARE\Policies\Microsoft\WindowsFirewall` and everything below it | Group Policy's firewall store: `AllowLocalPolicyMerge` 0 or `DefaultOutboundAction` 1 there defeats lockdown (4.1) |
  | `SYSTEM\CurrentControlSet\Control\SecurityProviders` value `SecurityProviders` | Like `Lsa`: the providers it names are loaded into LSASS |
  | `SYSTEM\CurrentControlSet\Services\<name>` and everything below it, for every service that is never managed (16.17: the `ITKJ` services, `Dhcp`, `BFE`, `mpssvc`, `RpcSs`, `Winmgmt`, `Dnscache`, and the rest of that table) | The agent or another section depends on the service; its key holds how it starts and what it runs |
  | `SYSTEM\CurrentControlSet\Services\<name>` values `Start` and `DelayedAutostart`, for any service (a whole service key too) | Typed places of `features_services` (16.17), so a `registry` part and a `features_services` part never set the same start type: `use the features_services type for Start` |
  | Typed places (16.5) | Each belongs to its type |
  | `user`: `Software\Classes` and below | A link into the user's classes hive, which the agent writes only for `explorer` (16.13) |

  Paths are compared after joining segments, case ignored, as prefixes (a listed key covers everything below it;
  a listed value only itself), in the 64-bit view and with `WOW6432Node` removed, so the 32-bit twin of a listed
  place is listed too. The server refuses a part that names any of them when it is saved. The agent checks again
  before writing, in both hives: a refused value is that key's `failed` with the reason (in user scope also on
  each user it would reach), and nothing else of it is written; the part's other values still apply.
- **Applies.** Missing keys are created. In user hives each step is opened without following registry links and a
  link is refused (16.32). Each value is read back after writing; a value Windows changed or refused is that
  value's `failed` (`Windows refused the change to <name>`). `delete` removes the value and reads that it is gone.
- **Priors** (16.32) are kept up to 1 KiB of data for all six types (`REG_EXPAND_SZ`, `REG_QWORD`, `REG_MULTI_SZ`, and
  `REG_BINARY` join `REG_DWORD` and `REG_SZ`); a larger or other value is `unrestorable` and its warning applies.
  For `action: "delete"` of an unrestorable value, the warning says removing the configuration does not bring it
  back.
- **Undo** puts each value back as 16.32 says (a deleted value is written again from its prior).
- **Not applicable:** never, apart from user scope with no user profiles.
- Conflict keys: `registry:hklm:<path>|<name>` or `registry:hku:<path>|<name>`, lowercase, with `<path>` as given
  (segments joined by single `\`) and `<name>` empty for the default value. Different parts may not name the same
  place.

### 16.8 Type `script`: check and fix (machine or each user; `multiple`)

```json
{ "run_as": "system", "language": "powershell", "check": "hourly", "timeout_seconds": 300, "skip_admins": false,
  "detect": "if ((Get-Service Spooler).StartType -eq 'Disabled') { exit 0 } else { exit 1 }",
  "fix": "Set-Service Spooler -StartupType Disabled; Stop-Service Spooler -Force" }
```

- `run_as`: `system` (item scope `machine`) or `user` (item scope `user`: each signed-in user, in their own session).
  `language`: `powershell` (the only one in stage 2). `detect`: the detection script, 1 to 65,536 characters.
  `fix`: the fix script, 1 to 65,536 characters, or absent (report only). `check`: `hourly` (default) or `daily`.
  `timeout_seconds`: 10 to 3,600, default 300, per script run. `skip_admins` (default false) only with `user`.
- **How a script runs** is how a `script` job runs (section 3): written to a temporary file in the agent's temp
  folder (`-NoProfile -NonInteractive -ExecutionPolicy Bypass`, UTF-8 with a byte order mark), deleted afterward, in a
  job object that is closed when the run ends or times out. `ITKJ_IT_FOLDER` and `ITKJ_LIBRARY` are set as for jobs,
  plus `ITKJ_CHECK_PHASE` = `detect`, `fix`, or `verify`. `run_as: "user"` runs it with the user's token from
  `WTSQueryUserToken` in that user's first active session, once per user (a user with two sessions runs it once).
- **A check:** run `detect`.
  - Exit 0: compliant. The item (or that user) is `applied`.
  - Exit 1: not compliant. Without `fix`: `failed` with `detail` `not compliant` and the output. With `fix`: run it;
    exit 0 is followed by `detect` again (`verify`), which must exit 0, and the item is `applied` and the fix counts
    as a drift correction (`drift_corrected`, 16.35; the first fix after a new revision counts as `applied`
    instead). A fix that exits non-zero, or a `verify` that does not exit 0, is `failed` (`the fix script failed
    (exit 3)`, `still not compliant after the fix`).
  - Any other exit code, a timeout, or a script that could not start: `failed` (`the detection script failed (exit
    2)`, `the detection script timed out after 300 seconds`). `fix` is not run.
  - `detail` ends with the last 400 characters of the output of the run that decided the state (standard output and
    error together, control characters removed). Nothing else of the output is kept or sent.
- **When it runs:** when the item is new or its revision changed, at `configurations_retry`, after a user signs in
  (`user`), and when due: `hourly` at each hourly check, `daily` when the last check was 24 hours ago or more.
  Changes to other items do not run it. A pass never waits for a script: the pass that finds a run due starts it in
  a task of its own (at most two at a time per device, never two for the same part and user), and the run's result
  is taken by the next pass, which starts as soon as the run ends. Until a part (or a signed-in user) has run at its
  revision, the part (or that user) is left out of the inventory report; the server shows it as pending. The state
  of a `system` part is the key `script:<part id>`, so contested shows on the key as for other types (16.34).
- **Users** not signed in are `waiting_sign_in`, and run 5 seconds after they sign in.
- **Undo:** none. Removing the part runs nothing and leaves what the fix scripts did; the item leaves the report at
  the next pass.
- **Contested:** three fixes in 24 hours (per user for `user`) make the key `contested` (16.34), and the item keeps
  fixing at its own pace.
- **How it differs from scheduled scripts** (automation): a scheduled script is a job sent by the server at set
  times, runs whatever the device's state, and keeps its output in the job history. A check-and-fix part lives in the
  device's policy, runs on the device by itself (offline too), runs `fix` only when `detect` says the device is not
  compliant, and reports compliance as the configuration's state per device, with fixes counted as drift; it makes
  no job history.
- **Not applicable:** never, apart from user scope with no user profiles.
- Conflict key: `script:<part id>`, which never conflicts.

### 16.9 Type `power` (machine)

```json
{ "plan": "balanced",
  "ac": { "sleep_minutes": 0, "display_minutes": 15, "hibernate_minutes": null, "lid": null, "power_button": "shut_down" },
  "dc": { "sleep_minutes": 15, "display_minutes": 5, "hibernate_minutes": 180, "lid": "sleep", "power_button": "sleep" },
  "hibernate": true }
```

- `plan`: `balanced`, `high_performance`, or `power_saver` (the built-in schemes `381b4222-f694-41f0-9685-ff5bb260df2e`,
  `8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c`, `a1841308-3541-4fab-bc81-f71556f20b4a`).
- `ac` (plugged in) and `dc` (on battery), each with: `sleep_minutes`, `display_minutes`, `hibernate_minutes`: 0
  (never) to 1,440; `lid`, `power_button`: `nothing`, `sleep`, `hibernate`, or `shut_down`.
- `hibernate`: `true` or `false`, whether the device can hibernate at all (the hibernation file).
- **Applies.** `plan`: `PowerSetActiveScheme`. Timeouts and actions are written to one named scheme: the plan an
  item sets (the strongest `power` part with `plan`, when this device has that plan), else the scheme active at the
  check. They are written with `PowerWriteACValueIndex` / `PowerWriteDCValueIndex` into that scheme, which is made
  current again with `PowerSetActiveScheme` only when it is the active one (another scheme is left inactive):
  sleep `238c9fa8-0aad-41ed-83f4-97be242c8f20`/`29f6c1db-86da-48c5-9fdb-f2b67b1f44da`, hibernate
  `238c9fa8-...`/`9d7815a6-7ee4-497e-8888-515a05f02364`, display `7516b95f-f776-4464-8c53-06167f40cc99`/
  `3c0bc021-c8a8-4e07-a973-6b14cbcb2b7e`, lid `4f971e89-eebd-4455-a8de-9e59040e7347`/
  `5ca83367-6e45-459f-a27b-476b1d01c936`, power button `4f971e89-...`/`7648efa3-dd9c-4e3e-b566-50f929386280`;
  minutes become seconds, actions 0 to 3 in the order listed. `hibernate`: `powercfg.exe /hibernate on|off` from
  System32.
- **Checks** (hourly): the active scheme, each value through `PowerReadACValueIndex` / `PowerReadDCValueIndex` on the
  scheme it was written to (when someone switched plans and no item sets `plan`, the values follow the new active
  scheme: they are put back in the old one and written to the new one), and hibernation as
  `SYSTEM_POWER_CAPABILITIES.HiberFilePresent` from `GetPwrCapabilities`, the state Windows acts on (never the
  `HibernateEnabled` value, which is often absent and then means Windows' default, not off). When `HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\<setting
  GUID>` holds a value for a setting, Group Policy decides it: that key is `applied` with the warning `Group Policy
  sets <setting>; Windows uses that value.`
- **Not applicable** (per key): `dc` values on a device without a battery (`SYSTEM_POWER_STATUS.BatteryFlag` 128);
  `lid` without a lid (`SYSTEM_POWER_CAPABILITIES.LidPresent` false); `hibernate`, and `hibernate_minutes`, when the
  device cannot hibernate (`SystemS4` false, as with some virtual machines); `plan` other than `balanced` when that
  scheme does not exist (devices with Modern Standby have only Balanced: `this device has only the Balanced plan`).
- **Undo:** values first, each into the scheme it was written to (the ledger records the scheme, the setting, and AC
  or DC of each, 16.32), then the plan that was active before goes back. So a value is never undone into the plan
  that becomes active again.
- Conflict keys: `power:plan`, `power:hibernate`, and `power:ac.<field>` / `power:dc.<field>` per field
  (`power:dc.lid`).

### 16.10 Type `screen_lock`: screen lock and sign-in (machine)

```json
{ "inactivity_lock_minutes": 15, "banner": { "title": "Acme Ltd.", "text": "Authorized use only." },
  "hide_last_user": true, "require_ctrl_alt_del": false }
```

All under `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:

| Field | Rule | Value written |
|---|---|---|
| `inactivity_lock_minutes` | 1 to 9,999 | `InactivityTimeoutSecs` = minutes × 60 (`REG_DWORD`) |
| `banner` | `title` 1 to 200 characters, `text` 1 to 4,000 characters (line breaks allowed), no NUL; both required | `LegalNoticeCaption`, `LegalNoticeText` (`REG_SZ`; line breaks written as CR LF) |
| `hide_last_user` | `true` / `false` | `DontDisplayLastUserName` = 1 / 0 |
| `require_ctrl_alt_del` | `true` / `false` | `DisableCAD` = 0 / 1 |

- Applied, checked, and undone like browser policies (registry values, enforced, readback, 16.32).
- `inactivity_lock_minutes` takes effect at the next restart, and the item is `waiting_restart` until then (it is
  read when the device starts: lab item); the others at the next sign-in screen.
- **Not applicable:** never.
- Conflict keys: `screen_lock:inactivity`, `screen_lock:banner`, `screen_lock:hide_last_user`,
  `screen_lock:ctrl_alt_del`.

### 16.11 Type `wallpaper`: desktop and lock screen

```json
{ "desktop": { "file": { "file_id": 21, "version_id": 57, "name": "acme-wallpaper.jpg", "sha256": "<hex>",
                         "size": 1843200 },
               "style": "fill", "mode": "once" },
  "lock_screen": { "file": { "file_id": 22, "version_id": 58, "name": "acme-lock.jpg", "sha256": "<hex>",
                             "size": 2203136 } },
  "skip_admins": false }
```

- **How the part names the image.** The technician picks a file from the file library (section 15) for each of
  `desktop` and `lock_screen`; the server stores only its `file_id`. When it builds the policy it fills in `file`
  with the file's current version, in the shape of a library entry (15.2: `file_id`, `version_id`, `name`, `sha256`,
  `size`; `hidden` and `unpack` are never sent and count as `false` and `none`). A new version of the file therefore
  changes the policy, and so reaches the devices, without a new revision of the configuration. The file must be
  available to the device's client (as for `files`), end in `.jpg`, `.jpeg`, `.png`, or `.bmp` (case ignored), and be
  at most 50 MiB; otherwise the server refuses the part, or leaves the item out of that device's policy with the
  part `failed` on the device row (`the image is not available to this client`).
- **How the agent gets it.** The way section 15 places a file: `GET /agent/v1/library/{version_id}`, resumed with
  `Range`, staged and checked (size and SHA-256) and renamed into place (15.4), the folder checks of 15.1, and the
  hourly and daily checks of 15.5 with a fresh download when a check fails. The file goes to
  `<IT folder>\Library\.configurations\<version_id><extension>`, readable by Users (wallpaper is shown in the user's
  session). When the policy's own `library.files` already keep that file at that version, the configuration uses
  that copy instead of a second one (another version there fails the key: `the file library keeps this file in
  another form or version`). The library places the file and keeps it in its manifest, so it is listed in the
  `library` inventory section (15.6) with its path like any other file. Download starts at once (no random delay),
  in the library's sync round; the configurations pass runs again as soon as the file is in place. While it is on
  its way the key is `waiting_download`; a download that fails is retried at each hourly check (`failed` with the
  reason in between). A file no item names any more is deleted at the library's next round. With no file library
  section in the policy, or no usable IT folder, the key is `failed` (`the file library cannot place files on this
  device: <reason>`); in safe mode nothing runs (as for every item).
- `desktop.style`: `fill` (default), `fit`, `stretch`, `tile`, `center`, or `span`. `desktop.mode`: `once` (default)
  or `enforce`. `skip_admins` (default false) only with `desktop`.
- **Desktop** (user scope; item scope `user`): `HKU\<SID>\Control Panel\Desktop` values `Wallpaper` (the file's
  path), `WallpaperStyle` and `TileWallpaper` (`REG_SZ`: fill 10/0, fit 6/0, stretch 2/0, tile 0/1, center 0/0, span
  22/0). After writing to a signed-in user the service sends that user's tray `settings_changed` with `wallpaper:
  true` (16.35), and a tray with the feature `wallpaper` calls `SystemParametersInfoW(SPI_SETDESKWALLPAPER, path,
  SPIF_UPDATEINIFILE | SPIF_SENDCHANGE)` in the user's session, so the new image shows at once. Other users get it
  at their next sign-in; `once` also goes into the default profile.
- **Lock screen** (machine): `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP` values
  `LockScreenImagePath` and `LockScreenImageUrl` (the path) and `LockScreenImageStatus` = 1. Users cannot change it
  while it is set. Shown from the next time the lock screen appears.
- **Checks:** the values (enforced for the lock screen, per `mode` for the desktop) and the file (15.5).
- **Undo:** values back per 16.32 (a user's own later wallpaper stays), the lock screen values removed (or put back),
  and the image deleted once no item names it.
- **Not applicable:** the lock screen on Windows Home (lab item: Home may ignore `PersonalizationCSP`), and on a
  server without the desktop experience (Server Core); the desktop for users who have none. The `lock_screen` key
  also gets the warning `Group Policy sets the lock screen image; Windows uses that.` when
  `HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization\LockScreenImage` is set.
- Item scope: `user` when `desktop` is set (the lock screen is applied in the same pass), else `machine`.
- Conflict keys: `wallpaper:desktop`, `wallpaper:lock_screen`.
- Typed places: the three desktop values and the three `PersonalizationCSP` lock screen values.

### 16.12 Type `local_accounts` (machine)

```json
{ "administrator": { "rename_to": "acme-admin", "disabled": true }, "guest": { "disabled": true } }
```

- The accounts are found by RID, never by name: the built-in Administrator is the local account whose SID ends in
  `-500`, Guest `-501`.
- `administrator.rename_to`: 1 to 20 characters, none of `"/\[]:;|=,+*?<>@` or control characters, not only dots
  and spaces, not `Administrator` or `Guest` (case ignored). `administrator.disabled`, `guest.disabled`: `true` or
  `false`.
- **Applies.** `rename_to`: `NetUserSetInfo` level 0. It is a goal state (plan D3): done once per revision (also when
  the account has that name already) and never redone or undone, so a technician who renames it back on one device
  is left alone. A name another local account or group already has is `failed` (`the name acme-admin is taken on
  this device`). `disabled`: `NetUserSetInfo` level 1008 (`UF_ACCOUNTDISABLE`), enforced.
- **Lockout guard.** The Administrator is not disabled while it is the only enabled member of the local
  Administrators group (`NetLocalGroupGetMembers`, SID `S-1-5-32-544`; domain accounts and groups in it count as other
  administrators, enabled or not, since the agent cannot see their state; JIT accounts do not count): that key is
  `failed` (`it is the only enabled administrator on this device, so it was left on`) and checked again hourly.
- **Checks:** hourly, `NetUserGetInfo` level 1 (flags) and level 0 (name, for the report only).
- **Undo:** `disabled` goes back to what it was before (16.32). The new name stays.
- **Not applicable:** on a domain controller (it has no local accounts): every key, `this device is a domain
  controller`.
- Conflict keys: `accounts:administrator.name`, `accounts:administrator.disabled`, `accounts:guest.disabled`.

### 16.13 Type `explorer`: File Explorer options (user)

```json
{ "skip_admins": false,
  "values": { "file_extensions": { "value": true, "mode": "enforce" },
              "hidden_files": { "value": false, "mode": "once" },
              "classic_context_menu": { "value": true, "mode": "once" },
              "launch_to": { "value": "this_pc", "mode": "once" },
              "nav_gallery": { "value": false, "mode": "once" },
              "desktop_this_pc": { "value": true, "mode": "once" } } }
```

At least one value; each `{ value, mode }` with `mode` `once` (default) or `enforce`, as `taskbar` (16.4). All
values are `REG_DWORD` in the user's hive (`HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\...`) unless
the table says otherwise:

| Key | Value | Where (under `...\Explorer\` unless said) | Data | Windows 10 | Takes effect |
|---|---|---|---|---|---|
| `file_extensions` | `true` shows them | `Advanced\HideFileExt` | `true` 0, `false` 1 | yes | new windows (broadcast) |
| `hidden_files` | `true` shows them | `Advanced\Hidden` | `true` 1, `false` 2 | yes | new windows |
| `protected_os_files` | `true` shows them | `Advanced\ShowSuperHidden` | 1 / 0 | yes | new windows |
| `full_path_in_title` | `true` | `CabinetState\FullPath` | 1 / 0 | yes | new windows |
| `compact_view` | `true` | `Advanced\UseCompactMode` | 1 / 0 | `not_applicable` (Windows 10 is compact already) | new windows |
| `item_check_boxes` | `true` | `Advanced\AutoCheckSelect` | 1 / 0 | yes | new windows |
| `expand_to_open_folder` | `true` | `Advanced\NavPaneExpandToCurrentFolder` | 1 / 0 | yes | new windows |
| `show_recent` | `true` shows recent files in Home / Quick Access | `ShowRecent` | 1 / 0 | yes | new windows |
| `show_frequent` | `true` shows frequent folders | `ShowFrequent` | 1 / 0 | yes | new windows |
| `launch_to` | `this_pc`, `home` (Home, or Quick Access on Windows 10), `downloads` | `Advanced\LaunchTo` | 1, 2, 3 | `downloads` `not_applicable` (lab item: which build added it) | new windows |
| `classic_context_menu` | `true`: the full right-click menu at once | user classes hive, see below | | `not_applicable` (Windows 10 has only that menu) | Explorer restart or sign-in |
| `nav_home` | `false` hides Home | user classes hive, CLSID `{f874310e-b6b7-47dc-bc84-b9e6b38f5903}` | | `not_applicable` | Explorer restart or sign-in |
| `nav_gallery` | `false` hides Gallery | user classes hive, `{e88865ea-0e1c-4e20-9aa6-edcd0212c87c}` | | `not_applicable` (and on Windows 11 builds without Gallery) | Explorer restart or sign-in |
| `nav_onedrive` | `false` hides OneDrive | user classes hive, `{018D5C66-4533-4307-9B53-224DE2ED1FE6}` and the user's OneDrive for work entries (below) | | yes | Explorer restart or sign-in |
| `nav_network` | `false` hides Network | user classes hive, `{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}` | | yes | Explorer restart or sign-in |
| `nav_libraries` | `true` shows Libraries | user classes hive, `{031E4825-7B94-4dc3-B131-E946B44C8DD5}` | | yes | Explorer restart or sign-in |
| `desktop_this_pc` | `true` shows the icon | `HideDesktopIcons\NewStartPanel\{20D04FE0-3AEA-1069-A2D8-08002B30309D}` | `true` 0, `false` 1 | yes | desktop refresh (broadcast) |
| `desktop_recycle_bin` | `true` shows it | `...\NewStartPanel\{645FF040-5081-101B-9F08-00AA002F954E}` | `true` 0, `false` 1 | yes | desktop refresh |
| `desktop_user_files` | `true` shows it | `...\NewStartPanel\{59031a47-3f72-44a7-89c5-5595fe6b30ee}` | `true` 0, `false` 1 | yes | desktop refresh |
| `desktop_network` | `true` shows it | `...\NewStartPanel\{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}` | `true` 0, `false` 1 | yes | desktop refresh |

- **The user's classes hive.** `HKU\<SID>\Software\Classes` is a link into `HKU\<SID>_Classes` (the user's
  `UsrClass.dat`), which the link check of 16.32 refuses to follow. For the rows marked "user classes hive" the agent
  opens `HKU\<SID>_Classes` itself (only for a SID it took from `ProfileList`), walks it without following links, and
  may write only these places in it (a separate guard from 16.7's):
  `CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32` with an empty default value (`REG_SZ` `""`), for
  `classic_context_menu: true` (`false` deletes that key and its empty CLSID parent; the ledger records what was there,
  so undo puts it back); and the
  `System.IsPinnedToNameSpaceTree` value (`REG_DWORD`, 1 shown, 0 hidden) of `CLSID\<one of the five CLSIDs above>`
  or of a OneDrive for work entry. That hive is loaded only while the user is signed in, so these keys are
  `waiting_sign_in` for everyone else, and they never go into the default profile (it has no classes hive): a new
  user gets them at their first sign-in.
- **OneDrive for work** entries are the subkeys of
  `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\Desktop\NameSpace` whose CLSID has, in the user's
  classes hive, a `System.IsPinnedToNameSpaceTree` value and a default value starting with `OneDrive` (lab item:
  OneDrive may set them back when it updates; `enforce` keeps them hidden).
- **Navigation pane items with only a machine-wide switch are left out:** "This PC" and the "Desktop" and other
  folder shortcuts in Home have no per-user switch Windows honors (only `HKLM` CLSID registrations, which would change
  every user and which Windows updates rewrite).
- **Taking effect.** After writing to a signed-in user the service sends that user's tray `settings_changed`
  (16.35), whose broadcast makes new Explorer windows and the desktop pick up most values. The rows that need an
  Explorer restart or a new sign-in say so; the agent never restarts Explorer, and the item is `applied` (the report
  cannot see whether Explorer reloaded).
- Applied, checked, and undone per user as `taskbar` (16.4, 16.32).
- Conflict keys: `explorer:<key>` (`explorer:file_extensions`).
- Typed places: every value in the table.

### 16.14 Type `hardening`: security hardening (machine)

```json
{ "smb1_off": true, "smb_signing_required": true, "llmnr_off": true, "netbios_off": true, "wdigest_off": true,
  "lsa_protection": null, "autorun_off": true, "wsh_off": false, "ps_script_block_logging": true,
  "ps_module_logging": true, "remote_assistance_off": true }
```

Each switch is `true` (the protection on), `false` (explicitly off: Windows' less safe setting, written as such), or
absent (left alone). `wdigest_off` takes only `true`: turning it off would only make passwords readable from memory.

| Switch | Mechanism (`true` / `false`) | Restart | Not applicable |
|---|---|---|---|
| `smb1_off` | Optional feature `SMB1Protocol` disabled / enabled through the DISM API (`DismDisableFeature` / `DismEnableFeature`, online image, no restart) | when DISM says so: `waiting_restart` | the feature does not exist: `true` is `applied` (`SMB1 is not part of this Windows`), `false` is `not_applicable` |
| `smb_signing_required` | `HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters` and `...\LanmanServer\Parameters`: `RequireSecuritySignature` 1 and `EnableSecuritySignature` 1 / both 0 | the server side at the next restart: `waiting_restart` | never |
| `llmnr_off` | `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient\EnableMulticast` 0 / 1 | no | never |
| `netbios_off` | `NetbiosOptions` 2 / 0 in each `HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters\Interfaces\Tcpip_{GUID}` | takes effect when the adapter reconnects | no `NetBT` (some Server Core installs) |
| `wdigest_off` | `HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest\UseLogonCredential` 0 | no (next sign-in) | never |
| `lsa_protection` | `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\RunAsPPL` 2 (protected, without the UEFI lock) / 0 | yes: `waiting_restart` | Windows builds before 22621 (Windows 11 22H2), where protection can be set only with a UEFI lock that the agent could not undo: `LSA protection without a UEFI lock needs Windows 11 22H2 or later` |
| `autorun_off` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`: `NoDriveTypeAutoRun` 255 and `NoAutorun` 1 / 145 and 0 (Windows' defaults); `HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer\NoAutoplayfornonVolume` 1 / 0 | no (new sign-ins and devices) | never |
| `wsh_off` | `HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings\Enabled` and its `WOW6432Node` twin: 0 / 1 | no | never |
| `ps_script_block_logging` | `HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging\EnableScriptBlockLogging` and `...\Policies\Microsoft\PowerShellCore\ScriptBlockLogging\EnableScriptBlockLogging`: 1 / 0 | no (new PowerShell processes) | never |
| `ps_module_logging` | `...\PowerShell\ModuleLogging\EnableModuleLogging` 1 / 0, and its `ModuleNames` subkey with value `*` = `*` (`REG_SZ`); the same under `PowerShellCore` | no | never |
| `remote_assistance_off` | `HKLM\SYSTEM\CurrentControlSet\Control\Remote Assistance`: `fAllowToGetHelp` 0 and `fAllowFullControl` 0 / both 1 | no | never |

- **NetBIOS and new adapters.** The ledger records each `Tcpip_{GUID}` key it wrote. An adapter that appears later
  (a dock, a VPN) gets the value at the next hourly check, so `netbios_off` reaches it within the hour; one key,
  `hardening:netbios`, covers them all, `applied` when every present adapter has the value.
- **LSA protection risk.** With it on, LSASS loads only plug-ins signed for protected processes: an older password
  filter, smart card or single sign-on add-on, or security product that is not is refused at the next start, and
  sign-ins that rely on it stop working. Windows records each refusal (Code Integrity events 3033 and 3063). Turn it
  on for a few devices first and check those events (lab item: with the JIT module installed).
- **Other risks the form states:** SMB signing breaks old NAS devices and printers that cannot sign; turning SMB1
  off breaks scan-to-folder on old copiers; `wsh_off` stops `.vbs` and `.js` sign-in scripts and some installers;
  PowerShell logging writes every script it runs into the event log, the agent's script jobs included, so script
  contents (and any password in them) become readable to administrators of the device.
- **Undo:** values back per 16.32; `smb1_off` puts the feature back as it was (and is `waiting_restart` if Windows
  asks); `lsa_protection` undone needs a restart too.
- Conflict keys: `hardening:<switch>`, except `smb1_off`, whose key is `feature:smb1protocol`, shared with
  `features_services` (16.17), so the two never both manage that feature.
- Typed places: every value in the table (all adapters' `NetbiosOptions`).

### 16.15 Type `restrictions`: device restrictions and privacy (machine)

```json
{ "removable_storage": "read_only", "camera": "allowed", "microsoft_accounts": "no_add",
  "consumer_features": "off", "diagnostic_data": "required", "advertising_id": "off",
  "activity_history": "off", "location": null }
```

| Field | Choices | Written (under `HKLM\SOFTWARE\Policies\Microsoft\Windows\` unless said) | Editions and notes |
|---|---|---|---|
| `removable_storage` | `allowed`, `read_only`, `blocked` | `RemovableStorageDevices`: `read_only`: `Deny_Write` 1 in the subkeys `{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` (removable disks), `{53f56308-b6bf-11d0-94f2-00a0c91efb8b}` (CD and DVD), `{6AC27878-A6FA-4155-BA85-F98F491D4F33}` and `{F33FDC04-D1AC-4E8E-9A30-19BBD4B108AE}` (phones and cameras, WPD); `blocked`: `Deny_All` 1 in `RemovableStorageDevices`; `allowed`: those values 0 | All editions. Takes effect for devices plugged in afterward; one already connected needs replugging. |
| `camera` | `allowed`, `blocked` | `HKLM\SOFTWARE\Policies\Microsoft\Camera\AllowCamera` 1 / 0 | All editions (lab item: Home). |
| `microsoft_accounts` | `allowed`, `no_add`, `blocked` | `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\NoConnectedUser` 0 / 1 (users cannot add Microsoft accounts) / 3 (cannot add or sign in with them) | Guard: `blocked` is `failed` while any enabled local account is connected to a Microsoft account (`NetUserGetInfo` level 24, `usri24_internet_identity`), naming them: those users would be locked out. Convert them to local accounts first. |
| `consumer_features` | `off` | `CloudContent`: `DisableWindowsConsumerFeatures` 1, `DisableSoftLanding` 1 (tips), `DisableCloudOptimizedContent` 1 | Windows honors these only on Enterprise and Education. On other editions the agent writes nothing and the key is `not_applicable` (`Windows Pro ignores this setting`). |
| `diagnostic_data` | `security`, `required`, `optional` | `DataCollection\AllowTelemetry` 0 / 1 / 3 | `security` is honored only on Enterprise, Education, and Server; elsewhere Windows treats it as `required`, and the key is `applied` with that warning. |
| `advertising_id` | `off` | `AdvertisingInfo\DisabledByGroupPolicy` 1 | All editions. |
| `activity_history` | `off` | `System`: `EnableActivityFeed` 0, `PublishUserActivities` 0, `UploadUserActivities` 0 | All editions. |
| `location` | `off`, `allowed` | `LocationAndSensors\DisableLocation` 1 / 0 | All editions. `off` also stops automatic time zone (16.6) and finding a lost device. |

- **Bluetooth is left out:** Windows has no Group Policy setting for it; its policies (Policy CSP `Bluetooth/...`)
  apply only through MDM enrollment. What can be enforced without MDM is turning Bluetooth off entirely by disabling
  the `bthserv` service, which belongs in `features_services` (16.17).
- **User-level suggestions** (the per-user `ContentDeliveryManager` values that Pro does honor) are user scope and
  are left for a later type.
- Applied, checked, and undone as registry values (16.32); the `off` / `blocked` choices are enforced.
- Conflict keys: `restrictions:<field>`.
- Typed places: every value in the table.

### 16.16 Type `password_policy`: local password and lockout policy (machine)

```json
{ "min_length": 12, "max_age_days": 0, "min_age_days": 1, "history": 10, "complexity": true,
  "lockout_threshold": 10, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15, "on_domain": "skip" }
```

| Field | Range | Mechanism |
|---|---|---|
| `min_length` | 0 to 14 | `NetUserModalsSet` level 0, `usrmod0_min_passwd_len` |
| `max_age_days` | 0 (never expires) to 999 | level 0, `usrmod0_max_passwd_age` (seconds; `TIMEQ_FOREVER` for 0) |
| `min_age_days` | 0 to 998; below `max_age_days` when that is set and not 0 | level 0, `usrmod0_min_passwd_age` |
| `history` | 0 to 24 | level 0, `usrmod0_password_hist_len` |
| `complexity` | `true` / `false` | security policy (the API has no field for it): the agent writes an INF with `[System Access]` `PasswordComplexity = 1` or `0` into its temp folder and runs `secedit.exe /configure /db <temp>.sdb /cfg <inf> /areas SECURITYPOLICY /quiet` from System32, then deletes both files; it reads the value back with `secedit /export /areas SECURITYPOLICY` |
| `lockout_threshold` | 0 (never) to 999 | `NetUserModalsSet` level 3, `usrmod3_lockout_threshold` |
| `lockout_duration_minutes` | 0 (until an administrator unlocks) to 99,999; at least `lockout_reset_minutes` when not 0; at least 1 when the part also sets `lockout_threshold` above 0 | level 3, `usrmod3_lockout_duration` (seconds; `TIMEQ_FOREVER` for 0) |
| `lockout_reset_minutes` | 1 to 99,999 | level 3, `usrmod3_lockout_observation_window` (seconds) |
| `on_domain` | `skip` (default) or `force` | see below |

- Each field is written by itself (read the level, change one field, write the level back), in the order of the
  table. Windows keeps the reset window within the lockout duration, so lowering the duration also lowers the
  window to it in the same call; a reset time above the device's duration is `failed` (`the reset time cannot be
  longer than the lockout duration on this device (<n> minutes)`).
- **Checks:** `NetUserModalsGet` levels 0 and 3 hourly; `complexity` once a day (secedit is slow).
- **Domain.** On a device joined to Active Directory, the domain's account policy is applied to the local accounts
  at each Group Policy refresh. With `on_domain: "skip"` every key is `not_applicable` (`joined to a domain; the
  domain's password policy applies`); with `force` the agent writes it anyway, and the hourly check will mostly find
  it `contested`. On a domain controller every key is `not_applicable` whatever `on_domain` says.
- **Lockout** applies to the built-in Administrator too on current Windows. The agent never unlocks accounts; the
  form says so. So no device is ever left locking accounts until an administrator unlocks them: the server refuses a
  part with `lockout_threshold` above 0 and `lockout_duration_minutes` 0, and at each pass the agent works out the
  pair the device would have afterward (each field from the strongest item that sets it, else the device's current
  value). When that is a threshold above 0 with a duration of 0 (say, a part sets only the threshold and the device's
  duration is 0), the part's `lockout_threshold` and `lockout_duration_minutes` keys are `failed` (`with this
  lockout threshold, a locked account would stay locked until an administrator unlocks it (lockout duration 0),
  which can lock out the built-in Administrator; set lockout_duration_minutes to at least 1. Nothing was changed`)
  and neither is written; the part's other fields still apply.
- **Undo:** each field back to what it was before (16.32; read with `NetUserModalsGet` and `secedit /export` before
  the first change).
- Conflict keys: `password:<field>` (`password:min_length`).

### 16.17 Type `features_services`: Windows features and services (machine)

```json
{ "features": [ { "name": "TelnetClient", "state": "disabled" }, { "name": "NetFx3", "state": "enabled" } ],
  "services": [ { "name": "Spooler", "startup": "disabled", "status": "stopped" },
                { "name": "WSearch", "startup": "automatic_delayed" } ] }
```

- `features`: 0 to 50, each `{ name, state }`. `name`: an optional feature name as `Get-WindowsOptionalFeature
  -Online` lists it, 1 to 128 characters of letters, digits, `-`, `_`, and `.`, unique (case ignored). `state`:
  `enabled` or `disabled`.
- `services`: 0 to 100, each `{ name, startup, status }`. `name`: the service's key name (not its display name), 1 to
  256 characters, no `\` or `/`, unique (case ignored). `startup`: `automatic`, `automatic_delayed`, `manual`, or
  `disabled`. `status`: `running`, `stopped`, or absent (leave it).
- At least one feature or service.
- **Features apply** through `dism.exe` from System32 (`/English /Online`): `/Get-FeatureInfo /FeatureName:<name>`
  (the `State` line), then `/Enable-Feature /FeatureName:<name> /All /NoRestart` (parent features too; sources from
  Windows Update allowed) or `/Disable-Feature /FeatureName:<name> /NoRestart` (the payload is kept). Exit code 3010
  means Windows finishes at the next restart. A feature this Windows does not have (`0x800f080c`) is `not_applicable`
  (`this Windows has no feature TelnetClient`). Places that are not registry values (time zone, power, accounts,
  password policy, features, services) are handled at the end of a pass, after the registry and user values, so a
  slow feature change (60-minute limit) holds up nothing else; the pass waits for it, one DISM call at a time. A
  failure is `failed` with DISM's code and last lines (`0x800f081f: ...`). A feature left `Enable Pending` or
  `Disable Pending`, or a call that asks for a restart, is `waiting_restart`.
- **Services apply** through the service manager: `ChangeServiceConfigW` (start type only, `SERVICE_NO_CHANGE` for
  the rest) and `ChangeServiceConfig2W` (`SERVICE_CONFIG_DELAYED_AUTO_START_INFO`): `automatic` = auto start, not
  delayed; `automatic_delayed` = auto start, delayed; `manual` = demand start; `disabled`. Then `status`: `running`
  starts a stopped service (`failed` when it does not reach running in 60 seconds); `stopped` stops a running one,
  but not while services that depend on it are running (`failed`: `Spooler is needed by <names>, which are
  running`). A service that is not installed is `not_applicable` (`no service Spooler on this device`). Windows
  refuses changes to some protected services: `failed` (`Windows refused the change to <name>`). Drivers (kernel and
  file system service types) are refused: they are not managed here.
- **Never managed** (refused by the server and the agent): anything the agent needs to run, to stay connected, or to
  do its other jobs, or that another section owns.

  | Services | Why |
  |---|---|
  | Any name starting with `ITKJ` (`ITKJEndpointAgent`, `ITKJJitBroker`, `ITKJJitSupervisor`, `ITKJ-Remote`) | IT-Kajigger itself |
  | `RpcSs`, `RpcEptMapper`, `DcomLaunch`, `PlugPlay`, `Power`, `BrokerInfrastructure`, `SystemEventsBroker`, `CoreMessagingRegistrar`, `LSM`, `SamSs`, `ProfSvc`, `EventLog`, `Winmgmt`, `Schedule`, `gpsvc` | Windows does not run, or the agent cannot sign users in, inventory, or run the JIT module's tasks, without them |
  | `Dhcp`, `Dnscache`, `nsi`, `NlaSvc`, `netprofm`, `WinHttpAutoProxySvc`, `Wlansvc`, `WwanSvc`, `BFE`, `mpssvc`, `CryptSvc`, `KeyIso` | Network, proxy discovery, Wi-Fi and mobile broadband, the firewall lockdown relies on, and TLS: turning any off can cut the agent off from the server |
  | `wuauserv`, `UsoSvc`, `BITS`, `TrustedInstaller`, `msiserver` | Patching and software installs |
  | `WinDefend`, `WdNisSvc`, `Sense`, `SecurityHealthService`, `wscsvc` | The antivirus section |
  | `W32Time`, `tzautoupdate` | The `time` type (16.6) |
  | `Appinfo`, `Wcmsvc`, `UserManager` | Elevation (the JIT module's native route depends on it), connection management, and user sign-in |

  Features: names starting with `Windows-Defender` (the antivirus section), and `MicrosoftWindowsPowerShell`,
  `MicrosoftWindowsPowerShellRoot`, `PowerShellRoot`, and `PowerShell` (the agent's scripts need it;
  `MicrosoftWindowsPowerShellV2` and `MicrosoftWindowsPowerShellV2Root` may be turned off).
- **Checks** hourly (features through `dism /Get-FeatureInfo` once a day, since DISM is slow).
- **Undo:** a feature goes back to the state it had (16.32; `waiting_restart` when Windows asks). A service gets its
  earlier start type back, and is started again if it was running before and is now stopped; undo never stops a
  service.
- **Typed places:** every service's `Start` and `DelayedAutostart` values under `SYSTEM\CurrentControlSet\Services\<name>`
  belong to this type (it sets them through the service manager, not as registry values), so a `registry` part may
  not name them (16.7); the `time` type keeps `W32Time` and `tzautoupdate`.
- Conflict keys: `feature:<name in lowercase>` and `service:<name in lowercase>`. `feature:smb1protocol` is shared
  with `hardening.smb1_off` (16.14), and `service:<name>` with the services `background_activity` turns off (16.41).

### 16.18 Stage 3 types: common rules

Sections 16.18 to 16.31, 16.36, 16.37, and 16.41 are the stage 3 contract. The common rules of 16.5 hold for them too (settings, unknown
fields refused, machine values enforced, user values as `taskbar`, typed places, Group Policy); this section adds
what is new.

| Type | Section | Capability | Scope | `multiple` |
|---|---|---|---|---|
| `domain_join` | 16.19 | `config.domain_join` | machine | no |
| `device_name` | 16.20 | `config.device_name` | machine | no |
| `admin_password` | 16.21 | `config.admin_password` | machine | no |
| `local_groups` | 16.22 | `config.local_groups` | machine | yes |
| `mapped_drives` | 16.23 | `config.mapped_drives` | user | yes |
| `printers` | 16.24 | `config.printers` | machine | yes |
| `certificates` | 16.25 | `config.certificates` | machine | yes |
| `wifi` with enterprise security | 16.26 | `config.wifi_enterprise` (with `config.wifi`) | machine | yes |
| `firewall_rules` | 16.27 | `config.firewall_rules` | machine | yes |
| `vpn` | 16.28 | `config.vpn` | machine | yes |
| `onedrive` | 16.29 | `config.onedrive` | machine | no |
| `remote_desktop` | 16.30 | `config.remote_desktop` | machine | no |
| `office` | 16.31 | `config.office` | `user` when a user setting is set, else `machine` | no |
| `firefox` | 16.36 | `config.firefox` | machine | no |
| `firewall_profiles` | 16.37 | `config.firewall_profiles` | machine | no |
| `background_activity` | 16.41 | `config.background_activity` | machine | no |

- **Capabilities.** As in stages 1 and 2, the server sends a part only to an agent that announced its type. An
  enterprise Wi-Fi part (16.26) also needs `config.wifi_enterprise`: earlier agents read `security` strictly and
  would report it `failed`.
- **Order within a pass.** Machine parts run in this order, so each finds what it needs already in place:
  certificates (Wi-Fi and VPN servers are checked against them), Wi-Fi, VPN, `admin_password` (it may create the
  account that groups must not remove), `local_groups`, `firewall_rules`, `remote_desktop`, `printers`, the
  registry values of every type, `device_name`, and `domain_join` last (it may join under the new name). The places
  of 16.5 (features, services, power, accounts) still run at the end of the pass, before the restart decision.
- **New state** `waiting_network`: the part needs something on the network that is not there now (no domain
  controller found, 16.19; a VPN connection that is up and cannot be changed, 16.28). In the order of 16.34 it
  comes after `waiting_download`: `failed`, `waiting_secret`, `waiting_download`, `waiting_network`,
  `waiting_restart`, `waiting_sign_in`, `removing`, `applied`, `not_applicable`.
- **Restarts.** Two stage 3 types can restart the device, and only when their part says so: `domain_join` and
  `device_name`. (16.5 says the agent never restarts a device for a configuration; these two are the exceptions.)
  Each has the field

  ```json
  "restart": { "mode": "none | when_idle | at_time", "time": "02:00", "message": "IT is restarting this computer to finish setting it up." }
  ```

  - `mode` (default `none`): `none` never restarts; the part is `waiting_restart` until someone else restarts the
    device. `when_idle` restarts once nobody is signed in (no console or remote session, active or disconnected),
    checked every 5 minutes. `at_time` restarts at the next `time` (`HH:MM`, 24-hour, the device's local time)
    after the change; a device that was off then restarts at the next day's `time`.
  - `message` (1 to 200 characters, no control characters; the default above): with `at_time`, users signed in
    then are shown it with 15 minutes' notice (`shutdown.exe /r /t 900 /d p:2:4 /c <message>`: reason "operating
    system: reconfiguration (planned)"); after the grace period their programs are closed. With `when_idle` nobody
    is signed in, and the delay is 60 seconds; 40 seconds in, the agent looks again, and if someone signed in
    meanwhile it calls the restart off (`shutdown.exe /a`), sends no event, and waits for the next idle check.
  - No restart while an agent job runs or an agent update waits for its restart helper; it is tried again 5
    minutes later.
  - One restart serves every part that waits for one. When several such parts choose differently, the strongest
    (first in `items`) of those not set to `none` decides.
  - The restart is reported with the existing `reboot_initiated` event (section 2.1), whose message names the
    parts (with `when_idle`, once the second look found nobody signed in). The restart decision is checked each pass and each 5 minutes; the ledger records the boot (16.5) at which
    the wait began, so an agent restart in between changes nothing.
- **Secrets.** `domain_join` has the secret `password` and `vpn` the secret `psk` (L2TP only). Both use 16.33 with
  `secret_version`. The join password is never kept: it is asked for at each join or rename attempt and dropped
  right after the call. The local administrator password (16.21) goes the other way, from the agent to the server,
  with its own messages; it never travels as a `config_secret`.
- **Never written by a `registry` part** (16.7), in addition to the stage 2 list: each stage 3 type's typed places
  (named in its section), and these, which no configuration writes as registry values:

  | Place (machine unless said) | Why |
  |---|---|
  | `SOFTWARE\Microsoft\SystemCertificates`, `SOFTWARE\Policies\Microsoft\SystemCertificates`, `SOFTWARE\Microsoft\EnterpriseCertificates` and everything below them | The certificate stores; `certificates` (16.25) writes them through the certificate API, and a root written here would be trusted without its checks |
  | User hive: `Software\Microsoft\SystemCertificates` and `Software\Policies\Microsoft\SystemCertificates` and everything below them | The user's certificate stores: a root planted there is trusted for that user, around `certificates` |
  | `SYSTEM\CurrentControlSet\Control\ComputerName` and everything below it; `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters` values `Hostname`, `NV Hostname`, `Domain`, `NV Domain` | The device's name and domain: `device_name` (16.20) and `domain_join` (16.19) |
  | `SYSTEM\CurrentControlSet\Control\Print\Connections` and everything below it | Per-machine printer connections (16.24) |
  | `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp` value `PortNumber` | The Remote Desktop port is never changed (16.30) |
  | `SOFTWARE\Microsoft\Policies\LAPS`, `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`, `SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS`, `SOFTWARE\Policies\Microsoft Services\AdmPwd` and everything below them | Windows' own local administrator password management, which `admin_password` (16.21) steps aside for; a part turning it on or off here would decide that silently |
  | `user`: `Network` and everything below it | Mapped drives (16.23) |

- **Lab items** are listed per type; nothing in stage 3 is verified on a real device until its lab passes.

### 16.19 Type `domain_join` (machine)

```json
{ "domain": "corp.example", "username": "CORP\\svc-join", "ou": "OU=Workstations,OU=Acme,DC=corp,DC=example",
  "reuse_existing_account": false,
  "restart": { "mode": "when_idle" } }
```

- `domain`: the domain's DNS name, 3 to 253 characters, at least two labels, each 1 to 63 letters, digits, and
  hyphens (not at either end); compared case-insensitively. Single-label domains are refused.
- `username`: the join account, as `NETBIOS\name` or `name@dns.domain`, 1 to 256 characters, no control characters.
  It is not a secret (it is in the policy and in reports). The form asks for a least-privilege account: one allowed
  only to create (and, for 16.20, rename) computer objects in the OU.
- Secret `password`: 1 to 256 characters, no NUL. Fetched with `config_secret_request` (16.33) for each attempt
  and dropped right after the call; never cached, never in the ledger.
- `ou` (optional): the distinguished name of the OU the computer account is created in, 1 to 1,024 characters,
  starting `OU=` or `CN=` and ending with the `DC=` parts of `domain` (`DC=corp,DC=example`), case ignored. Absent:
  the domain's default container for computers.
- `reuse_existing_account` (default `false`): see below.
- `restart` (16.18; default `{ "mode": "none" }`).
- **Guards,** in this order; the first that holds decides, and no credentials are used before the last:
  1. A domain controller: `not_applicable` (`this device is a domain controller`).
  2. Windows Home (`EditionID` `Core`, `CoreN`, `CoreSingleLanguage`, `CoreCountrySpecific`): `not_applicable`
     (`Windows Home cannot join a domain`).
  3. Joined to a domain already (`NetGetJoinInformation` says `NetSetupDomainName`): the same domain (compared by
     the DNS domain name, `GetComputerNameExW(ComputerNameDnsDomain)`, or the NetBIOS name `NetGetJoinInformation`
     gives) is `applied`, also when someone else joined it, and `waiting_restart` when the agent joined it and the
     device has not restarted since (16.5); another domain is `not_applicable` (`joined to other.example; left as
     is`).
  4. Joined to Entra ID (`NetGetAadJoinInformation` reports a device join, not a work account registration):
     `not_applicable` (`this device is joined to Entra ID; left as is`). A device joined to both (hybrid) stops at 3.
  5. A domain controller is found through DNS (`DsGetDcNameW` for `domain` with `DS_DIRECTORY_SERVICE_REQUIRED |
     DS_IS_DNS_NAME | DS_RETURN_DNS_NAME`, and `DS_FORCE_REDISCOVERY` on each later try). None:
     `waiting_network` (`no domain controller for corp.example found through DNS; DNS servers in use: 10.0.0.10,
     1.1.1.1`), tried again every 15 minutes with no backoff, since no credentials are used.
  6. The wait after a failed join (below) is over.
- **Applies.** The agent asks for the password, then:
  - With `reuse_existing_account: false` it first checks that the domain has no computer account of this device's
    name: as the join account (`LogonUserW` with `LOGON32_LOGON_NEW_CREDENTIALS`, then impersonating it) it calls
    `NetUserGetInfo` on the domain controller found for `<name>$`. One exists: `failed` (`a computer account named
    PC01 already exists in corp.example; nothing was changed. Delete it, or allow reusing it`), with no join tried
    and no backoff counted. The check cannot run (the account may not read it): `failed` with the error, counted
    as a failed attempt.
  - `NetJoinDomain(NULL, "<domain>\<dc>", ou, username, password, NETSETUP_JOIN_DOMAIN | NETSETUP_ACCT_CREATE)`,
    against the domain controller found, plus `NETSETUP_JOIN_WITH_NEW_NAME` when a `device_name` part of this pass
    set a new name that waits for the restart (16.20), so the account is created under the new name and one restart
    serves both. With `reuse_existing_account: true` the agent does not check; the domain's own rules decide
    whether an existing account may be taken over (recent domain controllers allow it only for the account's
    creator or accounts the domain allows): a refusal is `failed` (`the domain refused to reuse the existing
    computer account (2732)`).
  - Success: `waiting_restart`, and the restart follows `restart`. After the restart the device reports the
    domain and the part is `applied`.
- **Failures and backoff.** A failed join waits 1 hour before the next attempt, doubling after each failure up to
  24 hours (`failed`, `detail` naming the error and when it is tried again; after a refused sign-in no time, but that it
  waits until the join password is saved again). A new revision of the bundle or a new
  `secret_version` ends the wait. `configurations_retry` naming the part tries at once only when the last attempt
  is at least 15 minutes old. So a wrong password never runs into the domain's lockout threshold from one device.
- **Refused credentials, across devices.** When the domain refuses the join account's sign-in (`ERROR_LOGON_FAILURE`
  1326, `ERROR_ACCOUNT_LOCKED_OUT` 1909, `ERROR_PASSWORD_EXPIRED` 1330, `ERROR_ACCOUNT_DISABLED` 1331,
  `ERROR_ACCOUNT_RESTRICTION` 1327), the key carries `reason: "credentials_refused"` and `secret_version`, the
  version whose password was tried (16.34). The server then
  answers no more secret requests for that part and `secret_version` (`error: "the join account's sign-in was
  refused on another device; enter the password again"`) until the secret changes. So a wrong password reaches
  the domain controller once for the whole fleet, not once per device.
- **Never:** the agent never leaves a domain (`NetUnjoinDomain` is never called), never joins a device that is
  joined elsewhere, and never retries fast.
- **Checks:** hourly, guards 1 to 4 only (no credentials).
- **Undo:** none. Joining is a goal state (16.5): a removed part leaves the device joined, and the ledger record is
  dropped.
- Conflict key: `domain:join`.
- **Risks the form states:** the password reaches every device the bundle applies to, for each attempt; a
  personal or wrongly enrolled device in a folder the bundle applies to is joined; the bundle's device class
  (workstations by default) limits which devices get it.
- **Lab items:** a workgroup device joins (with and without `ou`); joined to the same domain; joined to another;
  Entra-joined; no domain controller reachable; a wrong password (one attempt per device, then the server stops
  answering); the reuse check with a least-privilege join account; reuse refused by a current domain controller;
  rename and join with one restart; each restart mode; the JIT module on a newly joined device.

### 16.20 Type `device_name` (machine)

```json
{ "pattern": "{client}-{serial:6}", "client_code": "ACME", "restart": { "mode": "at_time", "time": "02:00" } }
```

- `pattern`: 1 to 64 characters of literal text (letters, digits, `-`) and tokens:

  | Token | Becomes |
  |---|---|
  | `{serial}`, `{serial:N}` | The device's BIOS serial number (`Win32_BIOS.SerialNumber`); with `:N` (1 to 15) its last `N` characters |
  | `{client}` | `client_code`: the client's short code |
  | `{type}`, `{type:N}` | The device's type as its page shows it: `LAPTOP`, `DESKTOP`, `TABLET`, `SERVER`, or `VM`; with `:N` (1 to 7) the word's first `N` letters. The server puts it into `pattern` before it sends the policy, so the agent never sees this token, and every agent that sets names takes it |
  | `{asset}` | The SMBIOS asset tag (`Win32_SystemEnclosure.SMBIOSAssetTag`) |
  | `{random4}` | Four random characters (`A` to `Z`, `2` to `9`), chosen once per revision |

  Each token's text is made uppercase and keeps only letters, digits, and `-`. A serial or asset tag that is empty
  after that, or a known placeholder (`0`, `NONE`, `DEFAULT STRING`, `TO BE FILLED BY O.E.M.`, `NOT SPECIFIED`,
  `NO ASSET TAG`, `SYSTEM SERIAL NUMBER`, `CHASSIS SERIAL NUMBER`, or one character repeated), is `failed` (`this
  device has no usable serial number`; `... no asset tag`). Tokens are case-insensitive; an unknown one is refused.
- A pattern with `{type}` is not sent before the device's type is known: its first inventory (`chassis`), or a technician's
  choice. The part shows as waiting until then. The type is the one of the moment the name is worked out; a later change of
  type renames the device with the next revision.
- `client_code`: never written by the technician. The server adds it when it builds the policy (as it fills in
  `file` for `wallpaper`, 16.11) from the device's client: the client's **abbreviation** (`clients.abbreviation`),
  made uppercase, letters, digits, and `-` only. A client without one gets no `client_code`, and a pattern with
  `{client}` is then `failed` (`this device's client has no abbreviation; set one on the client`). The agent alone
  fills in the other tokens, from the device itself.
- **The name.** The pattern with its tokens filled in, uppercase: 1 to 15 characters (the NetBIOS limit), letters,
  digits, and `-`, not only digits, not starting or ending with `-`. When it is longer than 15 characters and the
  pattern has `{serial}` without `:N`, the serial is cut from the left (its last characters kept) until the name
  fits; otherwise it is `failed` (`the name ACME-LONGSERIAL01 is longer than 15 characters`). The name is worked out
  once per revision and kept in the ledger, so `{random4}` and a later change of serial never rename the device
  again. A name that could not be worked out is tried again at every check (agent 0.1.45 and later): an abbreviation
  set on the client afterwards is enough, without a new revision.
- **Goal state** (16.5): set once per revision. A device that already has the name is `applied` with no change. A
  name changed back by someone later is left alone until the next revision.
- **Applies,** off a domain (workgroup, or Entra-joined): `SetComputerNameExW(ComputerNamePhysicalDnsHostname,
  name)`, which sets the NetBIOS name too. Windows takes it at the next restart: `waiting_restart` until the active
  name (`GetComputerNameExW(ComputerNamePhysicalDnsHostname)`) is the new one, and the restart follows `restart`.
- **On a domain-joined device** a rename must also rename the computer account in the domain, which takes domain
  rights; a local rename alone would break the device's trust with the domain. Decision: the agent renames a
  domain-joined device only when the **same bundle** (`configuration_id`) has a `domain_join` part (16.19) whose
  `domain` is the domain the device is joined to. It then calls `NetRenameMachineInDomain(NULL, name, username,
  password, NETSETUP_ACCT_CREATE)` with that part's `username` and its `password`, asked for with that part's
  `item_id` and `secret_version` (16.33) and dropped right after the call; its backoff and refused-credential
  rules apply here too (the key `device:name` carries `reason: "credentials_refused"` with that part's
  `secret_version`), and a new `secret_version` of that part ends the backoff at once. Without such a part: `not_applicable` (`this device is joined to corp.example; renaming it
  needs a domain join part for corp.example in this bundle`). Why: the join account already exists for this
  purpose, has been chosen by the technician for these devices, and created their accounts (so it may rename them),
  while a second credential just for renaming would be one more secret on every device.
- **With a domain join in the same pass** (a workgroup device whose bundle has both): the name is set first, and
  the join uses it (16.19), so one restart serves both.
- **Not applicable:** a domain controller (`a domain controller is never renamed here`).
- **Undo:** none (goal state).
- Conflict key: `device:name`.
- **Lab items:** a workgroup device renamed; an Entra-joined device renamed (and how long the new name takes to show
  in Entra ID); a domain device renamed with the join account, for an account it created and one it did not;
  rename and join with one restart; placeholder serials on common virtual machines.

### 16.21 Type `admin_password`: local administrator password rotation (machine)

```json
{ "account": "named", "name": "itkj-admin", "take_over_existing": false, "every_days": 30, "length": 24 }
```

- `account`: `builtin` (the built-in Administrator, found by RID 500, whatever its name) or `named` (a local
  account by `name`, which the agent creates if it is missing).
- `name` (`named` only): as `local_accounts.rename_to` (16.12): 1 to 20 characters, none of `"/\[]:;|=,+*?<>@` or
  control characters, not only dots and spaces, not `Administrator` or `Guest`; and not starting with `itkjjit_`
  (the JIT module's temporary accounts), case ignored.
- `take_over_existing` (`named` only, default `false`): whether an existing local account of that name that the
  agent did not create may be managed.
- `every_days`: 1 to 365 (default 30). `length`: 16 to 64 (default 24).
- **The password.** Generated by the agent from the operating system's random source (through the agent's
  cryptography library, the same one that checks signatures, with rejection sampling so every character is equally likely), from `ABCDEFGHJKLMNPQRSTUVWXYZ`,
  `abcdefghijkmnopqrstuvwxyz`, `23456789`, and `!#%+-=?@_` (no look-alike characters), with at least one of each
  group and never containing the account's name (case ignored), so Windows' complexity rule always accepts it. It
  is held only in memory, in a zeroizing buffer, and never in the ledger, the outbox, logs, events, or the report;
  the `admin_password_escrow` frame's JSON text, and each queued copy of the message, are wiped once sent or
  dropped (the WebSocket and TLS libraries' own write buffers are not).
- **Escrow first, then set.** A rotation goes:
  1. The agent writes to the ledger that rotation `<uuid>` begins (phase `escrowing`), with no password.
  2. It sends `admin_password_escrow` (16.35) over the live connection and repeats it every 20 seconds until the
     server answers, for up to 2 minutes. Only while connected: a rotation that is due while the device is offline
     waits for the connection.
  3. `admin_password_escrow_ack` with `stored: true` (the server sealed it, committed it, read it back, and opened
     it again, as for BitLocker, section 2.2): the ledger moves to phase `escrowed`. No answer, or `stored: false`:
     the rotation is dropped, nothing on the device changed, and it is tried again after 15 minutes, doubling up to
     6 hours (`failed`, `detail` saying why and when).
  4. The agent sets the password (`NetUserSetInfo` level 1003) and drops it from memory. A new account is first
     recorded in the ledger as being created (phase `creating`), then created with `NetUserAdd` level 1 with the
     password: once the account exists it has the escrowed password and is the agent's (`set`), even when a later
     step fails, such as adding it to Administrators (that is retried at the next pass, the part `failed` meanwhile).
  5. The ledger records the result (phase `set`, `set` or `not_set` with Windows' error), and the agent sends
     `admin_password_set` with it, again at each pass (each connection starts one) until `admin_password_set_ack`
     comes. Then the rotation is done; the ledger keeps when it was set. A `not_set` is tried again after the
     backoff of step 3, not at every pass.
- **What the server keeps.** Each escrowed password is `pending` until its `admin_password_set` arrives. `set` makes
  it `current` and every older one of the part `replaced`; `not_set` discards it; `unknown` (below) keeps it next
  to `current`, both shown to the technician as "one of these works", until a later rotation is `set`. Replaced
  passwords are kept for 30 days (a device restored from an older image or snapshot has an older password), then
  deleted. So the server always holds the password that works: the device's password changes only in step 4, after
  the server has stored the new one, and the server drops the old one only after the device confirmed the change.
- **Crash safety.** At start, a rotation the ledger shows unfinished is settled: phase `escrowing` (the password was
  never set, and is gone) is sent as `not_set`; phase `escrowed` (the agent cannot tell whether step 4 ran) as
  `unknown`, followed by a new rotation at once, whose `set` settles which password works; phase `creating` as `set`
  when the account exists (it was created with the escrowed password) and `not_set` when it does not; phase `set`
  is sent again as recorded. A result the ledger could not save is still kept in memory and sent again until
  acknowledged.
- **When it rotates:** at the first pass of the part (a new account, or one not yet rotated by this part); when
  `every_days` have passed since the last rotation; when the account or `name` changes in a new revision; when the
  hourly check finds the password was changed by someone else (`usri1_password_age` from `NetUserGetInfo` is
  shorter than the time since the agent set it, with 2 minutes' slack), counted as a drift correction; and when the
  server sends `admin_password_rotate` (16.35), at most once per 5 minutes per part. An agent that brings its ledger along
  to a new device record rotates when the server asks, since only the record it had before has the password. Other changes
  (`every_days`, `length`) take effect at the next rotation.
- **The named account.** Created with `NetUserAdd` level 1 (`UF_SCRIPT | UF_DONT_EXPIRE_PASSWD | UF_NORMAL_ACCOUNT`,
  comment `Managed by IT-Kajigger`; created only once its password is escrowed, step 4), then added to
  Administrators (`S-1-5-32-544`) as a separate step. Enforced hourly: it exists (a deleted account is created again, with a new
  rotation), is enabled, and is a member of Administrators. An existing account of that name that the agent did
  not create: `failed` (`an account named itkj-admin already exists; this part does not take over existing
  accounts`) unless `take_over_existing`, and `failed` whatever that says when it is the built-in Administrator or
  Guest (`use account: builtin`), a JIT account, or linked to a Microsoft account (its password is the Microsoft
  account's).
- **The built-in Administrator:** its password is rotated; whether it is enabled or renamed belongs to
  `local_accounts` (16.12) and is never changed here.
- **Not applicable:** a domain controller (no local accounts); Windows' own local administrator password management
  managing the same account (a `BackupDirectory` value other than 0 under one of its policy keys listed in 16.18,
  for the account named by `AdministratorAccountName` there, or the built-in Administrator when that is absent; or
  the older add-on's `AdmPwdEnabled` 1): `Windows' own local administrator password management handles this
  account here`.
- **Removal:** decision: the account is left as it is, with its last escrowed password, and no longer rotated; a
  named account the agent created stays, in Administrators. A rotation in flight is finished first (the part is
  `removing` until then). The server keeps the last password, marked "no longer rotated", until a technician
  deletes it. Why: one more rotation at removal would need the server to receive yet another password at the moment
  management ends, for no gain; deleting the account could lock out whoever relies on it.
- **Report:** the item carries `rotation` (16.34): the account and when it was last rotated and is next due.
  Each finished rotation is an `info` event `rotated` (16.35), without the password.
- Conflict keys: `accounts:administrator.password` (`builtin`) and `accounts:<name in lowercase>.password`
  (`named`). Different parts never manage the same account; `local_groups` never removes the managed account
  (16.22).
- **Lab items:** a rotation end to end (escrow, set, ack, the console shows it); a power cut between escrow and set
  (the console shows both, the next rotation settles it); offline due dates; a password changed by hand found
  within the hour; a domain password policy asking for more than `length` characters (the set fails with Windows'
  error; a local policy cannot ask for more than 14); Windows' own password management configured.

### 16.22 Type `local_groups`: local group membership (machine; `multiple`)

```json
{ "groups": [ { "group": "administrators", "add": ["CORP\\IT Admins", "S-1-12-1-1234-5678-9012-3456"],
                "remove": ["PC01\\pat"] },
              { "group": "remote_desktop_users", "add": ["CORP\\Sales"] } ] }
```

- `groups`: 1 to 20, each group once per part. `group` is one of these names, a built-in group's SID
  `S-1-5-32-<rid>`, or the name of another local group (1 to 256 characters, none of `"/\[]:;|=,+*?<>`):

  | Name | SID |
  |---|---|
  | `administrators` | `S-1-5-32-544` |
  | `users` | `S-1-5-32-545` |
  | `guests` | `S-1-5-32-546` |
  | `power_users` | `S-1-5-32-547` |
  | `backup_operators` | `S-1-5-32-551` |
  | `remote_desktop_users` | `S-1-5-32-555` |
  | `network_configuration_operators` | `S-1-5-32-556` |
  | `performance_monitor_users` | `S-1-5-32-558` |
  | `performance_log_users` | `S-1-5-32-559` |
  | `distributed_com_users` | `S-1-5-32-562` |
  | `event_log_readers` | `S-1-5-32-573` |
  | `hyper_v_administrators` | `S-1-5-32-578` |
  | `remote_management_users` | `S-1-5-32-580` |

  A group the device does not have is `not_applicable` (`no group Hyper-V Administrators on this device`).
- `add`, `remove`: 0 to 50 members each, at least one in all; a member in both is refused. A member is a SID
  (`S-1-5-21-...` local or domain, `S-1-12-1-...` Entra ID, `S-1-5-32-...` built-in, `S-1-5-4` Interactive,
  `S-1-5-11` Authenticated Users) or a name: `DOMAIN\name`, `AzureAD\user@example.com`, or `.\name` for a local
  account (the device's own name in its place). At most 256 characters each.
- **Members are resolved** to SIDs at each check (`LookupAccountNameW`). A domain name needs a reachable domain
  controller; one that cannot be resolved is that member's `failed` (`cannot find CORP\IT Admins: no domain
  controller reachable`), tried again hourly. Entra ID members are best given by SID (Windows resolves Entra names
  only in some cases: lab item).
- **Add:** `NetLocalGroupAddMembers` level 0. A member that was there already is recorded as such and never
  removed by undo. Enforced: a member removed later is added again (drift).
- **Remove:** `NetLocalGroupDelMembers` level 0. Enforced: a member added again later is removed again. Never
  removed, whatever the part says (that member's `failed`, with the reason):
  - the built-in Administrator (RID 500), from any group;
  - the JIT module's temporary accounts;
  - the account an `admin_password` part (16.21) manages on this device;
  - Interactive (`S-1-5-4`) and Authenticated Users (`S-1-5-11`) from Users (sign-in depends on them);
  - from Administrators, a member whose removal would leave no enabled local administrator and no domain or Entra
    ID member (the guard of 16.12; JIT accounts do not count).
- **Two parts, one member.** The server's conflict keys compare members as written; the agent compares resolved
  SIDs. When two parts disagree about one member of one group (one adds, the other removes), the stronger (first in
  `items`) holds and the weaker one's member is `failed` (`part 71 adds CORP\pat to this group`).
- **No exact mode** in stage 3 (decision): a part never removes members it does not name. Why: "these and nobody
  else" cannot be guarded from a list (an Entra role's SID that appears only at its first sign-in, a domain group
  nested in, the device owner) and one wrong list locks everyone out of every device it reaches; named removals,
  which are enforced, cover the common need. A later stage could offer it with the group's current members, from
  inventory, to choose from.
- **Undo** removes only the members the agent added, and only through the same guards as a removal (the built-in
  Administrator, JIT accounts, an `admin_password` part's account, `INTERACTIVE` and `Authenticated Users` in
  Users, the last enabled local administrator): a member a guard holds stays, and the key stays `removing`
  (`left in the group: removing it would leave no enabled local administrator`) until the guard no longer holds.
  Members it removed are **not** added back (an exception to
  D3, decided here): putting administrator rights back on removal would grant access no technician approved at that
  moment. The `removed` event names them, so a technician can add them back with intent.
- **Not applicable:** a domain controller (it has no local groups).
- **Typed:** this type never writes registry values; the Remote Desktop type (16.30) leaves who may connect to the
  Remote Desktop Users group here.
- Conflict keys: `group:<group SID>:<member as written>`, lowercase (`group:s-1-5-32-544:corp\it admins`).
- **Lab items:** domain and Entra ID members by name and SID; an unreachable domain controller; the lockout guard
  with only a domain member left; removing a member who is signed in.

### 16.23 Type `mapped_drives` (user; `multiple`)

```json
{ "skip_admins": false,
  "drives": [ { "letter": "S", "path": "\\\\files01.corp.example\\shared", "label": "Shared", "mode": "enforce" },
              { "letter": "H", "path": "\\\\files01\\home$\\%USERNAME%", "replace_user_mapping": true } ] }
```

- `drives`: 1 to 20. `letter`: `D` to `Z`, unique in the part (case ignored). `path`: a UNC path
  `\\server\share[\folder...]`, at most 260 characters; `server` a host name (letters, digits, `-`, `.`) or an IPv4
  address; `share` and folders 1 to 80 characters, none of `\/:*?"<>|`, not `.` or `..`; no `@` (WebDAV is not
  offered); `%USERNAME%` may appear in the folders and is expanded by Windows when it connects. `label` (optional):
  1 to 32 characters, no control characters. `replace_user_mapping` (default `false`): see below. `mode`: `once`
  or `enforce` (default `once`), as 16.5. No credentials: Windows connects as the signed-in user.
- **Mechanism** (decision: both, for the reason given): the service writes the drive as a remembered connection in
  the user's hive, which Windows restores at each sign-in by itself; and, for a user signed in now, it asks the
  user's tray to connect it at once. The registry alone would wait for the next sign-in; the tray alone would not
  survive a sign-in without the tray.
  - The key `HKU\<SID>\Network\<letter>` (the type owns it whole while it sets the drive): `RemotePath` (`REG_SZ`,
    the path), `UserName` (`REG_SZ`, empty), `ProviderName` (`REG_SZ`, `Microsoft Windows Network`), `ProviderType`
    (`REG_DWORD` `0x20000`), `ConnectionType` (`REG_DWORD` 1), `DeferFlags` (`REG_DWORD` 4).
  - The label: `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\<path with \ as #>`
    value `_LabelFromReg` (`REG_SZ`).
  - A signed-in user whose tray lists the feature `drives` gets `drives_changed` (16.35); the tray reads each
    letter's `RemotePath` from its own `HKCU\Network\<letter>` (never a path from the link), connects it with
    `WNetAddConnection2W` (disk, no profile update, no credentials), and answers per letter. A letter in use by a
    disk or another connection is that user's `failed` (`S: is in use on this device`).
- **A drive the user mapped themselves.** When `Network\<letter>` holds another path and the agent did not write
  it, the drive is left alone for that user (`not_applicable`, `S: is mapped to \\nas\old by the user; left as is`)
  unless `replace_user_mapping`, which records it as the prior (16.32) and replaces it.
- **Users** as 16.5: loaded hives at once, others at their next sign-in, `once` drives also into the default
  profile, JIT accounts left out, `skip_admins`.
- **Undo:** the `Network\<letter>` key is deleted (or the user's earlier mapping put back) while it still holds the
  agent's path, and the label value goes back; a signed-in user's tray is sent `drives_changed` with the letter in
  `disconnect` (with the path, which it compares and never connects to), and disconnects it if it is still
  connected to that path (not forced: a drive with open files stays until sign-out).
- Conflict key: `drive:<letter in lowercase>`.
- Typed places (user): the keys `Network\<letter>` (one letter) and their values, and the `_LabelFromReg` values of
  `MountPoints2\##<server>#<share>` keys (the type may delete those keys when they are empty).
- **Lab items:** Windows restores a written `Network` key at sign-in without the tray; `DeferFlags`; the label path
  form; a file server that is unreachable at sign-in; `%USERNAME%` in the registry form.

### 16.24 Type `printers` (machine; `multiple`)

```json
{ "shared": [ { "path": "\\\\print01.corp.example\\Accounting" } ],
  "tcpip": [ { "name": "Front desk", "address": "10.0.5.20", "protocol": "raw", "port": 9100, "driver": "pcl6",
               "location": "Reception" },
             { "name": "Lab", "address": "lab-printer.corp.example", "protocol": "ipp", "tls": true } ],
  "default_printer": { "printer": "Front desk", "skip_admins": false } }
```

- `shared`: 0 to 20 shared printers on a print server. `path`: `\\server\printer`, `server` as in 16.23, `printer`
  1 to 80 characters, none of `\,!`, at most 260 in all; unique (case ignored).
- `tcpip`: 0 to 20 network printers the device prints to directly. `name`: the printer's name on the device, 1 to
  100 characters, none of `\,!*?[]` and no control characters (the printer cmdlets read `*?[]` as wildcards),
  unique (case ignored). `address`: a host name or IPv4
  address. `protocol`: `raw` (port default 9100), `lpr` (port default 515; `queue` required, 1 to 32 letters,
  digits, `_`, `-`), or `ipp` (port default 631, 443 with `tls`; `queue` default `ipp/print`; `tls` default
  `false`). `port`: 1 to 65,535. `driver` (`raw` and `lpr` only, default `pcl6`): `pcl6` (Windows' `Microsoft PCL6
  Class Driver`) or `postscript` (`Microsoft PS Class Driver`); `ipp` printers use Windows' IPP class driver.
  `location`, `comment` (optional): at most 256 characters, no control characters. Only Windows' own class drivers
  are offered in stage 3: driver packages from the file library are left for later.
- At least one of `shared` and `tcpip`.
- `default_printer` (optional): `printer` names one of this part's printers (a `tcpip` `name` or a `shared`
  `path`); `skip_admins` as 16.5. Best effort, below.
- **Shared printers** are added for every user of the device with `AddPerMachineConnectionW(NULL, path, NULL,
  NULL)`; Windows adds the connection to each user at their next sign-in. The driver comes from the print server,
  and Windows' Point and Print restrictions keep users who are not administrators from installing it. So the agent
  installs it first as SYSTEM: it connects to the printer in its own context (`AddPrinterConnection2W`), which
  installs the server's driver, and removes that connection again; the driver stays. That works where the print
  server lets the device's computer account in (a domain device); where it fails, the printer is still added, with
  the warning `the driver for \\print01\Accounting could not be installed in advance; users who are not
  administrators may be asked for an administrator's sign-in when it is first used` (lab item).
- **TCP/IP printers** are added through the agent's embedded PowerShell (the `ps.rs` pattern: a fixed script, the
  part's values in environment variables, never on a command line): `Add-PrinterDriver` for the class driver (from
  Windows' driver store), `Add-PrinterPort -Name ITKJ_<address>_<port>` (`-PrinterHostAddress -PortNumber` for
  `raw`, `-LprHostAddress -LprQueueName` for `lpr`), and `Add-Printer -Name -DriverName -PortName -Location
  -Comment`; an `ipp` printer with `Add-Printer -IppURL ipp[s]://<address>:<port>/<queue>` where Windows supports
  it, else `not_applicable` (`this Windows cannot add IPP printers by address`; lab item: which builds). A printer
  of that name that the agent did not add is taken as is when its port has the same address and port (recorded as
  existing, never removed), and from then on kept to the part's driver, location, and comment on its own port;
  otherwise `failed` (`a printer named Front desk already exists here`). The scripts never pass a name to a
  cmdlet's `-Name` (which takes wildcards): they pick printers and ports from the full list by exact name and pass
  the objects on.
- **Default printer** (best effort; never makes the part `failed`): once per user and revision, when the user is
  signed in, the printer is in their list, and their tray lists the feature `default_printer`, the service sends
  `set_default_printer` (16.35) and the tray calls `SetDefaultPrinterW` for its own user; the service also writes
  `HKU\<SID>\Software\Microsoft\Windows NT\CurrentVersion\Windows\LegacyDefaultPrinterMode` 1 (once), so Windows
  does not move the default to the last printer used. Each user is listed in `users` (`applied`, or
  `waiting_sign_in` until it could be done); a failure is a warning naming the user.
- **Checks** (hourly): the per-machine connections (`EnumPerMachineConnectionsW`), and the agent's printers and
  ports (`Get-Printer`, `Get-PrinterPort`); one deleted is added again and a changed port address corrected (drift).
- **Not applicable:** the Print Spooler service not running (`the Print Spooler service is not running`).
- **Undo:** per-machine connections the agent added are deleted (`DeletePerMachineConnectionW`; users lose them at
  their next sign-in); TCP/IP printers it added are removed, then their `ITKJ_` port when nothing else uses it;
  drivers stay. `LegacyDefaultPrinterMode` goes back per 16.32; the default printer itself is not changed back.
- Conflict keys: `printer:<path in lowercase>` (shared), `printer:<name in lowercase>` (TCP/IP), and
  `printer:default`.
- Typed places: the per-machine connection keys (16.18) and, per user, `LegacyDefaultPrinterMode`.
- **Lab items:** a shared printer reaches a new and an existing user; driver installation as SYSTEM on a domain and
  a workgroup device with Windows' default Point and Print restrictions; raw, LPR, and IPP printers with each class
  driver; the default printer on Windows 10 and 11.

### 16.25 Type `certificates` (machine; `multiple`)

```json
{ "certificates": [ { "store": "root", "name": "Acme Root CA 2026", "data": "-----BEGIN CERTIFICATE-----\nMIID...\n-----END CERTIFICATE-----" },
                    { "store": "ca", "data": "MIIE...base64 DER..." } ] }
```

- `certificates`: 1 to 20. `store`: `root` (Trusted Root Certification Authorities), `ca` (Intermediate
  Certification Authorities), or `trusted_publisher` (Trusted Publishers), all in the machine's stores
  (`LocalMachine`). `data`: one certificate, as PEM (one `CERTIFICATE` block) or the base64 of its DER, at most
  16 KiB (16,384 characters). `name` (optional): 1 to 100 characters, no control characters, set as the friendly
  name of a certificate the agent adds. No private keys: a PFX or a `PRIVATE KEY` block is refused.
- **Checked** by the server when saved and by the agent before adding (`failed` on that certificate's key, naming
  the rule): it parses as an X.509 certificate (the agent reads the DER itself, before any Windows call); it has not expired (one not yet
  valid is a warning); its key is RSA of at least 2,048 bits or EC of at least 256; in `root` it is self-signed
  (issuer equals subject, and its signature verifies with its own key: RSA PKCS #1 with SHA-256, -384, or -512, or
  ECDSA P-256 or P-384 with SHA-256 or -384; other algorithms are `failed`) and, if
  it has basic constraints, they say CA; in `ca` it is a CA (basic constraints present and CA) and not self-signed
  (`a self-signed certificate belongs in root`); in `trusted_publisher` it is not a CA. A thumbprint appears once
  per part.
- **Applies:** `CertOpenStore(CERT_STORE_PROV_SYSTEM_W, ..., CERT_SYSTEM_STORE_LOCAL_MACHINE, "Root" | "CA" |
  "TrustedPublisher")` and `CertAddEncodedCertificateToStore` with `CERT_STORE_ADD_NEW`. A certificate already in
  the store (`CRYPT_E_EXISTS`, including one Group Policy placed there) is recorded as existing and never removed.
- **Checks** (hourly): each certificate is found by its SHA-1 thumbprint (`CertFindCertificateInStore`,
  `CERT_FIND_SHA1_HASH`); one deleted is added again (drift). One that expired while applied stays, with the warning
  `Acme Root CA 2026 expired on 2027-01-31`.
- **Undo** deletes, by thumbprint, only certificates the agent added (`CertDeleteCertificateFromStore`), and only
  when no other part still wants that certificate in that store (the ledger is per place, 16.32).
- **The UI warns** before a `root` certificate is saved: every device the bundle reaches will trust whatever that
  root signs, including certificates for any web site, so whoever holds its key can read those devices' encrypted
  traffic. The technician confirms; the bundle's history records who did.
- Conflict keys: `cert:<store>:<SHA-1 thumbprint, lowercase hex>`.
- **Lab items:** each store; a certificate Group Policy also places; undo with two parts holding the same root;
  Wi-Fi (16.26) trusting a root added in the same pass.

### 16.26 Type `wifi`: enterprise security (machine; `multiple`)

Stage 3 extends `wifi` (16.2) with two `security` values and an `eap` object; everything else in 16.2 stays.

```json
{ "ssid": "Acme-Corp", "security": "wpa2_enterprise", "auto_connect": true, "hidden": false,
  "eap": { "method": "peap_mschapv2", "authentication": "user", "credentials": "windows_sign_in",
           "server_names": ["nps01.corp.example"], "trusted_root_thumbprints": ["a1b2c3...40 hex"] } }
```

- `security`: adds `wpa2_enterprise` (profile `WPA2` / `AES`) and `wpa3_enterprise` (`WPA3ENT` / `AES`, Windows 11
  only; on Windows 10 `not_applicable`, `WPA3-Enterprise needs Windows 11`). `eap` is required with these and
  refused with the others. Enterprise networks have no secret and no `secret_version`.
- `eap.method`: `peap_mschapv2` only.
- `eap.authentication`: `user` (default), `machine`, or `machine_or_user` (profile `authMode` `user`, `machine`,
  `machineOrUser`). Machine authentication with PEAP-MSCHAPv2 uses the computer's domain account: on a device not
  joined to a domain, `machine` is `not_applicable` (`machine authentication needs a domain-joined device`) and
  `machine_or_user` works as `user`.
- `eap.credentials` (user authentication): `windows_sign_in` (default; the user's own sign-in, `UseWinLogonCredentials`)
  or `prompt` (Windows asks at the first connection and keeps them).
- `eap.server_names`: 1 to 10 host names (letters, digits, `-`, `.`; each at most 253), joined with `;` into
  `ServerNames`: the RADIUS server's certificate must name one of them.
- `eap.trusted_root_thumbprints`: 1 to 10 SHA-1 thumbprints (40 hex digits) of the roots the RADIUS server's
  certificate must chain to (`TrustedRootCA`). Each must be in the machine's Root store when the part applies (after
  the pass's `certificates`, 16.18): else `failed` (`the trusted root a1b2... is not on this device; add it with a
  certificates part`). The server asks that each is a `root` in a `certificates` part of the same bundle, unless
  the technician marks it as already on the devices.
- `DisableUserPromptForServerValidation` is always set: users are never asked whether to trust an unknown server,
  which is what keeps an impostor access point from collecting their passwords.
- The agent builds the profile XML (`MSM` with `OneX`, EAP type 25 with inner type 26) as in 16.2, sets it with
  `WlanSetProfile`, and checks it hourly by comparing the fields it set in the profile Windows returns.
- **EAP-TLS is left out** (decision): it needs a client certificate with its private key for each device or user,
  issued and renewed by a certificate authority. IT-Kajigger has no certificate enrollment, and `certificates` parts
  carry public certificates only. It can come with enrollment. TTLS and TEAP are not offered either.
- Conflict key: `wifi:<ssid in lowercase>`, as 16.2 (personal and enterprise parts for one SSID conflict).
- **Lab items:** PEAP-MSCHAPv2 with Windows sign-in on a domain device and on an Entra-joined device; machine and
  machine-or-user authentication; `prompt`; a wrong server name refused without a prompt; WPA3-Enterprise and the
  builds that support it.

### 16.27 Type `firewall_rules` (machine; `multiple`)

```json
{ "rules": [ { "name": "Line-of-business app", "direction": "in", "action": "allow", "protocol": "tcp",
               "local_ports": ["8443", "9000-9010"], "remote_addresses": ["local_subnet", "10.20.0.0/16"],
               "program": "%ProgramFiles%\\Acme\\server.exe", "profiles": ["domain", "private"], "enabled": true },
             { "name": "No SMB out to the internet", "direction": "out", "action": "block", "protocol": "tcp",
               "remote_ports": ["445"], "remote_addresses": ["internet"] } ] }
```

- `rules`: 1 to 100. `name`: 1 to 80 characters, no control characters, unique in the part (case ignored); shown
  as the rule's display name.
- `direction`: `in` or `out`. `action`: `allow` or `block`. `protocol`: `any` (default), `tcp`, `udp`, `icmpv4`,
  `icmpv6`, or a protocol number 0 to 255. `local_ports`, `remote_ports` (`tcp` and `udp` only): 0 to 20 entries,
  each a port (1 to 65,535) or a range `a-b`; empty means any. `remote_addresses`: 0 to 50 entries, each an IPv4 or
  IPv6 address, a CIDR range, an `a-b` range, or one of `local_subnet`, `dns`, `dhcp`, `default_gateway`,
  `intranet`, `internet`; empty means any. `program` (optional): a full path (`C:\...`) or one starting with
  `%ProgramFiles%`, `%ProgramFiles(x86)%`, `%ProgramData%`, `%SystemRoot%`, or `%SystemDrive%`; at most 260
  characters, no `..` and no UNC path. `profiles`: a non-empty subset of `domain`, `private`, `public` (default
  all). `enabled` (default `true`).
- **Where they go:** each rule in the local store, in the rule group `ITKJ Configurations`, with the unique name
  `ITKJCfg-<part id>-<first 16 hex digits of the SHA-256 of the rule's name in lowercase>` and the description
  `IT-Kajigger configuration part <part id>`. The agent changes and deletes only rules with that prefix in that
  group, and never touches the group `ITKJ Lockdown` (4.1) or any rule outside its own.
- **Mechanism** (decision: the embedded PowerShell of the `ps.rs` pattern, not the firewall COM interface): one
  fixed script per pass reads the group (`Get-NetFirewallRule -Group` with its port, address, and application
  filters), then creates, changes, or removes rules to match (`New-`, `Set-`, `Remove-NetFirewallRule`), with every
  rule's values in an environment variable as JSON. Why: lockdown already uses this module, so its behavior on each
  Windows build is known and tested; the COM interface would add a new interop layer for no gain; one script per
  pass pays PowerShell's start-up once.
- **The agent's own connection.** An outbound `block` rule is refused (`failed`: `this rule would block the agent's
  connection to the server`) when it could match one of the agent's connections: TCP to the server, and while
  remote control is on (section 9) TCP to ITKJ Remote's rendezvous and relay servers and UDP to its rendezvous
  server. It could when its protocol is `any`, or `tcp` / `6` (`udp` / `17` for the UDP one); its remote ports are
  empty or include that port; its remote addresses are empty, `internet`, or include an address the name resolves
  to; and its program is empty or the agent's own executable. While the server's address cannot be resolved, every
  outbound TCP `block` rule without another program is refused.
- **DHCP.** An enabled outbound `block` rule that could keep the device from getting or renewing its network address is
  refused too, by the server when the configuration is saved and by the agent (`failed`: `this rule would block DHCP, so
  the device would lose its network address when it runs out; ...`). It does no harm until the address runs out, so
  neither check below would find it in time. It could when all of these hold:
  - its protocol is `any`, `udp`, or 17;
  - its ports cover a DHCP request: local port 68 to remote port 67, or for IPv6 local port 546 to remote port 547 (empty
    ports cover both);
  - its remote addresses are empty, or hold `dhcp`, `local_subnet`, `intranet`, or the address Windows asks when nobody
    renews its address (255.255.255.255, or for IPv6 ff02::1:2). A rule for other addresses, for example `internet`, is
    not refused;
  - its program is empty or `svchost.exe`, where Windows runs its DHCP client.

  A rule for all UDP but DNS and DHCP names the remote ports `1-52`, `54-66`, `68-546`, and `548-65535`. A refused rule
  that is on a device already is deleted at the next pass. The server, the agent, and the form read the same test
  cases (`server/internal/rmm/testdata/dhcp_rules.json`).
- **Checked after adding.** Outbound `block` rules are added only when the agent reaches the server first, with a
  fresh connection (a new name lookup, a new TCP and TLS handshake, and an HTTP request, not the live connection,
  which can look up for 90 seconds after packets stop), tried for up to 30 seconds. Before each try the agent makes
  Windows forget the names it looked up (`ipconfig /flushdns`; not when the server is given by its IP address, and
  not while the device is isolated, since lockdown can block name lookups), so a rule that blocks name lookups shows in
  the check and not hours later. An isolated device tries the addresses its lockdown knows for the server first, then the
  name, as for its connection (4.1). While the server is not reached, the rules are
  `waiting_network` (`added once the agent reaches the server`). Before adding them, the agent records them in the
  ledger as unverified. Afterwards it tries fresh connections for up to 120 seconds; the first that works clears the
  record. If none does, it deletes those rules again and reports them `failed` (`removed again: the agent could not
  reach the server after adding them`). A pass that finds rules still unverified (the agent stopped during the check)
  deletes them the same way (`removed again: the agent stopped before it could check its connection after adding
  them`). Either way the ledger keeps it, and the rules are not added again until their part changes (a new revision).
  A rule that cannot be deleted again keeps its ledger record, stays unverified, and is `failed` (`..., but it could
  not be removed: <error>`); the next pass tries again.
- **Watched afterwards.** A rule can also cut the agent off later (for example on another network, where the server or
  the name servers have other addresses).
  So the agent looks every 5 minutes whether it is connected. After 6 looks in a row without a connection (30 minutes;
  the count is in the ledger and survives restarts) it tries to reach the server as above, for up to 60 seconds. When
  it cannot, it tests the outbound `block` rules that could be the reason:
  1. It turns them off and tries again. Still not reached: they are not the reason and go back on.
  2. Reached: they go on again part by part, with a try after each. The rules of a part that cuts the connection go
     off once more, on, and off again. Only when the server is reached each time without them and never with them,
     they stay off. The next pass deletes them and reports them `failed` (`removed again: the agent could not reach
     the server while this part's outbound block rules were on`). They are not added again until their part changes.
  - **Which rules:** `any` protocol, `icmpv6`, `tcp` with the server's port or 53, and `udp` with 53 (no
    port counts as every port), for every program, the agent's, `svchost.exe`, or `System`. Every other rule stays on,
    and so do rules of other groups. The addresses of a rule do not count, because the server's and the name servers'
    can change.
  - **How often:** after a test the next one waits for twice as many looks without a connection (12, 24, up to 288, a
    day), whatever the test found. A connection in between does not end that wait; each 288 looks with a connection
    halve it. It starts at 6 again when these rules change.
  - **Rules never stay off:** a rule that does not go on again is tried at every look, with or without a connection.
    When the agent stops during a test, turning the rules on again is the first thing it does at the next start, and
    the wait for the next test holds. A rule that does not exist or cannot be changed is left out, and the test goes
    on with the others.
  - **Reported** as a `configuration` event with `action: "firewall_test"` (16.35), sent once the agent is connected.
    In safe mode nothing is tested or changed.
- **Lockdown.** Windows applies block rules before allow rules, so while a device is isolated the lockdown's block
  rules win over any `allow` rule here; these rules stay in place during isolation, and lockdown never changes them.
  The watch above works during isolation too: turning a `block` rule off opens nothing that lockdown closes.
- **Group Policy:** when Group Policy makes a profile ignore local rules (`AllowLocalPolicyMerge` 0), the part is
  `applied` with the warning `Group Policy makes the firewall ignore local rules on the Domain profile; these rules
  do not apply there`.
- **Checks** (hourly): the same script; a rule changed, disabled, or deleted is set again (drift).
- **Not applicable:** never. Windows Firewall not running is `failed` (`Windows Firewall is not running`).
- **Undo:** the part's rules are deleted, by their names in the ledger.
- Conflict keys: `firewall:<part id>:<rule name in lowercase>`. Rules from different parts never conflict (they add
  up), so these keys are never skipped.
- **Lab items:** 100 rules in one pass (time taken); each address keyword; the agent-connection refusal, the
  DHCP refusal, and the rollback after 120 seconds, with a rule that blocks UDP port 53; the test after 30
  minutes without the server; `AllowLocalPolicyMerge` from Group Policy; rules during and after isolation.

### 16.28 Type `vpn`: VPN connections (machine; `multiple`)

```json
{ "name": "Acme VPN", "server": "vpn.acme.example", "tunnel": "ikev2", "authentication": "eap_mschapv2",
  "split_tunneling": true, "routes": ["10.20.0.0/16", "10.30.0.0/16"], "dns_suffix": "corp.example",
  "remember_credentials": true, "replace_existing": false }
```

- `name`: 1 to 100 characters, none of `\/:*?"<>|[]` or control characters (the VPN cmdlets read `*?[]` as
  wildcards). `server`: a host name or IP address, 1 to
  255 characters. `tunnel`: `ikev2`, `sstp`, `l2tp`, or `automatic`. `authentication`, by tunnel:

  | `tunnel` | `authentication` | Secret |
  |---|---|---|
  | `ikev2` | `eap_mschapv2` (default), `machine_certificate` | none |
  | `sstp` | `mschapv2` (default), `eap_mschapv2` | none |
  | `l2tp` | `mschapv2` (default), `eap_mschapv2` | `psk`: the pre-shared key, 1 to 255 printable ASCII characters |
  | `automatic` | `mschapv2` (default), `eap_mschapv2` | none |

  PAP, CHAP, and PPTP are not offered (weak). Users enter their user name and password when they connect;
  `remember_credentials` (default `true`) lets Windows keep them. `machine_certificate` needs a certificate the
  VPN server trusts in the machine's personal store, which IT-Kajigger does not issue: without one that has client
  authentication, the part is `applied` with the warning `no machine certificate for client authentication on this
  device`.
- `split_tunneling` (default `false`); `routes`: 0 to 50 CIDR ranges, only with `split_tunneling`. `dns_suffix`
  (optional): a DNS name.
- `replace_existing` (default `false`): see below.
- **Applies** through the embedded PowerShell (the `ps.rs` pattern): `Add-VpnConnection -AllUserConnection -Name
  -ServerAddress -TunnelType -AuthenticationMethod -EncryptionLevel Required -SplitTunneling -DnsSuffix
  -RememberCredential -Force`, and `Add-VpnConnectionRoute -AllUserConnection` per route. The `psk` never passes
  through PowerShell (module logging would record a `-L2tpPsk` parameter in the event log): the agent sets it
  natively on the entry in the all-users phonebook (`%ProgramData%\Microsoft\Network\Connections\Pbk\rasphone.pbk`),
  turning on `RASEO2_UsePreSharedKey` with `RasSetEntryPropertiesW` and setting the key with `RasSetCredentialsW`
  and `RASCM_PreSharedKey`, from a buffer it wipes afterwards. Windows keeps it where only SYSTEM can read it. It is asked for (16.33) when the connection is created
  and whenever `secret_version` rises, and not otherwise: Windows does not show it, so it is not checked.
- **An existing connection** of that name that the agent did not create: `failed` (`an all-users connection named
  Acme VPN already exists here`) unless `replace_existing`, which removes it and creates the agent's own (with the
  warning `the earlier connection Acme VPN was replaced; removing this part deletes it`). Either way the agent
  removes later only connections it created.
- **Connected connections** are never changed or removed while connected (`Get-VpnConnection` shows
  `ConnectionStatus`): the part is `waiting_network` (`Acme VPN is connected; it is changed once it disconnects`)
  and tried again at the next check.
- **Checks** (hourly): `Get-VpnConnection -AllUserConnection -Name` and its routes; differences are set again
  (`Set-VpnConnection`, routes added or removed), and a deleted connection is created again (asking for the `psk`).
- **Undo:** the connection is removed (`Remove-VpnConnection -AllUserConnection -Force`) when the agent created it;
  while it is connected the part stays `removing`.
- Conflict key: `vpn:<name in lowercase>`.
- **Lab items:** each tunnel and authentication; split tunneling with routes; an L2TP connection created without
  `-L2tpPsk` and given its key natively connects; the `psk` never in process command lines or the PowerShell event
  log; a connection changed while connected; machine certificates.

### 16.29 Type `onedrive`: OneDrive folder backup and sign-in (machine)

```json
{ "tenant_id": "11111111-2222-3333-4444-555555555555",
  "folder_backup": { "folders": ["desktop", "documents", "pictures"], "notify": false, "block_opt_out": true },
  "files_on_demand": true, "silent_account_config": true }
```

- `tenant_id`: the organization's Entra ID tenant ID (a GUID), required with `folder_backup`.
- `folder_backup` (optional): `folders`, a non-empty subset of `desktop`, `documents`, `pictures`; `notify`
  (default `false`): tell users after their folders were moved; `block_opt_out` (default `false`): users cannot
  move their folders back.
- `files_on_demand`, `silent_account_config`: `true` or `false` (absent: left alone).
- **Values,** all in `HKLM\SOFTWARE\Policies\Microsoft\OneDrive`, which the OneDrive sync app reads for every user
  of the device:

  | Setting | Value |
  |---|---|
  | `folder_backup` | `KFMSilentOptIn` (`REG_SZ`) = `tenant_id`; `KFMSilentOptInDesktop`, `KFMSilentOptInDocuments`, `KFMSilentOptInPictures` (`REG_DWORD`) 1 for each folder chosen (the others are not written) |
  | `folder_backup.notify` | `KFMSilentOptInWithNotification` 1 / 0 |
  | `folder_backup.block_opt_out` | `KFMBlockOptOut` 1 / 0 |
  | `files_on_demand` | `FilesOnDemandEnabled` 1 / 0 |
  | `silent_account_config` | `SilentAccountConfig` 1 / 0 |

- Applied, checked, and undone as registry values (enforced, readback, 16.32). Undo does not move folders back out
  of OneDrive; the form says so.
- **Warnings, not failures** (the values take effect once the conditions are met): OneDrive not installed for the
  machine (`%ProgramFiles%\Microsoft OneDrive\OneDrive.exe`) or for any user profile
  (`AppData\Local\Microsoft\OneDrive\OneDrive.exe`): `OneDrive is not installed here; these settings take effect
  once it is`. `silent_account_config` on a device that is not Entra-joined (or hybrid-joined): `silent sign-in
  needs a device joined to Entra ID; users here sign in to OneDrive themselves`.
- Conflict keys: `onedrive:folder_backup`, `onedrive:files_on_demand`, `onedrive:silent_account_config`.
- Typed places: every value in the table.
- **Lab items:** silent folder backup with one and with all three folders; `block_opt_out`; silent sign-in on an
  Entra-joined device; a device where OneDrive is installed later.

### 16.30 Type `remote_desktop` (machine)

```json
{ "enabled": true, "nla_required": true, "firewall": true }
```

| Setting | Mechanism (`true` / `false`) |
|---|---|
| `enabled` | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\fDenyTSConnections` 0 / 1 |
| `nla_required` | `HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp\UserAuthentication` 1 / 0 |
| `firewall` | Windows' built-in rule group "Remote Desktop", named language-neutrally `@FirewallAPI.dll,-28752`, enabled / disabled through the embedded PowerShell (`Get-NetFirewallRule -Group`, then `Enable-` or `Disable-NetFirewallRule`); the ledger records each rule's earlier state |

- The values take effect at once (new connections); sessions open now continue. No restart.
- **The port** is never changed and not offered: `PortNumber` is never written (16.18).
- **Who may connect:** members of Administrators always; anyone else through the Remote Desktop Users group, which
  a `local_groups` part (16.22) manages. Not duplicated here.
- **Group Policy:** when `HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services` holds `fDenyTSConnections`
  or `UserAuthentication`, Windows uses that: the key is `applied` with the warning `Group Policy decides <setting>
  here`.
- **Not applicable:** Windows Home (it cannot host Remote Desktop): every key, `Windows Home cannot accept Remote
  Desktop connections`.
- **The form warns** before `enabled: false` reaches servers: a server managed through Remote Desktop alone is then
  reachable only through ITKJ Remote or the console.
- **Undo:** values back per 16.32; each firewall rule back to the state it had.
- Conflict keys: `rdp:enabled`, `rdp:nla_required`, `rdp:firewall`.
- Typed places: the two values (and `PortNumber`, never written).
- **Lab items:** each switch on Windows 10, 11, and Server; the rule group by its resource name on a non-English
  Windows; Group Policy deciding.

### 16.31 Type `office`: Office security settings (`user`, or `machine` for the update channel alone)

```json
{ "apps": ["word", "excel", "powerpoint"],
  "block_internet_macros": true, "vba_warnings": "disable_with_notification",
  "protected_view": { "internet_files": true, "attachments": true, "unsafe_locations": true },
  "update_channel": "monthly_enterprise", "skip_admins": false }
```

- Only the current version family, `16.0` (Office 2016 and later, and the subscription versions).
- `apps`: a non-empty subset of `word`, `excel`, `powerpoint`, `access`, `visio` (default the first three); the
  user settings are written for each.
- User settings, each optional, in `HKU\<SID>\Software\Policies\Microsoft\Office\16.0\<app>\Security`:

  | Setting | Value |
  |---|---|
  | `block_internet_macros` (`true` / `false`) | `blockcontentexecutionfrominternet` 1 / 0 |
  | `vba_warnings`: `disable_all`, `disable_with_notification`, `disable_except_signed` | `vbawarnings` 4, 2, 3 (`enable_all` is not offered) |
  | `protected_view`: `internet_files`, `attachments`, `unsafe_locations`, each `true` (protected view on) / `false` | `ProtectedView\DisableInternetFilesInPV`, `DisableAttachmentsInPV`, `DisableUnsafeLocationsInPV`: 0 / 1; Word, Excel, and PowerPoint only |

  All `REG_DWORD`. They are always enforced (no `mode`): users cannot write `Software\Policies`, so a change there
  is a program's or an administrator's. Users as 16.5 (JIT accounts left out, `skip_admins`); not written into the
  default profile, since new users get them at their first sign-in.
- Machine setting `update_channel` (optional): `HKLM\SOFTWARE\Policies\Microsoft\Office\16.0\Common\OfficeUpdate`
  value `UpdateBranch` (`REG_SZ`): `current` `Current`, `current_preview` `FirstReleaseCurrent`,
  `monthly_enterprise` `MonthlyEnterprise`, `semi_annual` `Deferred`, `semi_annual_preview`
  `FirstReleaseDeferred`. It applies to the subscription (Click-to-Run) installs only, at their next update check.
  Written whatever the part's scope, as `wallpaper` does for the lock screen (16.11).
- **Scope:** `user` when any user setting is set, else `machine`.
- **Office installed:** Click-to-Run (`HKLM\SOFTWARE\Microsoft\Office\ClickToRun\Configuration` value
  `VersionToReport` starting `16.`) or the Windows Installer version
  (`HKLM\SOFTWARE\Microsoft\Office\16.0\Common\InstallRoot` value `Path`, or its `WOW6432Node` twin). Neither: every key `not_applicable` (`Office 16.0 is not
  installed`). Without Click-to-Run, `update_channel` is `not_applicable` (`the update channel applies to Click-to-Run
  installs only`). Whether each app is installed is not checked: values for one that is not are harmless.
- The settings take effect the next time each app starts.
- **Undo:** values back per 16.32.
- Conflict keys: `office:<app>.block_internet_macros`, `office:<app>.vba_warnings`, `office:<app>.protected_view`,
  `office:update_channel`.
- Typed places: every value above (16.18).
- **Lab items:** each setting with a document from the internet (mark of the web) in each app; the update channel
  changing at the next update; the Windows Installer version.

### 16.32 The ledger and undo

The agent keeps a ledger in its data folder (SYSTEM and Administrators only): for each item, every registry value or
list subkey it wrote (with what was there before: absent, or the type and data) and every object it created (Wi-Fi
profiles), per user for user scope, plus the `once` writes it made.

- What was there before is kept only when it is a `REG_DWORD` or a `REG_SZ` (from stage 2, any type the `registry`
  type writes, 16.7) of at most 1 KiB (for a list subkey: at
  most 1,000 such values). Anything else (a user can put a huge value in their own hive) is recorded as
  `unrestorable`: undo then deletes the value (or empties the list subkey), and the item carries the warning `the
  earlier value of <name> could not be kept (too large, of another type, or possibly a secret); removing this
  configuration deletes it`, prefixed with the account for user scope.
- In a user's hive the agent opens each key one step at a time without following registry links, and refuses a key
  that is a link, so a user cannot point its writes at a key of the machine's.

- The ledger is kept per place (a registry value, a list subkey, a Wi-Fi profile), not per item. When a key moves
  into an item's `skip` because a stronger item now sets it, the record passes to the stronger item, which writes its
  value: nothing is undone in between, and the value from before either of them is what a later undo restores.
- **Undo** happens when no item in `items` wants a place any more: its item left `items`, or the key left the
  item's settings, or moved into its `skip` with no other item setting it. A value goes back to what it was before,
  but only while it still holds what the agent wrote (a user's own later change stays); a list subkey is restored
  the same way; a created Wi-Fi profile is deleted from every interface. User-scope undo runs in loaded hives at once
  and in other profiles at their next sign-in, and in the default profile.
- An item that is `failed` because its settings cannot be read keeps what it wrote earlier: nothing of it is undone
  until it can be read again or leaves `items`.
- An item still being undone is reported with `state: "removing"`; once done it leaves the report.
- The ledger is written before each change it records (a change cut off by a restart is undone or finished at the
  next pass, never forgotten). It is `configurations.json` in the data folder (at most 16 MiB). One that is too
  large or not a ledger is first set aside as `configurations.json.unreadable`, and then the agent starts over (it
  can no longer undo earlier changes); if it cannot be set aside, nothing runs. One that cannot be read for another
  reason (in use, say) is never replaced: no pass runs, every item is reported `failed` with `detail` saying so, and
  the agent tries to read it again a minute later.
- **After an uninstall** (section 1.1) the ledger is kept for the same device, but not what may be a secret: the random key
  and the HMACs of the Wi-Fi keys (the networks count as not confirmed, so the next pass asks the server for the password
  and sets them again), and values from before whose name or text says that they may be one, by the rules for a detail
  (16.38). These become `unrestorable`. Unfinished rotations settle as after a restart (16.21).
- Drift corrections count toward `contested` (16.34) separately for each user in user scope, so three users who each
  change their own value once do not make a key contested.

### 16.33 Secrets

Secrets are never in the policy, `policy.json`, the outbox, inventory, events, or logs. When the agent needs one it
asks over the live connection:

```json
{ "type": "config_secret_request", "id": "<uuid>", "item_id": 71, "secret_version": 2 }
```

```json
{ "type": "config_secret", "id": "<uuid>", "item_id": 71, "secret_version": 2, "values": { "password": "..." } }
{ "type": "config_secret", "id": "<uuid>", "item_id": 71, "error": "not assigned to this device" }
```

- `item_id` is the part (16.1) whose secret is asked for; the answer names the same `item_id`, and the agent drops an
  answer that names another. The server answers only for an approved device, an item in the device's
  `configurations` section right now, and the current `secret_version`; at most 10 requests per device and item per
  hour (then `error: "too
  many requests"`). Each answer with values is recorded in the device's activity.
- The agent waits up to 30 seconds; without an answer, or while offline, the item is `waiting_secret` and tried at
  the next pass. An `error` makes it `failed` with that text.
- The agent keeps values only in memory, in zeroizing types whose `Debug` prints nothing, and drops them after use.
- **Stage 3 secrets:** `domain_join` `password` (16.19), asked for at each join attempt and never kept between
  attempts; a `device_name` part on a domain-joined device asks with the `item_id` and `secret_version` of the
  `domain_join` part in its bundle (16.20), which the server answers under the same rules; `vpn` `psk` (16.28,
  L2TP only), asked for when the connection is created and when `secret_version` rises.
- **Refused credentials.** Once a device reports a key with `reason: "credentials_refused"` (16.34) for a
  `domain_join` part, the server answers every later request for that part and `secret_version`, from any device,
  with `error: "the join account's sign-in was refused on another device; enter the password again"`, until the
  secret changes. The technician sees which device reported it.

### 16.34 Inventory section `configurations`

Sent after each pass that changed something or found a new state, and with the hourly inventory:

```json
{ "items": [
  { "id": 71, "configuration_id": 7, "revision": 3, "type": "wifi", "state": "applied", "detail": "", "warnings": [],
    "keys": [ { "key": "wifi:acme", "state": "applied", "detail": "" } ],
    "users": [], "applied_at": "...", "checked_at": "...", "drift_corrections": 1, "last_drift_at": "..." },
  { "id": 91, "configuration_id": 9, "revision": 1, "type": "taskbar", "state": "waiting_sign_in", "detail": "1 of 2 users waits for sign-in",
    "warnings": [], "keys": [],
    "users": [ { "sid": "S-1-5-21-...-1001", "account": "PC01\\pat", "state": "applied", "detail": "" },
               { "sid": "S-1-5-21-...-1002", "account": "PC01\\sam", "state": "waiting_sign_in", "detail": "" } ],
    "applied_at": "...", "checked_at": "...", "drift_corrections": 0, "last_drift_at": null } ] }
```

- One entry per item (part): `id` is the part's ID and `configuration_id` its bundle's (for an item still being
  undone after it left the policy, the bundle it last belonged to, from the ledger).
- `state`: `applied`, `failed`, `waiting_sign_in`, `waiting_secret`, `not_applicable`, or `removing`. The item's state
  is the worst of its keys and users, in the order `failed`, `waiting_secret`, `waiting_sign_in`, `removing`,
  `applied`, `not_applicable` (all `not_applicable` is `not_applicable`). Stage 2 adds `waiting_download` and
  `waiting_restart` after `waiting_secret` (16.5); stage 3 adds `waiting_network` after `waiting_download`
  (16.18), and a report-only item can be `differs`, after the waiting states and before `removing` (16.38). `detail` at most 500 characters; at most 10
  `warnings` of 300.
- `keys`: per conflict key, for items with more than one setting (`failed` keys carry `detail`). At most 200: of an
  item with more (a `registry` item has up to 500 values) the worst are listed, and `state` counts all of them.
  `contested` is also a key state: the agent corrected that key three times within 24 hours, so something else
  (usually Group Policy) keeps changing it; it is still corrected at each hourly check, and counts as `applied` with a
  warning.
- A key may carry `reason` (stage 3), a fixed word the server acts on: `credentials_refused` (the domain refused
  the join account's sign-in, 16.19, 16.20), always with `secret_version`, the version of the part's secret that
  was tried (for a rename, the `domain_join` part's).
- `rotation` (stage 3, `admin_password` items only, 16.21): `{ "account": "PC01\\itkj-admin", "sid": "S-1-5-21-...",
  "rotated_at": "...", "due_at": "..." }`, `rotated_at` `null` before the first rotation. Never the password.
- `users` (user scope, and stage 3 `printers` parts with a default printer): at most 100.
- Items the agent still undoes are listed as `removing`; items it no longer holds anything for are left out, and the
  server forgets them.

### 16.35 Events and messages

`event` with `kind: "configuration"` and `data: { action, item_id, configuration_id, revision, name, key?, detail }`,
where `item_id` is the part and `configuration_id` its bundle (from the ledger once the part has left the policy):

| action | severity | When |
|---|---|---|
| `applied` | `success` | An item reached `applied` from another state, or at a new revision. |
| `failed` | `error` | An item became `failed` (again when the reason changes). |
| `drift_corrected` | `warning` | A value or profile had changed and was set again (`key` says which). |
| `contested` | `warning` | A key became `contested`. |
| `removed` | `info` | An item was undone. |
| `differs` | `info` | A report-only item became `differs`, or other keys of it differ now (16.38). |
| `rotated` | `info` | Stage 3: a local administrator password was rotated and confirmed (16.21); `detail` names the account and why (due, on request, changed by someone else). Never the password. |
| `firewall_test` | `info` or `warning` | Outbound `block` rules were off for a test of the connection (16.27). Other data, below. |

`firewall_test` concerns several parts, so its data differs:

```json
{ "action": "firewall_test", "result": "not_the_reason | removed | unclear | restored",
  "started_at": "2026-12-22T15:04:05Z", "seconds": 61,
  "parts": [ { "item_id": 71, "configuration_id": 7, "name": "...", "rules": 2, "state": "on | off | removed" } ] }
```

- `started_at` and `seconds`: since when and for how long rules were off. `rules` counts the tested rules of the part, and
  `state` is how they are now. At most 50 parts.
- `result`: `removed`: at least one part cut the connection. `unclear`: the connection came back during the test.
  `restored`: rules that had stayed off, because the agent stopped or they did not go on again, are on.
- The severity is `warning` for `removed`, `restored`, and any part that is still `off`.

**Local administrator passwords** (stage 3, 16.21). Agent to server, on the live connection only, never in the
outbox or logs:

```json
{ "type": "admin_password_escrow", "item_id": 75, "rotation_id": "<uuid>",
  "account": { "sid": "S-1-5-21-...-1004", "name": "itkj-admin", "builtin": false }, "password": "..." }
{ "type": "admin_password_set", "item_id": 75, "rotation_id": "<uuid>", "result": "set | not_set | unknown", "error": null }
```

Server to agent:

```json
{ "type": "admin_password_escrow_ack", "item_id": 75, "rotation_id": "<uuid>", "stored": true, "error": null }
{ "type": "admin_password_set_ack", "item_id": 75, "rotation_id": "<uuid>" }
{ "type": "admin_password_rotate", "id": "<uuid>", "item_id": 75 }
```

- `sid` is empty for a named account that does not exist yet: the agent makes it only after the escrow. The server takes the SID
  from the next report (`rotation.sid`, 16.34).
- The server accepts an escrow only from an approved device, for an `admin_password` part in the device's
  `configurations` section now, with the SID of a local account (or empty, see above) and a password of the part's length rules;
  `stored: true` only after it sealed the password with its master key, committed it, read it back, and opened it
  again. An `error` never repeats the password. Repeating an escrow with the same `rotation_id` stores nothing new.
- `admin_password_set` is answered whatever the part's state (also after the part was removed), so a rotation in
  flight always settles; the server applies the rules of 16.21 (`set` makes it current, `not_set` discards it,
  `unknown` keeps it next to the current one).
- `admin_password_rotate`: the technician asked for a rotation now, or the server does by itself: when a report says that a
  part is `applied` and names a `rotated_at` (16.34), and the server holds no `pending`, `current`, or `unknown` password of
  that part for the device, or only an older one. That is so when the agent brought its ledger along to a new record (a
  copied computer that became a separate device, a record that was removed), or the server was restored from a backup.
  "Older" allows for clocks that differ: the rotation has to be more than an hour later than the password was stored or
  confirmed, and by the device's own clock (`checked_at` less `rotated_at`) more than an hour more recent than the
  password is by the server's. After the rotation both agree, so a device is not asked again. While it cannot rotate, the
  server asks at most once an hour. The agent rotates at once when connected and no rotation is in flight, at
  most once per 5 minutes per part; others are dropped, and the item's `rotation` shows whether it happened.
- Every escrow the server stores, every view of a password, and every rotation request is recorded in the
  device's activity and the audit log.

**Tray link, stage 3** (section 7.1). `drives_changed` (feature `drives`, 16.23): the tray connects each letter in
`connect` from its own user's `Network\<letter>` value `RemotePath` (never a path from the link) and disconnects each
letter in `disconnect` only while it is connected to the given `path`; it answers `drives_result` within 30 seconds
(longer counts as no answer: the user stays as the service last knew). `set_default_printer` (feature
`default_printer`, 16.24): the tray sets `printer` as its user's default only when it is in that user's printer
list, and answers `default_printer_result`. The service treats answers as untrusted, as for `printers`.

Server to agent `{ "type": "configurations_retry", "ids": [71, 72] }`: run a pass now. `ids` are item (part) IDs; a
pass always covers every item, so they only say which ones the technician meant (empty: all).

Tray link (section 7.1): a tray whose `hello` lists the feature `settings` receives `{ "type": "settings_changed" }`
after the service wrote values into its user's hive. When the desktop wallpaper values were among them (16.11), a
tray that also lists the feature `wallpaper` receives `{ "type": "settings_changed", "wallpaper": true }` instead
(other trays get the frame without the field); it reads `Wallpaper` from its own user's `Control Panel\Desktop`
(never a path from the link) and calls `SystemParametersInfoW(SPI_SETDESKWALLPAPER, ...)` before the broadcast. The tray broadcasts `WM_SETTINGCHANGE` (with `TraySettings`,
then with no parameter) to its session's top-level windows, with `SMTO_ABORTIFHUNG` and a 2-second limit, and
answers nothing.

### 16.36 Type `firefox`: Firefox policies (machine)

```json
{ "policies": [ { "name": "Homepage\\URL", "value": "https://intranet.example" },
                { "name": "Homepage\\Locked", "value": true },
                { "name": "PopupBlocking\\Allow", "value": ["https://app.example"] },
                { "name": "ExtensionSettings", "value": { "*": { "installation_mode": "blocked" } } } ] }
```

A type of its own beside `browser` (16.3): Firefox shares neither policy names nor value shapes with Chrome, Edge, and
Brave, and has no recommended level.

- `policies`: 1 to 200 entries of `name` and `value`, nothing else.
- `name`: the policy as Mozilla's policy list writes it for Group Policy, without `Software\Policies\Mozilla\Firefox\`:
  one to four levels separated by `\`, each 1 to 100 letters and digits with at least one letter. A level of digits
  alone is refused: Firefox reads a key whose first entry is named `1` as a list. Names are unique (case ignored), and
  a name inside another listed name (`Homepage\URL` next to `Homepage`) is refused, since Firefox would use only one.
- `value`: as in 16.3 (text, whole number, `true`/`false`, a list of 1 to 1,000 texts), or a JSON object or a list of
  1 to 1,000 objects: at most 16,384 characters as compact JSON, at most 10 levels, whole numbers only, no NUL.
- Where it goes: under `HKLM\SOFTWARE\Policies\Mozilla\Firefox`, each level of the name but the last a subkey. Text is
  `REG_SZ`, numbers `REG_DWORD`, `true`/`false` `REG_DWORD` 1/0. A list is a subkey named after the policy's last level
  holding `REG_SZ` values `1`, `2`, ...; the agent owns that whole subkey while it sets the policy. A JSON value is
  `REG_MULTI_SZ` with one line, the compact JSON with every object's keys in order (so an unchanged value is never
  written again). Nothing outside that key is ever written.
- Undo is that of the ledger (16.32); subkeys the undo leaves empty are deleted too, up to but not including the
  `Firefox` key.
- Firefox reads its policies when it starts, on every device, joined to a domain or not: there is no warning as in 16.3.
- Conflict keys: `firefox:<name>`, compared case-insensitively. The whole key is a typed place (16.7).

### 16.37 Type `firewall_profiles`: Windows Firewall kept on (machine)

```json
{ "profiles": ["domain", "private", "public"], "block_inbound": true, "log_dropped": true }
```

Capability `config.firewall_profiles`; one part per bundle. `firewall_rules` (16.27) adds rules; this type keeps the
firewall itself on.

- `profiles`: 1 to 3 of `domain`, `private`, `public`, each once: the network profiles the firewall is kept on for. A
  profile left out is left alone. There is no way to turn the firewall off with this type.
- `block_inbound` (optional, only `true`): inbound connections no rule allows are blocked (the default inbound action,
  and "block all incoming connections" stays as it is). `log_dropped` (optional): whether dropped packets are written
  to the profile's log file. Both apply to the listed profiles; absent means left alone. The outbound action is never
  touched.
- Mechanism: the local firewall store (`NetFirewallProfile`, as 16.27 does), never `SOFTWARE\Policies\Microsoft\
  WindowsFirewall`, because lockdown (4.1) needs the local store to decide. The ledger records what each profile had.
- **The firewall service** (`mpssvc`) must run: when it does not, every key is `failed` with `Windows Firewall is not
  running`.
- **Group Policy:** after writing, the agent reads the effective state (the active store). When a policy still turns the
  profile off or lets inbound connections in, the key is `failed`: `Group Policy turns the firewall off for private
  networks`.
- **Another firewall:** on a workstation where Security Center lists another firewall that is on, a profile that
  does not stay on is `not_applicable` with `<product> is this device's firewall`; when Windows Firewall is on
  anyway, the key is `applied`.
- **Lockdown:** while the device is isolated (4.1) nothing is written and nothing is undone: a profile that already
  holds the settings is `applied`, any other is `waiting_network` with `checked again once the device is released from
  isolation`.
- Undo puts each profile's values back as they were, while they still hold what the agent wrote.
- Conflict keys: `fwprofile:<profile>`. Typed place: `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\
  FirewallPolicy` stays on the never-written list of `registry` parts (16.7).
- **Lab items:** each profile turned off by hand and corrected; a domain Group Policy that turns it off; a third-party
  firewall; a device isolated and released while the part applies.

### 16.38 Report-only items (`mode`)

An item may carry `"mode": "report"`. The agent checks it like any other item and reports what differs, but changes
nothing. Absent or `"apply"`: as before. Capability `config.report`: the server sends report items only to an agent
that announced it.

```json
{ "id": 71, "configuration_id": 7, "revision": 3, "type": "hardening", "name": "Baseline: Security hardening",
  "scope": "machine", "mode": "report", "settings": { "smb1_off": true, "llmnr_off": true }, "skip": [] }
```

- **Nothing is written for a report item**: no registry value, object, profile, or file; no ledger record of a change;
  no script fix (the check of a `script` part runs, its fix does not); no secret is asked for; nothing is escrowed; no
  restart is scheduled; no tray is asked anything; no library file is fetched.
- **From apply to report:** what the ledger holds for an item that is now a report item is undone as if the item had
  left (16.32). The item is `removing` until that is done, then reported as below. **From report to apply** it is an
  ordinary new item.
- **States.** Per key: `applied` when the device already has what the item sets, `differs` when it does not (`detail`
  says what would change, for example `is 1, would be 0`, never a secret), and `not_applicable`, `waiting_sign_in`
  (a user whose hive is not loaded), `waiting_network` (firewall profiles while the device is isolated),
  `waiting_restart` (a new name that waits for one), or `failed` as usual: it could not be read, or the agent would
  refuse the change, such as removing the only enabled administrator. `differs` is a new item, key, and user
  state; in the order of 16.34 it comes after the waiting states and before `removing`.
- `once` user values are compared with the current value, whether or not they were ever written.
- What cannot be compared without the secret is compared without it: a Wi-Fi network by its profile's settings, a
  VPN connection without its key. `admin_password` with a named account is `applied` when the account exists and is
  enabled, and `differs` otherwise (`detail: "the account would be created"`); with the built-in Administrator it is
  `applied` even while that account is disabled, since the part would not enable it. No password is rotated.
- **Always `differs`:** `firewall_rules`, whose rules are named after the part, and a `device_name` pattern with random
  characters. The profile new users start with is not compared, because reading it means loading its hive.
- `skip` works as for other items. A report item never takes a key from another item: the server leaves its keys to the
  weaker items that apply them.
- **Report:** the entry in 16.34 carries `"mode": "report"`. `drift_corrections` stays 0 and `applied_at` null.
- **Events:** none of 16.35's `applied`, `failed`, `drift_corrected`, or `contested`. When an item becomes `differs`, or
  the set of differing keys changes, one event with action `differs`, severity `info`. The
  `removed` event is still sent for what an item undoes when it goes from apply to report.

### 16.39 Type `group_policy`: Group Policy settings from templates

A server-side type: the technician picks settings by name from imported administrative templates (ADMX), and the
server turns each into registry values. The agent gets an ordinary `registry` item (16.7, `type: "registry"`), so it
needs only `config.registry` and knows nothing of templates. All of 16.7's rules apply to the values, places that are
never written included. User values are sent with `mode: "enforce"`. For this type `values` may list up to 500 entries.
Conflict keys are those of the registry values, so a `registry` part and a `group_policy` part can conflict. Group Policy
empties a list's key before it writes the entries; a configuration does not, so entries that were there stay.

### 16.40 Type `bitlocker`: BitLocker turned on automatically

A server-side type: no item is sent. The server watches the `encryption` section (2.1) of each device the part
applies to and, when `readiness` says `ready`, queues the same `bitlocker_enable` job a technician would (section 3.2),
recovery key first. It needs the capability `bitlocker_enable`, not `configurations`.

A drive that is encrypted while its protection is suspended is resumed with the job `bitlocker_resume` (section 3.3),
once the device has restarted since the server first saw it suspended and a day has passed, so a firmware update that
suspended BitLocker on purpose is not disturbed. Removing the part never decrypts anything.

### 16.41 Type `background_activity`: Microsoft's background services and tasks turned off (machine)

```json
{ "compatibility_appraiser_off": true, "error_reporting_off": true, "search_indexing_off": false }
```

Capability `config.background_activity` (agent 0.1.48 and later); one part per bundle. Each switch stands for services,
scheduled tasks, and Windows policies that Windows works without and that are known to keep the disk or the processor busy.
A part names switches only: what each one touches is fixed in the agent, and the server holds the same list for the
conflict keys. At least one switch; unknown fields are refused.

| Switch | Services | Scheduled tasks (below `\Microsoft\Windows\` unless said) | Policies (`HKLM\SOFTWARE\Policies\Microsoft\`, `REG_DWORD`) |
|---|---|---|---|
| `compatibility_appraiser_off` | `InventorySvc` | `Application Experience\`: `Microsoft Compatibility Appraiser`, `Microsoft Compatibility Appraiser Exp`, `ProgramDataUpdater`, `MareBackup` | `Windows\AppCompat`: `AITEnable` 0, `DisableInventory` 1 |
| `error_reporting_off` | `WerSvc` | `Windows Error Reporting\QueueReporting` | `Windows\Windows Error Reporting`: `Disabled` 1 |
| `telemetry_service_off` | `DiagTrack` | | |
| `customer_experience_off` | | `Customer Experience Improvement Program\`: `Consolidator`, `UsbCeip`; `Device Information\`: `Device`, `Device User`; `DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector`; `Feedback\Siuf\`: `DmClient`, `DmClientOnScenarioDownload` | `SQMClient\Windows`: `CEIPEnable` 0 |
| `compatibility_assistant_off` | `PcaSvc` | `Application Experience\PcaPatchDbTask` | `Windows\AppCompat`: `DisablePCA` 1 |
| `sysmain_off` | `SysMain` | | |
| `media_sharing_off` | `WMPNetworkSvc` | | |
| `search_indexing_off` | `WSearch` | | |
| `update_sharing_off` | | | `Windows\DeliveryOptimization`: `DODownloadMode` 0 |
| `offline_maps_off` | `MapsBroker` | `Maps\`: `MapsToastTask`, `MapsUpdateTask` | `Windows\Maps`: `AutoDownloadAndUpdateMapData` 0 |
| `xbox_off` | `XblGameSave`, `XblAuthManager`, `XboxGipSvc`, `XboxNetApiSvc` | `\Microsoft\XblGameSave\XblGameSaveTask` | `Windows\GameDVR`: `AllowGameDVR` 0 |
| `widgets_off` | | | `Dsh`: `AllowNewsAndInterests` 0; `Windows\Windows Feeds`: `EnableFeeds` 0 |

- **`true`** sets the policies, turns the tasks off and ends a run already under way, and disables and stops the services,
  in the order of the table, so a service stops before the ones it needs. A service another running service needs is
  `failed` until that one stops, as in 16.17.
- **`false`** changes nothing on the device. It holds the switch's keys, so a weaker configuration does not turn it off
  there, and what one turned off before is undone. Its keys are `applied`.
- **What this Windows does not have** is `applied` without a detail: versions differ in their services and tasks, and one
  that is not there does not run.
- **Delivery Optimization's service** is never disabled, because Windows Update downloads through it. The policy stops
  only the sharing with other devices.
- **Tasks** are read and changed with `schtasks.exe` from System32 (`/Query /TN <path> /XML`, where a missing `Enabled`
  under `Settings` means on; `/Change /ENABLE` or `/DISABLE`; `/End`). `schtasks` ends the same way for a
  missing task and an unreadable one, so a task without its file below `System32\Tasks` counts as missing; nothing else is
  taken from that file, and the scheduler's registry list is not used, because it keeps entries of tasks Windows has
  removed. The agent refuses to change any task not in the table.
- **Checks** hourly. Windows updates turn some of these back on; that is drift, and is corrected and counted as such.
- **Undo:** policies and tasks go back to what they were, a service to its earlier start type, and it is started again if
  it was running before. Places are undone in reverse order, so a service is back before the ones that need it.
- **Conflict keys:** `background:<switch>` for a switch's tasks together; `service:<name>`, shared with
  `features_services` (16.17); and `registry:hklm:<path>|<name>` for each policy, shared with `registry` and
  `group_policy` (16.7, 16.39). So a stronger part of any of these types takes only what it sets itself. The policies are
  not typed places (16.5): a `registry` or `group_policy` part may keep setting them.
- **Lab items:** every task turned off and on again as SYSTEM on Windows 10, 11, and Server; `SysMain` off across a
  restart, that `BootId` (16.5) still rises; a feature update on a device with `compatibility_appraiser_off`; what a crash
  still leaves in the event log with `error_reporting_off`; a cumulative update that turns services or tasks back on.
