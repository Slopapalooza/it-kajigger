# Configurations: design plan

Date: 2026-12-20. Status: **approved on 2026-12-20 with every recommendation in section 12 (D1-D8)**.
Revised 2026-12-21: a configuration is a named **bundle** of parts of different types, like a group
policy object, instead of one setting of one type. Sections 1, 3, 4.1, 6, and 8 describe the bundle model.
The stage 1 contract is section 16 of `docs/agent-protocol.md` and the Configurations section of
`docs/api/rmm.md`; where they differ from this plan, they win. Read against
`main` at f228d32a (server 0.1.25, agent 0.1.43).

## 1. What it is

A **configuration** is a named bundle of Windows settings, like a group policy object: "Office" might hold the office
and guest Wi-Fi networks, the Chrome and Edge homepage, and "Taskbar: Start on the left, no Search". Each setting group
in it is a **part** of one type. A technician defines the bundle once, and policies (or one device's overrides) decide
which devices get it. The agent applies it,
keeps it applied, and reports per device whether it worked.

Configurations are kept out of the policy editor's sections on purpose. The policy editor gains one short section,
**Configurations**, which is only a list of the configurations the policy applies. Everything about a configuration
(its settings, secrets, history, and where it works or fails) lives on its own page.

What it is not: a replacement for Group Policy, or a second way to do what IT-Kajigger already does. Defender,
attack surface reduction, BitLocker, patching, software, scripts, and ITKJ Remote stay in their policy sections.

## 2. How the code works today (what this builds on)

- **Policies** are one JSON document each (`policies.config`), with a parent chain. They attach to device folders
  (global, client, nested folders; `folder_policies.position` 0 is strongest). The server merges the layers per
  field; lists whose items carry an `id` merge item by item (`mergeByID`), so a lower level can switch one item off.
  There is no site level.
- **Delivery.** The server builds a per-device `AgentCfg`, hashes it (FNV-32a) as `policy_version`, and pushes the
  whole document over the WebSocket when the hash differs from what the agent reports. Sections like `library` and
  `jit` are added per device after the merge (`applyLibrary`, `applyJit`).
- **The file library is the closest model.** Library files are first-class objects with client scope; a policy holds
  `files: [{ id, file_id, disabled }]`; the server expands that into the agent's `library` section; the agent reports
  per-file state in an inventory section and changes as events; an absent section means "change nothing", an empty
  list means "remove".
- **Agent.** Each feature is its own supervised loop that wakes on `policy_changed` or a timer. Defender is applied on
  change and re-checked daily. The agent writes registry values with `winreg`/`windows-sys`; it already reads
  `HKU\<SID>` hives (Ghost Shell, software inventory) and learns of sign-ins (`SessionLogon` → `session_changed`).
  Only the JIT broker loads user hives. Nothing writes `HKLM\SOFTWARE\Policies`, Wi-Fi, time, or domain settings yet.
- **Secrets.** `app.Vault` seals values into `*_enc` columns. Jobs carry opened secrets in the frame only (script
  variables, Chocolatey passwords); the agent holds them in zeroizing types with redacted `Debug`. The policy is saved
  on the device as plain `policy.json`, so **no secret may travel in the policy**.
- **Trust.** Policy and jobs are trusted because of TLS and the device key; they are not signed. A technician who can
  edit policies (`automation.edit`) can already run any script as SYSTEM on the devices of their clients.

## 3. Data model

### 3.1 Tables

```
configurations
  id, name, description,
  all_clients bool,                            -- scope, as library files: all clients or chosen ones
  device_class text default 'workstation',     -- workstation | server | all
  revision int default 1,                      -- +1 on every saved change to the parts
  created_by, created_at, updated_by, updated_at

configuration_parts                            -- 1 to 50 per configuration; Wi-Fi may repeat, other types once
  id,                                          -- unique across configurations, stable across edits, never reused
  configuration_id, position, type text,       -- type from the catalog, for example 'wifi', 'browser', 'taskbar'
  settings jsonb,                              -- non-secret settings, validated per type
  secrets_enc bytea null,                      -- Vault-sealed JSON of the secret fields (Wi-Fi password, join password)
  secret_version int default 0                 -- +1 whenever the part's secret changes

configuration_clients (configuration_id, client_id)          -- when all_clients is false

configuration_revisions
  configuration_id, revision, parts jsonb ([{ id, type, settings, secret_changed }]), changed_by, changed_at, note
                                                -- newest 20 kept; secrets are never copied here

device_configurations
  device_id, part_id, configuration_id, revision, state, detail, warnings jsonb,
  users jsonb,                                  -- per-profile state for user-scope types
  applied_at, checked_at, state_since, drift_corrections int, last_drift_at
```

`crud.Scrub` already turns `secrets_enc` into `has_secrets`; the API also returns `secret_fields: ["password"]` so the
form knows which ones are stored.

### 3.2 Attaching configurations to devices

Through policies, like library files: the policy's `config` gains

```json
"configurations": [ { "id": "c1", "configuration_id": 7 }, { "id": "c2", "configuration_id": 9, "disabled": true } ]
```

Because items carry `id`, the existing merge handles inheritance: a client policy adds "Office Wi-Fi", a folder
policy lists the same item with `disabled: true` to cancel it for that folder. Device overrides (`policy_overrides`)
accept the same key, which gives "apply to this one device" (to try a configuration on one machine first) and "not on
this device" without making a policy.

Assigning from the configuration's own page is a shortcut that edits a policy: **Add to policy...** picks a policy and
appends the item. One assignment path, so the device page can always say which policy brought a configuration.

### 3.3 Precedence and conflicts

Each type declares its **conflict keys**: the things two parts cannot both set. Within one configuration no two parts
may share one (the server refuses the save); across configurations the rules below decide.

| Type | Conflict key |
|---|---|
| Wi-Fi | the SSID |
| Browser | browser + policy name (`chrome:HomepageLocation`) |
| Taskbar and Start | each setting (`taskbar:start_alignment`) |
| Time | `ntp`, `time_zone` |
| Domain join | `domain_join` (one per device) |
| Registry values | the full value path |
| Mapped drives | the drive letter |

The server orders a device's configurations from strongest to weakest: device override, then the device's own folder
level up to global, then the order of policies within a level, then the order within a policy. For each conflict key
the part of the strongest configuration wins; the others are still sent but with that key in `skip`, and the device page shows
"Overridden by Office Wi-Fi (policy Acme workstations)". So two browser configurations combine (one sets the homepage,
another the extensions) unless they set the same policy, and the result never depends on the agent.

### 3.4 Versions

Each save is a new revision; devices always get the current one. The configuration page shows the history (who, when,
what changed, "password changed" without the value) and **Restore** for an older revision, which saves it as a new
revision (parts that still exist keep their secrets; a part removed since comes back with a new id, and one that
needs a password cannot come back this way). Device rows show the revision they applied, so "3 devices still on revision 4"
is visible while a change rolls out.

A configuration that a policy still lists cannot be deleted; the error names the policies.

## 4. Delivery

### 4.1 What the agent gets

The server expands the list into a policy section (capability `configurations`; per-type capabilities such as
`config.wifi`, so a type an agent does not know is never sent and shows as "Needs a newer agent"), one item per part
(`id` the part's, `configuration_id` its bundle's, `revision` the bundle's; section 16 of the protocol has the exact
shape):

```json
"configurations": {
  "items": [
    { "id": 7, "revision": 3, "type": "wifi", "name": "Office Wi-Fi", "scope": "machine",
      "settings": { "ssid": "Acme", "security": "wpa2_personal", "auto_connect": true, "hidden": false },
      "secret_version": 2, "skip": [] },
    { "id": 9, "revision": 1, "type": "taskbar", "scope": "user",
      "settings": { "start_alignment": { "value": "left", "mode": "default" },
                    "search": { "value": "hidden", "mode": "enforce" } },
      "skip": [] }
  ]
}
```

Same rules as `library`: absent (older server, or a section the agent cannot parse) means change nothing; `items: []`
means every configuration was removed. Settings are checked again by the agent against the same schema as the server
(lengths, characters, allowed values); an item that fails is reported `failed` and the rest still apply.

### 4.2 Machine scope

Applied by the service as SYSTEM: when the policy changes (immediately), at service start, and in an hourly check.
The check reads the current state (registry values, the Wi-Fi profile, time settings) and corrects what differs.
Reads are cheap, so hourly is affordable, and it means a setting someone changed is put back within the hour.

### 4.3 User scope

Applied by the service into each user's registry hive, never through the user's own processes, so it does not depend
on the tray being on:

- **Which users.** Profiles in `ProfileList` with local, domain, or Entra SIDs (`S-1-5-21-*`, `S-1-12-1-*`). The JIT
  module's temporary administrator accounts are always left out. A per-configuration option skips local
  administrators' profiles.
- **Signed-in users** (hive loaded at `HKU\<SID>`): written at once.
- **Users not signed in:** written at their next sign-in. The agent already gets `SessionLogon`; it applies within
  seconds of it. Their offline `NTUSER.DAT` is never loaded, because loading a hive the profile service may load
  next can corrupt or lock the profile (roaming and container profiles especially).
- **New users:** "Set once" settings are also written into the default profile (`C:\Users\Default\NTUSER.DAT`,
  loaded briefly under a private name and unloaded), so a first sign-in starts with them before Explorer reads them.
- **Taking effect.** Explorer picks up some values at once after a settings-change broadcast, others only at the next
  sign-in. When the tray is connected, the service asks it (new tray-link message `settings_changed`) to send the
  broadcast in the user's session. The agent never restarts Explorer. A value that needs a new sign-in reports
  `applied` with the note "takes effect at next sign-in".

Per setting, the technician picks a **mode**:

- **Set once** (default): written once per profile; afterward the user may change it and the agent leaves it.
  (The agent remembers per SID and revision that it did this.)
- **Enforce**: written where a policy value exists (`HKU\<SID>\Software\Policies\...`, which users cannot change), or
  re-written at the hourly check where it does not.

### 4.4 Apply once or keep enforcing

| Kind | Behavior |
|---|---|
| Machine settings (Wi-Fi, browsers, time, power, registry) | Enforced: applied on change, checked hourly, drift corrected and counted |
| User settings | Per setting: Set once, or Enforce |
| Goal states (domain join, account rename) | Once: when the goal is reached it is never redone, and the agent never undoes it |

**Contested settings.** When the agent corrects the same value three times in 24 hours, something else manages it
(usually domain Group Policy, which rewrites its values every 90 minutes). The device row shows "Contested: something
else keeps changing HomepageLocation" as a warning, and the agent keeps correcting at the hourly pace only, so the two
never fight in a tight loop.

### 4.5 Removing a configuration from a device

Recommended (decision D3): **undo what the agent did, except goal states.**

- The agent keeps a **ledger** in its private data folder (SYSTEM only): every value it wrote with the value that was
  there before (or "absent"), and every object it created (Wi-Fi profile, firewall rule, mapped drive).
- On removal: values go back to what they were before; objects it created are deleted; an object it found already
  there and took over (a Wi-Fi profile of the same name) is deleted too, since its content is ours now.
- Goal states (domain join, time zone, account rename) are left as they are: undoing them hurts more than it helps.
- User-scope values are restored in loaded hives at once and in other profiles at their next sign-in.
- A removal is reported (`removed`), and the device row disappears once that report arrives.

Why undo rather than leave: leftover `Software\Policies` values are invisible to technicians, make browsers say "Managed
by your organization" forever, and would keep a removed configuration in force.

### 4.6 Restarts and waiting

States that wait name what they wait for: `waiting_sign_in`, `waiting_restart`, `waiting_network` (domain controller
not reachable), `waiting_secret` (the agent is offline from the server when it needs a password). A type that needs a
restart reuses the patching reboot spec: `{ mode: none | when_idle | at_time, delay_minutes, message }`. `when_idle`
restarts only when nobody is signed in; otherwise the device reports `waiting_restart` and the existing
`reboot_pending` heartbeat shows it too.

## 5. Status, reports, and alerts

### 5.1 What the agent reports

- **Inventory section `configurations`**, after every apply pass and when anything changed:
  `[{ id, revision, state, detail, warnings: [], users: [{ sid, account, state, detail }], applied_at, drift_corrections }]`.
  The server stores it in `device_configurations`, whitelisting and cutting every field, as `ingestLibrary` does.
- **Events `configuration`** (durable, through the outbox): a state change, a drift correction, a removal. They feed
  the device's activity feed.

### 5.2 States

| State | Meaning | Tone |
|---|---|---|
| `pending` | Sent; the agent has not reported this revision yet (server-side) | gray |
| `applied` | In place; detail may say "takes effect at next sign-in" | green |
| `applied` + warnings | In place, with a note (contested, a browser ignores a setting on this device) | yellow |
| `waiting_*` | Section 4.6 | blue |
| `failed` | Tried and failed; `detail` is the error | red |
| `not_applicable` | Will not apply here: no Wi-Fi adapter, Windows Home for domain join, joined to another domain | gray |
| `overridden` | Every key lost to a stronger configuration (server-side) | gray |
| `unsupported` | The device's agent is too old for the type (server-side) | yellow |

User-scope configurations summarize their profiles: "Applied for 2 of 3 users; 1 waits for sign-in".

### 5.3 Alerts

One built-in alert per device, key `configuration`, severity **warning**: it opens when any configuration has been
`failed` for an hour without a break (so a brief failure during a network change does not page anyone), names the
failing configurations, and resolves by itself when none is failing. Waiting, not-applicable, and contested do not
alert; they are visible on the pages. Like other alerts, it follows maintenance mode and the client's notification
settings.

## 6. Security

- **Who can do what (recommended, D7).** A configuration runs as SYSTEM on every device it reaches, which is the same
  power as editing a policy's scripts. So:
  - view configurations and their device states: `devices.view`, limited to the technician's clients;
  - create, edit, delete configurations, and add them to policies: `automation.edit`, like policies and scripts;
  - a configuration scoped to all clients can be changed only by someone whose access covers all clients (as for
    library files); limited technicians see all-client configurations read-only and their own clients' ones in full;
  - reveal a stored secret: **nobody** (D5). Secrets are write-only: the form says "Stored. Leave blank to keep it."
    A technician who needs the Wi-Fi password keeps it in the client's credentials, as today.
- **Audit.** Create, update (with a field-level summary of what changed, secrets as "password changed"), delete,
  restore revision, add to or remove from a policy, retry on a device. Each secret release to a device is an activity
  entry on the device ("Received the password of Office Wi-Fi, version 2"); domain-join releases also go to the audit
  log.
- **How secrets reach the agent.** Never in the policy, the outbox, inventory, events, or logs. When the agent needs
  one, it asks over the live connection:

  ```json
  { "type": "config_secret_request", "id": "<uuid>", "item_id": 71, "secret_version": 2 }
  { "type": "config_secret", "id": "<uuid>", "item_id": 71, "secret_version": 2, "values": { "password": "..." } }
  ```

  The server answers only when the device is approved, the part (`item_id`) is in its effective list right now (not
  skipped for that key), the type needs that secret, and `secret_version` is current; at most 10 requests per device
  and part per hour. The agent holds the value in a zeroizing type with a redacted `Debug`, uses it, and
  drops it. It never writes it down: to check later that a Wi-Fi profile still has the right password, it keeps a
  keyed hash (HMAC with a random key of its own, in the ledger) of what it set, so the ledger reveals nothing.
- **What Windows does with them.** A Wi-Fi password pushed to a device is stored by Windows and readable by any
  administrator of that device (`netsh wlan show profile ... key=clear`); standard users cannot read it. A domain-join
  password exists on the device only in memory during the join. The UI says both.
- **Unchanged.** TLS plus device key as today; devices waiting for approval get no policy, so no configurations; safe
  mode applies nothing and reports `skipped: agent is in safe mode`. Signing configuration items (as the JIT module
  signs its policy) would add nothing while policies themselves are unsigned; not proposed.

## 7. Starter catalog

### 7.1 Wi-Fi network (stage 1)

- **Fields:** SSID (1-32 bytes), security (`wpa2_personal`, `wpa3_personal`, `open`; a WPA2/WPA3 mixed-mode network
  takes `wpa2_personal`), password (secret; 8-63 characters or 64 hex), connect automatically, hidden network.
  Metered connection and priority are left for later. Later (stage 3): WPA2/WPA3-Enterprise with PEAP (Windows sign-in or prompted) and EAP-TLS, which
  need the certificates type for the server's CA and a list of accepted server names.
- **Applies:** builds the WLAN profile XML from typed fields (escaped, never from a technician's text) and sets it as
  an all-users profile with `WlanSetProfile` on every wireless interface, through the WLAN API, never `netsh` with the
  password on a command line. A wireless adapter added later (USB) gets it at the hourly check.
- **Checks:** reads the profile back (`WlanGetProfile`, plaintext key as SYSTEM), compares fields and the keyed hash.
- **Risks:** no adapter or WLAN service stopped (→ `not_applicable` / `failed`); WPA3 support depends on the adapter
  and Windows build (lab); a same-named profile a user made is taken over; administrators can read the password.

### 7.2 Browser settings: Chrome and Edge (stage 1)

- **Fields:** browser (Chrome, Edge, or both), then a curated list: homepage and startup pages, new tab page,
  extensions to force-install (ID plus optional update URL), extensions to block (or block all except an allow
  list), password manager on/off, browser sign-in, sync, InPrivate/Incognito availability, developer tools,
  SmartScreen/Safe Browsing level, default search provider, pop-ups. **Advanced:** any policy by name with a typed
  value (text, number, true/false, list), for whatever the curated list lacks. Each setting has "Recommended" (user
  may change) or "Mandatory".
- **Applies:** registry values under `HKLM\SOFTWARE\Policies\Google\Chrome` and `...\Microsoft\Edge` (lists as
  numbered values in a subkey; `Recommended` subkey for recommended ones). Policy names are checked against
  `^[A-Za-z0-9]{1,100}$`; nothing outside those two keys can be written.
- **Risks:** both browsers ignore some policies (for example homepage and startup pages, and force-installing
  extensions from outside their stores) on Windows devices that are neither domain-joined nor MDM-managed. For small
  clients on workgroup PCs this is the main limit. The agent reports the device's join state with the result, and the
  form marks those settings "needs a domain-joined or managed device"; the exact list is a lab item per browser.
  Contested by domain Group Policy where a client also uses it.

### 7.3 Taskbar and Start (stage 1, user scope)

- **Fields:** Start alignment (left/center), Search (hidden/icon/box/icon and label), Task View button, Widgets,
  Copilot button, recent files in Start. Each with Set once or Enforce.
- **Applies:** user values under `HKU\<SID>\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced` and
  `...\Search`. Stage 1 enforces by writing the user value again at each check; policy values where Windows has them
  (Search on taskbar, Task View, Widgets through the News and Interests policy) are a later refinement.
- **Risks:** Windows changes these between releases (Widgets, Copilot, Chat); recent builds protect some values (the
  Widgets toggle) against direct writes, so those go through the policy value instead (lab); Windows 10 lacks Start
  alignment (`not_applicable` per setting). Some take effect only at the next sign-in.

### 7.4 Time and time zone (stage 2)

- **Fields:** NTP servers (host names or addresses), sync interval, time zone (from the Windows list) or automatic
  time zone.
- **Applies:** W32Time parameters (`NtpServer`, `Type=NTP`) then a resync; time zone with
  `SetDynamicTimeZoneInformation`. On domain-joined devices NTP is skipped by default (they should follow the domain
  hierarchy), with an option to force it.
- **Risks:** a wrong NTP server leaves clocks drifting, which breaks TLS and Kerberos; the agent reports the measured
  offset after a resync.

### 7.5 Active Directory domain join (stage 3, after a lab)

- **Fields:** domain (DNS name), join account and password (secret), OU (optional), reuse an existing computer account
  (off), restart behavior (section 4.6), device class (workstations only by default).
- **Applies only when every guard passes:** not a domain controller; Windows edition can join (Home cannot →
  `not_applicable`); not joined to any domain (joined to the same one → `applied`; to another → `not_applicable`,
  "joined to other.example; left as is"); not Entra-joined; a domain controller is found through DNS
  (`DsGetDcName`) (else `waiting_network`, which names the DNS servers in use). Then the agent asks for the password
  and calls `NetJoinDomain` (create the account in the OU). The device restarts as configured.
- **Never** leaves a domain, renames a device, or retries fast: failures back off (1 hour, doubling to a day), so a
  wrong password cannot lock out the join account.
- **Risks:** the join account's password reaches every device the configuration applies to, so the UI asks for a
  least-privilege account (allowed only to create computer objects in that OU); join hardening on recent domain
  controllers refuses reusing another creator's computer account; a personal PC enrolled into the wrong folder would
  be joined (D6 is about this); the JIT module on a newly joined device needs a lab check.

### 7.6 More types, ranked

Value: how often an MSP needs it. Effort: S (days), M (a week), L (more).

| Type | Scope | Value | Effort | Risk | Stage |
|---|---|---|---|---|---|
| Time and time zone | machine | high | S | low | 2 |
| Registry values (escape hatch: HKLM or each user, typed, with the ledger) | both | high | S | medium (any setting) | 2 |
| Check and fix script (detect script; fix script when it says "not compliant"; machine or user) | both | high | M | medium | 2 |
| Power and sleep (plan, sleep/screen timeouts on AC and battery, lid action, hibernate) | machine | high | S | low | 2 |
| Screen lock and sign-in (inactivity lock, sign-in banner text, hide last user name) | machine | high | S | low | 2 |
| Desktop wallpaper and lock screen (image from the file library) | both | medium | S | low | 2 |
| Local accounts (rename/disable built-in Administrator, disable Guest) | machine | medium | S | medium (lockout) | 2 |
| File Explorer options (file extensions, hidden files, open to This PC) | user | medium | S | low | 2 |
| Domain join | machine | high | M | high | 3 |
| Mapped drives (letter, path, label; user's own sign-in) | user | high | M | low | 3 |
| Printers (shared printer connections for all users; driver from the file library for IP printers) | machine | high | L | medium | 3 |
| Certificates (trusted root/intermediate from an uploaded file) | machine | medium | S | high (trust) | 3 |
| Enterprise Wi-Fi (PEAP, EAP-TLS) | machine | medium | M | medium | 3 |
| Firewall rules (own rule group, as lockdown) | machine | medium | M | medium | 3 |
| OneDrive folder backup (Known Folder Move, Files On-Demand) | machine | medium | S | low | 3 |
| Remote Desktop (on/off, NLA, allowed group) | machine | medium | S | medium | 3 |
| Proxy (machine and user) | both | low | S | medium | later |
| Windows Update experience (active hours, restart notices) | machine | low | S | conflicts with patching | belongs in the patching section |

**Considered and left out:** Defender and patching (already policy sections; not duplicated); BitLocker, until stage 4
added a part that turns it on through the existing job; default
browser and file associations (Windows protects them; there is no supported way on unmanaged devices); Start menu
pins (Windows offers it only through MDM). A later research item could look at Windows' local management (MDM)
interface, which would unlock MDM-only settings like these on workgroup devices; it is not documented for this use, so
it is not in any stage.

## 8. UI

- **Where.** Automation in the sidebar, between Policies and File library: **Configurations** at `/configurations`
  and `/c/:clientId/configurations` (`useScope`).
- **List page, health first.** A problem strip on top ("2 configurations are failing on 5 devices"), then the list:
  name, type icon, clients, used by N policies, and a status bar of device counts (applied, waiting, failed). Failing
  ones sort first.
- **New configuration.** A name, then parts added from a grid of types (icon, one line each), one section per part
  in the editor. Each part's form is built from the policy
  editor's setting components (`frame.tsx`); secret fields use `SecretInput`. Saving lands on the configuration's
  page with **Add to policy...** right there.
- **Configuration page.** Tabs: Settings, Devices (state per device, filter to failing or waiting, detail text,
  **Retry** per device or for all failing), Used by (policies, with Add/Remove), History (revisions, Restore).
  **Try on one device** adds it as a device override.
- **Policy editor.** One new section, "Configurations": an ordered list with an Add picker, the inherited ones shown
  with their source, and a switch to cancel an inherited one. No per-type sections are added.
- **Device page.** A **Configurations** tab with a count and an alert dot: one row per configuration with its worst
  part's state, expandable per part,
  detail, the policy it came from, per-user rows for user scope, Retry, and "Not on this device". Failing ones also
  appear in the Overview's health issues with an "Open" action, and the Settings tab's "Folder and policies" lists
  configurations with their source like other sections.
- **What's new** entry for the release, and fictional data for the demo (`demo/data/configurations.ts`).

## 9. Server and agent changes (sketch)

- Server: migration (section 3.1); `internal/rmm/configurations.go` (CRUD, scope, revisions, audit),
  `configurations_types.go` (per-type schema, validation, conflict keys, secret fields), `configurations_agent.go`
  (expansion into the policy, skip resolution, capability gating, secret release, inventory and events ingest), the
  alert key in `alerts.go`, routes in `access.go` under `automation.edit`. Policy merge and device overrides learn
  the `configurations` key.
- Agent: `configs/` module with the loop (policy change, sign-in, hourly), `ledger.rs`, `registry.rs` (machine and
  `HKU` writes through the ledger, default-profile load), `users.rs` (profiles, JIT exclusion), one file per type;
  the secret request; the tray-link `settings_changed` message; every change behind `SafeMode::authorize`.
- Docs: a new section in `docs/agent-protocol.md` (policy section, inventory, events, secret messages, tray link) and
  a user-facing page `docs/configurations.md`.

## 10. Stages

**Stage 1: the framework and three types.** Tables, API, permissions, audit, the list/detail/device UI, the policy
section, device overrides, conflicts, revisions, status and alert, the secret channel, the ledger and undo, machine
and user scope (sign-in hook, default profile, tray broadcast). Types: Wi-Fi (personal), Browser settings, Taskbar and
Start. Together they test every hard part: a secret, machine registry with undo, and user hives. Docs, What's new,
demo, unit and integration tests. Lab on a VM: Wi-Fi with and without an adapter, browser policies
on a workgroup and a domain device, two users with one signed out, a new user, removal and undo, drift, an old agent.
Released with "new features default on": nothing applies until a technician adds a
configuration to a policy, so existing installs see the page and change nothing else.

**Stage 2: easy, common types.** Time and time zone, Registry values, Check and fix script, Power and sleep, Screen
lock and sign-in, Wallpaper and lock screen, Local accounts, File Explorer options.

**Stage 3: the heavier ones.** Domain join (with its own lab first: workgroup, already joined, other domain, no DC,
wrong password, Home edition, restart modes), Mapped drives, Printers, Certificates, Enterprise Wi-Fi, Firewall
rules, OneDrive folder backup, Remote Desktop.

**Stage 4: security as a whole.** Built 2026-12-21, not lab-tested:

- *BitLocker* (`bitlocker`, server side only): the server starts the existing `bitlocker_enable` job wherever a drive is
  ready, one try at a time with growing waits, and resumes protection that stayed suspended. Nothing in it can turn
  encryption off.
- *Windows Firewall* (`firewall_profiles`): keeps the profiles on in the local store. It cannot turn one off, and it
  waits while a device is isolated.
- *Starting points*: four sets of parts shipped with the server and copied into a new configuration. No link stays, so
  a server update never changes what a technician saved.
- *Pilots*: a revision goes to a share of the devices or a device group first. The others keep the parts and mode they
  had, stored beside the current ones, until the pilot is released or undone.
- *Report only*: the agent compares and reports `differs`; such items never write, claim a key, or raise an alert.
- *Compliance*: worked out on request from what agents already report, so it needs no new agent and stores only its
  settings and the exceptions.
- *Group Policy settings* (`group_policy`): picked by name from imported administrative templates; the server turns them
  into registry values, so agents need nothing new. No template ships with IT-Kajigger.
- *Background activity* (`background_activity`, added 2026-12-26, agent 0.1.48): a fixed list of Microsoft services, tasks,
  and policies to turn off. Its policies share their conflict keys with `registry` parts instead of being reserved, so
  configurations that already set one of them keep working.

## 11. Lab items (unverified until tested)

- Which Chrome and Edge policies each browser ignores on workgroup Windows (section 7.2).
- WPA3 and transition mode profiles on Windows 10 and 11 with common adapters.
- Which taskbar values recent Windows 11 builds refuse to direct writes, and which take effect without a new sign-in.
- Writing the default profile hive while another process might load it.
- Whether a profile write at `SessionLogon` lands before Explorer reads it, or needs the tray broadcast.
- BitLocker started by a configuration on a PC with a TPM: the stored recovery key, the retry after a failure, and
  protection resumed after a restart.
- Windows Firewall turned back on after someone turned it off, with a domain's Group Policy, and beside another firewall.
- Report-only configurations: that nothing on the device changes, for every type.
- A few of Microsoft's own templates' settings, machine and user, on Windows 10 and 11.
- Background activity: every task as SYSTEM on Windows 10, 11, and Server, SysMain off across a restart, and the rest of
  16.41's list.

## 12. Decisions

Answered 2026-12-20: "Approve as recommended". Every recommendation below stands.

| # | Question | Recommendation |
|---|---|---|
| D1 | How do configurations reach devices? | Through policies: one "Configurations" list section, plus device overrides (section 3.2). Not a second assignment system on folders. |
| D2 | Which types are in stage 1? | Wi-Fi (personal), Browser settings (Chrome and Edge), Taskbar and Start. Alternative: Time and time zone instead of Browser settings, if the workgroup limit (7.2) makes browsers less useful to your clients. |
| D3 | What happens when a configuration is removed from a device? | Undo what the agent did (previous values back, created objects deleted), except goal states such as domain join and time zone, which stay. |
| D4 | User settings: default mode? | "Set once" (the user may change it afterward), with "Enforce" available per setting. |
| D5 | Can anyone reveal a stored Wi-Fi or join password? | No, write-only. Keep a copy in the client's credentials if technicians need to see it. |
| D6 | Domain join: automatic or confirmed? | Automatic on workgroup workstations the configuration applies to, behind the guards in 7.5. Alternative: each device waits until a technician clicks "Join now" on it. |
| D7 | Permissions? | Reuse `automation.edit` for creating, editing, and assigning (it already allows SYSTEM scripts); `devices.view` to see states. No new permission. |
| D8 | Alert? | One warning alert per device after a configuration has failed for an hour; resolves by itself. |
