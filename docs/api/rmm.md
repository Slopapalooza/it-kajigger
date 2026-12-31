# RMM and core API reference

All paths are under `/api/v1`. JSON, `snake_case`. Lists return `{ "items": [...], "total": n }` and accept
`q`, `limit`, `offset` unless noted. Errors are `{ "error": "message", "code"?: "...", "fields"?: {...} }`.
Writes need the header `X-Requested-With: kajigger` (the UI's `api()` helper adds it). Timestamps are RFC 3339.

## Core

| Method | Path | Notes |
|---|---|---|
| GET | `/auth/status` | `{needs_setup, setup_code_required, setup_closed, user|null, company_name, sso: {enabled, label, password_login}}`. `user`: `id, email, name, role` (access level: admin, technician, readonly), `role_name, permissions[], all_clients, client_ids[], totp_enabled, has_password, sso_linked, preferences` |
| POST | `/auth/login` | Needs `X-Requested-With: kajigger`, like `/auth/setup` and `/auth/logout`. `{email, password, code?}`; 401 code `totp_required` / `totp_invalid` / `invalid_credentials`; 403 code `sso_required` when single sign-on allows passwords for administrators only; 503 code `busy` when the server is already checking as many passwords as it allows (every password check, here and on the account and portal pages, shares 4 slots and a short queue), so try again in a moment. 429 after 5 failed attempts per address and IP, 30 per IP, or 20 per address from anywhere, in 10 minutes (wrong passwords and wrong two-factor codes count; every attempt counts from the moment it starts, so parallel requests get no extra tries). When an address reaches 20, its account is held: only IP addresses it signed in from in the last 90 days can keep trying, within their own limits, and the audit log gets a `login_held` entry. Addresses longer than 254 characters get 401 |
| GET | `/auth/sso/start?next=/path` | Browser navigation (not JSON): redirects to the identity provider. See "Access control" below |
| GET | `/auth/sso/callback` | The identity provider's redirect URI. Signs in and redirects to `next`, or to `/login?sso_error=<code>`: `not_configured`, `unreachable`, `expired`, `bad_state`, `idp_refused`, `bad_client`, `bad_token`, `no_subject`, `failed`, `disabled`, `no_email`, `unconfirmed_email`, `unverified_email`, `linked_elsewhere`, `no_account`, or `refused`. The sign-in page shows a fixed sentence per code and ignores others; the identity provider's own error text goes to the server log |
| POST | `/auth/logout` | |
| PATCH | `/me` | `{name?, preferences?: object (merged)}`. A name change is in the audit log with the old and new name |
| POST | `/me/password` | `{current, new, keep_api_keys?}` (12+ characters) -> `{ok, api_keys_revoked}`. Signs out the account's other sessions and revokes its API keys (whoever knew the old password could have made them) unless `keep_api_keys` is true |
| POST | `/me/totp/setup` | `{password}` -> `{secret, url}` (otpauth URL for a QR code); then `POST /me/totp/enable {code, password}`; `POST /me/totp/disable {password}`. Setup and enable need the account password (403 code `password_required`), so a session alone cannot add its own authenticator. An account without a password (single sign-on only) needs a sign-in its identity provider reported as multifactor (403 code `mfa_sign_in_required`), and one with an admin access permission cannot add an authenticator at all |
| GET | `/users` | `id, email, name, role` (level), `role_id, role_name, role_builtin, disabled`; administrators also get `client_access (all|selected), client_ids[], totp_enabled, has_password, sso_linked, last_login_at, created_at` |
| POST | `/users` | admin. `{name, email, password?, role_id (or role: admin|technician|readonly), client_access?, client_ids?}`. The password may be left out only while single sign-on is on |
| PATCH | `/users/{id}` | admin. `{name?, email?, role_id?, client_access?, client_ids?, disabled?, password?, reset_totp?, unlink_sso?}`. The audit entry names what changed: name, email, role, client access, the clients added and removed, sign-in, and resets (a new technician's entry names the email, role, and client access) |
| DELETE | `/users/{id}` | admin |
| GET | `/roles` | `{items: [{id, name, description, permissions[], builtin (admin|technician|readonly|null), level, users}], total, permissions: [{key, group, label, help, write, all_clients?}]}` (the catalog) |
| POST / PATCH | `/roles`, `/roles/{id}` | admin. `{name, description?, permissions[]}`. The Administrator role's permissions cannot change; no other role can have `admin`. The audit entry names a new name and the permissions added and removed |
| DELETE | `/roles/{id}` | admin. 409 for built-in roles and roles still given to technicians |
| GET / PUT | `/sso/settings` | admin. `{config: {enabled, issuer, client_id, label, allowed_domains[], auto_create, default_role_id, password_login (all|admins), mfa_acr_values[], username_as_email}, has_client_secret, callback_url, start_url}`. PUT the config fields plus `client_secret` (omit to keep) or `clear_client_secret`. `username_as_email` left out or null means on for Microsoft Entra ID and off for other providers; GET returns the value in effect. The audit entry names a changed `issuer`, `mfa_acr_values`, and `username_as_email`, old and new |
| POST | `/sso/test` | admin. `{issuer?}` -> `{ok, error?, authorization_endpoint?, token_endpoint?}` (OpenID Connect discovery) |
| GET/POST | `/clients/` | crud. Fields: `name*, abbreviation, type, website, phone, email, address, city, state, postal_code, country, notes, hourly_rate, tags[], netbox_tenant_id, netbox_tenant_slug, netbox_tenant_name, device_approval (automatic|manual)`; a new client created without `device_approval` gets the `client_defaults` setting. Rows add `contact_count, device_count, devices_online, open_tickets, open_alerts`. `?archived=1` |
| GET/PATCH/DELETE | `/clients/{id}` | DELETE archives; `POST /clients/{id}/restore`. `DELETE ?permanent=1` deletes the client with its contacts, credentials, documents, files, domains, certificates, licenses, time entries, agreements, and enrollment tokens (409 while it has devices, invoices, payments, or quotes): **admin** only, 403 for everyone else |
| GET | `/clients/{id}/overview` | `{counts, expiring[], tickets[], activity[]}` |
| GET | `/dashboard` | `{counts, clients[], alerts[], activity[]}` |
| GET | `/dashboard/cards?cards=a,b&client_id=` | `{cards: {name: data}}` for the named cards of the dashboard. A card the role may not see, or that the server does not know, is left out; one that failed is `{error: true}`. `client_id` limits the counts to one client (`my_time` is always the caller's own time for every client). Lists are `{items[], total}` with at most 20 items. With `tickets.view`: `my_tickets`, `unassigned_tickets`, `late_tickets` (`target_at`; late, or late within 2 hours), `waiting_tickets` (on hold; `waiting_since`), `ticket_trend` (`{days: [{day, opened, closed}]}`, 30 days), `my_time` (`{today, week, timer_started_at, days: [{day, minutes}]}`). With `billing.view`: `unbilled_time` (adds `minutes`). With `devices.view`: `alerts`, `servers_offline`, `stale_devices` (not seen for 30 days), `full_disks` (10% free or less), `restarts`, `new_devices`, `device_types` (`{types[], systems[]}`), `agent_versions` (`{versions[], latest}`), `failed_updates`, `most_updates`, `threats` (adds `locked`, a list of the devices in lockdown), `remote_sessions`, `backup_problems` (adds `monitors`), `configuration_failures`. With `jit.view`: `admin_requests`. With `docs.view`: `renewals` (45 days), `contacts`. Admin: `server` (`{email_failed, email_retrying}`) |
| GET | `/search?q=` | `{results: [{type, id, title, subtitle, client_id}]}` |
| GET/PUT | `/settings/{key}` | key in `company`, `tickets`, `rmm`, `client_defaults`, `dashboard`; free-form object. PUT is admin. `company`: `{name, phone, email, website, address}`. `tickets`: `{autoclose_hours}`. `client_defaults`: `{device_approval: automatic|manual}`, the approval mode new clients start with: `manual` on installs set up from 0.1.24, `automatic` on installs that already had clients. `certificates`: `{internal_hosts: bool}`, whether certificate checks may connect to private network addresses (`/certificates/fetch` in psa.md): off on new installs, on for installs that already documented certificates on plainly internal hosts. `sign_in`: `{idle_minutes}` (15 to 10080, default 720): a browser session ends when nobody used the page for this long, and after 30 days in any case. `dashboard`: `{all, client}`, the layouts of the dashboard and of the page of a client for technicians without their own; null or absent is the built-in one. A layout is `{cards: [{id, x, w, h?, opts?}]}` in placing order: column `x` and width `w` of 15, height `h` in steps of 64 pixels, the 16-pixel gap below included (absent: the steps its content needs), and the card's settings `opts` (`rows`, `days`). A technician's own layouts are `dashboard_all` and `dashboard_client` in their `preferences` (`PATCH /me`) |
| GET | `/audit` | filters `client_id, user_id, entity_type, q`. Rows: `ts,user_name,client_name,action,entity_type,entity_id,summary,ip`. Administrators read every entry. Other technicians read entries of their clients about records their role may view: clients for everyone; tickets, replies, materials, time, projects, and canned replies with `tickets.view`; invoices, payments, quotes, agreements, purchases, recurring invoices, products, tax rates, work types, and saved payment methods with `billing.view`; contacts, vendors, documents, files, folders, domains, certificates, and software with `docs.view`; credentials with `credentials.view`; devices and their groups, folders, alerts, patches, policies, scripts, jobs, backups, enrollment tokens, remote sessions, the file library, and recovery keys with `devices.view`; `netbox.*` with `netbox.view`; `jit_*` with `jit.view`. Every other type (technicians, roles, API keys, settings, server backups and updates, ...) is for administrators, and so is `ip` (left out of rows for everyone else) |
| GET | `/activities` | filters `client_id, device_id, user_id, kind (prefix), severity, q`. Rows: `ts,kind,severity (info|success|warning|error),message,device_id,device_name,client_id,client_name,user_name,data` |
| GET/POST | `/api-keys` | GET: your own keys (administrators: everyone's). POST `{name, expires_at?, password}` -> `{id, key}` (shown once). Browser sessions only (API keys cannot make keys). `password` is the account password: 403 code `password_required` when it is missing or wrong. An account without a password (single sign-on only) needs a sign-in in the last 10 minutes instead: 403 code `reauth_required`. `DELETE /api-keys/{id}` |

### Access control

A technician's **role** is a named set of permissions (`GET /roles` returns the catalog). Every role-checked route is
listed in the route table in `server/internal/access/access.go`, with the permission it needs; a write route that is
not listed is for administrators only, and a test fails until it is listed. The built-in roles are Administrator
(everything), Technician (everything except administration and deleting tickets), and Read-only (the `*.view`
permissions and reports).

**Client access**: a technician with `client_access: "selected"` works only with the clients in `client_ids`.
Lists leave other clients' rows out, and the record in the path (`/tickets/12`, `/rmm/devices/7/...`), a
`client_id` in the query string, and a `client_id`/`client_ids` in a JSON body are checked: another client's record
answers 403 `you do not have access to this client`. Records without a client are left out too, except global
knowledge base articles, shared vendors, folders, and files, which these technicians can read but not create, change,
or delete (they belong to every client; a global article may be shown in every client's portal). Their own canned
replies and internal time, which have no client either, stay theirs to change. Permissions that act on every client at once
(`automation.edit`, `admin`), creating clients, and changing the billing catalog every client shares (products,
tax rates, and purchase payment methods; reading it stays open) are not available to these technicians, and the
global NetBox object lists are limited to shared catalog models (manufacturers, device types, ...). Their purchases
must have one of their clients, a vendor on file of that client (or a shared one), and only their clients' part
orders; lines of other clients' part orders on a purchase they can open show no client, ticket, or price.
Administrators always have every client.

**Single sign-on** (OpenID Connect, authorization code with PKCE): the provider's redirect URI is `callback_url`.
A technician already linked to the provider's subject signs in. Otherwise a technician with the same email is
linked when the provider marks the email verified (`email_verified: true`), or does not say (`email_verified`
absent, as with Entra ID) and its domain is in `allowed_domains`; otherwise, with `auto_create` and an allowed
domain, a technician is created with `default_role_id` (never Administrator) and no password. An email the provider
marks as not verified (`email_verified: false`) is refused for linking and creation (`unverified_email`). A
technician already linked to another subject at the same issuer is never relinked (`linked_elsewhere`): an
administrator unlinks it first (`unlink_sso`). Every new link is in the audit log ("Linked to single sign-on
identity ..."). The email is the `email` claim; `upn` and `preferred_username` stand in for a missing one only with
`username_as_email` (on by default for Entra ID, where administrators set user names), and then only for an allowed
domain, never on the strength of `email_verified`. Technicians
who sign in this way skip IT-Kajigger's own two-factor prompt (the identity provider handles it). With
`password_login: "admins"` only administrators can still use a password.

## Devices

`GET /rmm/devices` filters: `client_id`, `q`, `role` (workstation|server), `health` (comma list of healthy,attention,unhealthy,unknown),
`approval` (default approved; `pending`, `rejected`, `all`), `os` (contains), `policy_id` (devices the policy applies to), `folder_id` (the folder and its subfolders; the global level: every device), `tag`, `software` (has title containing),
`missing_software`, `patch` (update id still needed), `group_id`, and booleans (`true`/`false`): `online`, `reboot_pending`, `isolated`,
`maintenance`, `virtual`, `threats`, `alerts`, `patches_pending`, `patches_failed`, `claims` (computers wait to be confirmed as the device; see "Computers that wait to be confirmed"). `sort`: `hostname, client, os, last_seen_at, health, last_user, role, created_at, cpu, mem, disk, patches` (prefix `-` for descending). `cpu`, `mem`, and `disk` sort by the last heartbeat's CPU, memory, and fullest monitored volume; `patches` by pending plus failed updates. Devices without a value sort last either way.

Device row: `id, client_id, client_name, hostname, display_name, description, role, device_type, device_type_detected, type_override,
os_family, os_name, os_version, os_build, arch, domain, manufacturer, model, serial, is_virtual, cpu_model, cpu_cores, ram_bytes, last_user, public_ip, local_ips[], agent_version, last_boot_at,
last_seen_at, online, approval, folder_id (its folder; the client root when it sits there), reboot_pending, health, maintenance_until, maintenance_reason,
in_maintenance, isolation_desired, isolation_actual, isolation_reason, metrics, patch_summary, netbox_object_type, netbox_object_id, tags[],
created_at, open_alerts, claims_waiting, active_threats, av_realtime, av_product, unmonitored_volumes[]` (`unmonitored_volumes`: the names of the
volumes taken out of disk space monitoring on this device, or null; see "Volumes not monitored").

- `device_type` (`laptop`, `desktop`, `tablet`, `server`, or `vm`) is what the device is, for its icon: `type_override` when a technician
  chose one, else `device_type_detected`. Detected, in order: `vm` when `is_virtual`, `server` for the server role, `laptop` when
  the agent reports a laptop chassis (agent 0.1.37 and later; `tablet` for a tablet, agent 0.1.47 and later) or, when it reports none or cannot tell, when the model's name is a laptop line
  (Latitude, EliteBook, ThinkPad, MacBook, and the like), else `desktop`. The type never changes which policies apply; the role does.
- `av_realtime` is null when it is not known: no report, or one that no longer counts (`av_report_overdue` below).
- In `metrics` and `av`, and in the Antivirus page's rows, a value that the device reported with another type than listed is
  left out, and so is an entry of a list without its name, texts, or sizes.
- `metrics`: `{cpu_percent, mem_total, mem_used, uptime_seconds, volumes: [{name,label,fs,total,free}], net_rx_bps, net_tx_bps, logged_in_users[], last_user, reboot_pending, idle_seconds?}`. `idle_seconds` is how long nobody had used the device at the last heartbeat; it is missing when nobody is signed in, when the agent could not tell, and before agent 0.1.49
- `patch_summary`: `{last_scan_at, software_scan_at, last_install_at, pending, approved, failed, rejected, scans?: {os: {state, error?}, software: {state, error?}}}`.
  `last_scan_at` and `software_scan_at` are the last searches for Windows and for third-party updates that every source answered.
  `scans` is the latest search: `state` is `complete`, `incomplete` (what is missing may not be listed; `error` says why; every
  third-party search counts as such while a Chocolatey license or password cannot be read), or `absent`
  (third-party only: the device has no Chocolatey, so its pending, approved, and failed third-party updates were removed). Agents
  up to 0.1.43 do not report it.

`GET /rmm/devices/{id}` adds: `machine_id, mac_addresses[], timezone, last_inventory_at, notes, av, av_reported_at, av_report_overdue, av_report_state, av_last_online_at, av_known_product, av_known_product_at, inventory, policy_version_applied,
isolation_changed_at, isolation_changed_by_name, software_count, patches_pending, patches_approved, patches_failed, jobs_active, open_tickets,
credential_count, connected, safe_mode?, connected_since?, effective_policy: {id (the strongest policy that applies, or null), name, policies (how many apply), agent_version}, folder_path ("Client › Folder › Subfolder"), netbox_url?,
volume_exclusions: [{volume, label, reason, excluded_at, excluded_by_name}]` (the volumes not monitored, below), `claims[]` (below),
`admin_password: {managed, has_password, account, last_rotated_at, due_at, unconfirmed}` (whether a configuration
rotates the device's local administrator password: "Local administrator passwords" under Configurations).

- `inventory.system`: `{bios:{vendor,version,date}, disks:[{model,size,media_type,serial,health}], nics:[{name,description,mac,ips[],gateway,dns[],dhcp,speed_bps}], gpus:[{name,driver_version}], bitlocker:[{volume,protection_status}], tpm:{present,version}, secure_boot, ...}`
- `av`: `{product, status:{am_service_enabled, antivirus_enabled, antispyware_enabled, realtime_enabled, behavior_monitor_enabled, ioav_enabled, nis_enabled, tamper_protected, running_mode, engine_version, product_version, signature_version, signature_updated_at, signature_age_days, quick_scan_at, full_scan_at}, preferences:{...}, other_products:[{name,enabled,up_to_date}], status_error?}`. `status` is null with a `status_error` when Microsoft Defender is installed but does not answer
- `av_reported_at` is when `av` arrived (null: never, or before the server noted it). `av_report_overdue` is true when the next report should have arrived by now: `av` then no longer says how the device is protected. A report counts for two inventory intervals of the device's policy and two hours, and longer for a device that is away (`kept` below)
- `av_report_state`: `current` (nothing is overdue), `kept` (the device was away when the next report was due, and the last one still counted when it was last online: `av` stays the answer for up to 30 days, and after the device is back until it has been connected for two hours in all without a report, over any number of connections), `overdue` (the device should have reported and did not), `waiting` (the same, but it is offline or connected less than two hours ago), `other_product`, or `agent_outdated`. The last two are for agents up to 0.1.43, which do not report while Defender is off: another product is known, or only a newer agent can tell
- `av_last_online_at` is when the device was last online with a report that still counted, when what `av` says is from then: the device is offline, or the state is `kept`. A later connection without a report does not change it. Null otherwise
- `av_known_product` is another antivirus product that `av` cannot name, and `av_known_product_at` when it was last seen (null: in a report without a time): with the state `other_product`, and on a Windows Server whose Defender is not active. Whether it is on is not known. Null otherwise. Where it comes from: docs/agent-protocol.md section 4.4

| Method | Path | Body / notes |
|---|---|---|
| PATCH | `/rmm/devices/{id}` | any of `display_name, description, notes, role, type_override (laptop, desktop, server, vm, or null to follow the detected type), folder_id (a folder of the device's client), client_id, tags[], netbox_object_type, netbox_object_id`. Changing `client_id` without `folder_id` puts the device where a new device of its class would land in the new client |
| DELETE | `/rmm/devices/{id}?uninstall=1` | removes the record; `uninstall=1` also tells a connected agent to uninstall |
| POST | `/rmm/devices/{id}/approve`, `/reject` | pending devices |
| POST | `/rmm/devices/{id}/claims/{cid}/accept`, `/reject`, `/separate` | Needs `devices.manage`. Decides about a computer that waits to be confirmed as this device -> the device as `GET` returns it. 409 when it no longer waits, or for `separate` when it has the device's host name |
| POST | `/rmm/devices/{id}/isolate` | `{reason}` engage lockdown (network isolation). `POST .../release` lifts it. `isolation_actual` follows once the agent applies it |
| POST | `/rmm/devices/{id}/maintenance` | `{hours}` or `{until}` plus `reason`. `DELETE` ends it |
| GET | `/rmm/devices/{id}/volume-exclusions` | The volumes not monitored on this device: `{items: [{volume, label, reason, excluded_at, excluded_by_name}], total}` |
| POST | `/rmm/devices/{id}/volume-exclusions` | Needs `devices.manage`. `{volume, reason}` takes a volume out of disk space monitoring -> `{ok, volume, resolved_alerts}`; again for a volume that is out already, it changes the reason. See "Volumes not monitored" |
| DELETE | `/rmm/devices/{id}/volume-exclusions?volume=E:` | Needs `devices.manage`. Monitors the volume again from the device's next heartbeat -> `{ok, volume}`; 404 when it is monitored already |
| POST | `/rmm/devices/{id}/actions` | `{action, params}` -> `{job_id, online}`. Actions: `reboot {delay_seconds,message}`, `shutdown`, `inventory`, `policy_refresh` (the online device gets its policy again and applies all of it now, runs its configurations again, and BitLocker is tried without the wait after a failure, from a fresh report of the drive; 409 when it is offline or not approved; `job_id` is 0), `patch_scan`, `patch_install {ids?: device_patch ids}` (installs approved patches; `job_id` is 0), `av_scan {scan_type: quick|full|custom, path?}`, `av_update`, `av_threat_action {threat_key, action: remove|quarantine|allow}`, `av_enable {features?: [realtime_protection|behavior_monitoring|ioav_protection|cloud_protection|pua_protection|network_protection], all?: true}` (see below), `software_install {package, version?}`, `software_uninstall {package}`, `software_upgrade {packages[] | all: true}` (Chocolatey ids), `process_kill {pid}`, `list_processes` (job `result.processes: [{pid,name,user,cpu_percent,mem_bytes}]`) |
| POST | `/rmm/devices/{id}/run` | `{script_id, variables?: {NAME: value}, run_as?: system|user, timeout_seconds?}` or ad hoc `{language: powershell|cmd|bash|python, content, name?, run_as?, variables?, files?: {NAME: "<library file ID>"}, timeout_seconds?}` -> `{job_id, online}`. `files` are library file variables (see "File library"), checked like a saved script's. |
| GET | `/rmm/devices/{id}/encryption` | Disk encryption as last reported: `{reported, reported_at, supported, escrow, reason, volumes: [{mount_point, label, volume_type, protection, status, percent, method, locked, auto_unlock, capacity_gb, protectors[], recovery_key_ids[]}], keys: [recovery key rows], readiness, server_checks, can_enable, enable_job}`. Never contains a recovery password. The last four are about turning BitLocker on or resuming it (see below) |
| POST | `/rmm/devices/{id}/bitlocker` | Needs `devices.encrypt`. Turn BitLocker on for the Windows drive, or resume it when its protection is suspended: `{mount_point?: "C:" (default: the Windows drive), encryption_method?: XtsAes128 (default) \| XtsAes256 \| Aes128 \| Aes256, used_space_only?: true, hardware_test?: false}` -> `201 {job_id, online, action: enable \| resume}`. For an offline device the job waits in the queue (`online: false`). See "Turning BitLocker on" below |
| GET | `/rmm/bitlocker/summary` | Windows drives per readiness state, for approved devices whose agent reports readiness: `{ready, suspended, blocked, protected, in_progress, pending_restart, servers, reasons}` (`suspended`: BitLocker is set up, but its protection is off). `servers` has the same counts for servers' drives whatever `role` says, so a list without servers can say how many it leaves out. `reasons` are the agent checks that fail on `blocked` drives, most drives first: `[{id, label, devices}]`. Filters: `client_id`, and `role`, `device_type`, `online` as for the list below (`reason` does not apply) |
| GET | `/rmm/bitlocker/devices` | Windows drives in one readiness state, online devices first. `view`: `ready` (default; every prerequisite met and BitLocker off, or BitLocker set up with its protection suspended), `blocked` (a prerequisite failed), `in_progress` (being encrypted, or waiting for a restart). Filters: `q` (device name, serial, client), `client_id`, `role` (`workstation` or `server`), `device_type` (`laptop`, `desktop`, `server`, or `vm`, as the device's icon shows it), `online` (`true` or `false`), `reason` (the id of an agent check that fails, such as `tpm` or `secure_boot`; a comma list matches any), `limit` (default 25, max 100), `offset`. The page leaves servers out unless `role` is chosen. Row: `id, name, client_id, client_name, online, os_name, agent_version, reported_at, readiness, volume` (the Windows drive from the inventory), `encrypted_by_windows` (the drive's method when Windows encrypted it but nothing protects it yet, else null), `server_checks` (the ones that did not pass; empty for `in_progress`), `can_enable, enable_job: {id, kind, status, error, finished_at} \| null`. See "Turning BitLocker on" below |
| GET | `/rmm/recovery-keys` | Stored BitLocker recovery keys. Filters: `q` (start of the key ID in any case, device name, serial, client), `client_id`, `device_id`, `active` (`1` \| `0`), `orphaned=1` (device record deleted), `limit`, `offset`. Row: `id, device_id, client_id, client_name, device_name, serial, mount_point, volume_label, volume_type, protector_id, active, first_seen_at, last_seen_at, device_exists, device_online`. No passwords |
| POST | `/rmm/recovery-keys/{id}/reveal` | -> `{id, protector_id, mount_point, device_name, recovery_password}`. Not for read-only users. Each call is written to the audit log (`view_secret`, `recovery_key`) and to the device's activity |
| DELETE | `/rmm/recovery-keys/{id}` | Admin. Forget a key that no longer protects a volume (or whose device is gone); 409 while it is in use |
| GET | `/rmm/devices/{id}/software?q=` | One row per app (see Software inventory): `name, version, publisher, install_date, source (registry|choco|appx), package_id, size_bytes, icon_hash, managed, package_version, includes[], duplicates[{name, version}], also[{name, version}], replace` |
| POST | `/rmm/devices/{id}/software/replace` | Needs `devices.run`. `{package, remove: [{name, version}]}` -> `{job_id, online}`: a `software_replace` job that removes the programs, then installs the package (again, when it is installed). See Software inventory |
| POST | `/rmm/devices/{id}/software/failures/clear` | Needs `devices.run` or `devices.manage`. `{job_id}`: takes a failed install, uninstall, or replace off the Software tab and Software inventory. See Software inventory |
| GET | `/rmm/devices/{id}/update-failures` | The device's failing Windows updates with their causes, what the device found, and the repairs so far. See "Windows updates that fail" |
| POST | `/rmm/devices/{id}/update-repairs` | Needs `devices.run`. `{patch_id, repair, then_install?}` -> `{ok, job_id}`: repairs Windows Update on the device. See "Windows updates that fail" |
| GET | `/rmm/devices/{id}/metrics?hours=24` | points `{ts, cpu, mem, disk, rx, tx}` (percentages; rx/tx in bits per second) |
| GET | `/rmm/devices/{id}/threats` | see Threats |
| GET | `/rmm/devices/{id}/policy` | `{policy_id, policy_name, config, policy_config, overrides, layers, sources, antivirus_turns_off, resolved}`: the merged effective policy (see Device folders); `policy_id`/`policy_name` name the strongest policy that applies (null when none does); `antivirus_turns_off` see below |
| POST | `/rmm/policies/{id}/refresh` | Needs `automation.edit`, `devices.manage`, or `devices.run`. The `policy_refresh` action on every online device the policy applies to, among the technician's clients -> `{sent, offline}` (`offline`: devices that get the policy when they connect) |
| POST | `/rmm/devices/{id}/netbox-sync` | find or create the NetBox record now; 409 when NetBox is not configured or the client has no tenant |
| POST | `/rmm/devices/bulk` | `{device_ids[], action, params?, run?}` -> `{done, failed: [{device_id, error}], warnings?: [{device_id, warning}]}`. `action`: any action above, or `run` (with `run` = the body of `/run`), `approve`, `reject`, `isolate {reason}`, `release`, `maintenance {hours, reason}`, `end_maintenance`, `move_folder {folder_id}` (the folder must belong to each device's client; devices of other clients and unknown devices are reported in `failed`), `update_agent {version?}`. A role with any of `devices.manage`, `devices.run`, or `devices.isolate` reaches the endpoint; each action then needs the permission of its single-device route, checked before any device (403 otherwise): `devices.run` for `run` and every job action (`reboot`, `shutdown`, scans, `av_*`, `software_*`, `patch_install`, `process_kill`, ...); `devices.isolate` for `isolate` and `release`; `devices.manage` for `approve`, `reject`, `maintenance`, `end_maintenance`, `move_folder`, and `update_agent`. Audited as `bulk` once per client, with the client, the action or script name, and the devices it was done to (names in the summary, ids in `meta.device_ids`) |
| crud | `/rmm/groups` | saved device searches: `name*, description, filters (object of the GET /rmm/devices query parameters), shared`. Use `?group_id=` on the device list |

### Computers that wait to be confirmed

An agent that enrolls as a known device without proving that it holds the device's key (after the agent was
installed again without it, for example) waits for a technician, and the device stays as it is (docs/agent-protocol.md, section 1.1). `claims[]` on the
device lists the ones that wait, newest first:

`{id, hostname, address, agent_version, created_at, last_seen_at, connected, held_key_until, can_separate, isolated, facts: [{field, known, claimed, match}]}`

- `field` is `hostname`, `serial`, `model`, `os`, `domain`, or `address`; `known` is the device's value, `claimed` the
  waiting computer's, and `match` is `same`, `different`, or `unknown` (one of them is empty). The server sees the
  address itself; the rest is what the computer reports.
- `held_key_until`: the computer offered a key this device had until then; null when it did not.
- `can_separate`: the host names differ, so the computer can become a device of its own.
- `isolated`: whether the computer says that it is in lockdown; null while it is not connected. The lockdown of the device
  (`isolation_desired`) does not reach a computer that waits.

`accept` makes the waiting computer the device: its key replaces the device's, the agent connected until then is
disconnected, and open remote sessions and Ghost Shell workspaces end. The device's `approval` and lockdown do not
change. Its antivirus report is dropped: until the accepted agent sends one, `av_report_overdue` is true, and
`av_report_state` is `waiting` at first, then `overdue` two hours after it connected, or `agent_outdated` for an agent up
to 0.1.43, which raises no alert. The reported states of its configurations are dropped as well (`configurations_reported_at`
is null until the accepted agent reports; BitLocker parts stay), and its missing updates count as missing from now on. Stored
local administrator passwords stay `current`: they are those of the computer before until the accepted one rotates its own.
`reject`
turns the computer away. `separate` lets it enroll as a device of its own. The first decision about a computer counts;
any later one gets `409` with a message that names who decided and what ("Alex already rejected this computer, so your
decision was not applied; reload the page").

At most 5 computers wait for a device, at most 3 of them from one source address.

A device with waiting computers has one open alert of kind `enroll_claim`: `moderate`, or `major` while the device's own
agent is connected, or when the device is in lockdown and a computer that waits is not or is not connected. It follows a
lockdown that is ordered or released meanwhile; the severity does not go down again. It resolves when the last one is
decided or gives up (7 days without contact). Activity kinds:
`device.claim_waiting`, `device.claim_accept`, `device.claim_reject`, `device.claim_separate`. `device.uninstalled` says
that an agent was uninstalled and until when a new installation on that computer is recognized.

A device that is ordered to be in lockdown gets the critical alert `lockdown_lost` (kind `lockdown`) when its computer may
be out of it: its agent was uninstalled, or a new device of the client seems to be the same computer, by its serial number
or machine ID (docs/agent-protocol.md, section 1.1, "Lockdown"). `data.other_device_id` and `data.other_device_name` then
name the new device. In maintenance the alert waits until the end of it.

### Volumes not monitored

A technician can take one volume of one device out of disk space monitoring, such as a USB backup disk that is always
nearly full or an archive volume that is full by design. Every `disk_free` condition then skips that volume on that device;
the device's other volumes are checked as before.

- `volume` is the volume's `name` from the device's heartbeat `metrics.volumes`: its mount point without a trailing
  separator (`C:`, `E:`, `D:\Mounts\Archive`, `/srv/backup`). Matching ignores case and a trailing `\` or `/`. A mount point
  rather than a disk or volume ID, so a rotating set of backup disks on one drive letter needs one entry, and a volume
  can be taken out while it is unplugged. When the volume is in the last heartbeat, the server stores the agent's spelling
  of the name and its `label`.
- `reason` is required (at most 300 characters). It is shown on the device page.
- Taking a volume out resolves the device's open `disk_free` alerts about it, whatever the condition's `auto_reset`:
  those whose `data.volume` names it, and older ones whose message starts `Volume <name> has`. Their tickets get a reply.
  `resolved_alerts` says how many.
- Each change is written to the audit log (`stop_monitoring` or `resume_monitoring`, entity `device`) and to the device's
  activity (`device.volume_monitoring`).
- The device list's disk meter in the UI counts only monitored volumes. The performance history (`/metrics`) is unchanged.

### Turning BitLocker on

The agent's `encryption` inventory carries `readiness` for the Windows drive (agents with the `bitlocker_enable`
capability; see `docs/agent-protocol.md`, section 3):

```json
{ "mount_point": "C:", "state": "ready | blocked | protected | in_progress | pending_restart", "ready": true,
  "policy_method": "XtsAes256", "policy_used_space_only": false,
  "checks": [ { "id": "tpm", "label": "TPM", "status": "pass | warn | fail | info", "detail": "TPM 2.0 is ready.", "fix": "..." } ] }
```

The agent checks the Windows edition, the drive's state, the TPM, the firmware mode, Secure Boot, a separate system
partition, the Windows Recovery Environment, BitLocker group policy, a bootable disc in a CD or DVD drive, and a
pending restart. `fail` stops BitLocker;
`warn` does not. `policy_method` and `policy_used_space_only` are present when group policy on the device decides them.

A drive BitLocker is set up on whose protection is suspended (fully encrypted, protection off, a TPM protector) is
`blocked` to its agent, since it cannot be turned on again. This API answers with `state: "suspended"` for it instead:
the drive can be resumed. Its `checks` are then the drive's own (`os_volume`, a warning) and, when they fail or warn,
the agent's `tpm` and `pending_restart` checks as warnings.

`server_checks` uses the same shape for what this server adds: the device is approved, its agent can turn BitLocker on
(or resume it) and is not in safe mode, its policy stores recovery keys here (`agent.escrow_recovery_keys`), and no
`bitlocker_enable` or `bitlocker_resume` job is already queued or running. For a suspended drive the key storage check
asks instead whether a recovery key for the drive is stored here. An offline device does not fail the `agent` check:
its status is `info`, and its text says that the request waits in the queue. `can_enable` is true when `readiness.ready`
is true or the drive is suspended, and no server check failed. `enable_job` is the newest `bitlocker_enable` or
`bitlocker_resume` job (`id, kind, status, error, result, payload, created_at, started_at, finished_at, expires_at,
created_by_name`) or null.

The BitLocker page lists the same rows across devices (`GET /rmm/bitlocker/devices`): `view=ready` is every Windows
drive that is `ready` or `suspended`, with this server's checks that did not pass per row, so a drive can be started
from the list with the same request as from the device.

`POST /rmm/devices/{id}/bitlocker` repeats every check and answers `409` with the first failure, or `400` for a drive
that is not the Windows drive, an unknown method, or a method or encryption type that differs from group policy. It
queues a `bitlocker_enable` job (times out after 10 minutes), writes `bitlocker_enable` to the audit log, and logs
`device.bitlocker_enable` on the device's activity. A device has at most one such job at a time, `bitlocker_resume`
included.

For a suspended drive the same request queues `bitlocker_resume` instead (times out after 5 minutes; audit action
`bitlocker_resume`, activity `device.bitlocker_resume`), and the answer says `action: "resume"`. It needs a recovery
key for the drive stored here, since resuming adds none. `encryption_method`, `used_space_only`, and `hardware_test`
do not apply: nothing is encrypted.

**Offline devices.** The request is accepted for an offline device whose last report passed every check (or showed the
drive suspended): the job waits in the queue for up to 30 days and is sent when the device connects (`online: false`
in the answer; the job expires after that, and canceling it takes it out of the queue). Nothing is trusted from the old
report: the agent runs every check again when the job arrives, and still sends the recovery key here before it encrypts
anything. What cannot be asked of a device that is not connected is asked when the job is sent: an agent in safe mode
or without the capability, or a policy that stopped storing recovery keys meanwhile, fails the job with that reason
and nothing is sent. A job queued by a configuration never waits like this (it expires after 15 minutes, and the
configuration asks again when the device is back).

When the last inventory shows that Windows already encrypted the drive but nothing protects it yet ("waiting for
activation": `status: "fully_encrypted"`, `protection: "off"`, no protectors), turning BitLocker on only protects it:
the drive keeps its method, `encryption_method`, `used_space_only`, and `hardware_test` are ignored (the job is queued
with the drive's own method and no hardware test), and there is nothing to encrypt or restart. The job succeeds only
once the drive reports protection on (the agent switches the protectors on after adding the TPM; see the protocol).

The agent adds a recovery password and sends it to the server, which seals and stores it (a row in `/rmm/recovery-keys`,
`volume_type: "os"`) and logs `device.recovery_key_stored` before it confirms. Encryption starts only after that
confirmation; without it the agent removes the new key again and the job fails. While the drive is encrypted the agent
reports the `encryption` section every two minutes.

## Jobs

`GET /rmm/jobs` filters `device_id, client_id, script_id, status` (`active` = queued/sent/running, or a comma list), `kind`, `source`, `q`.
Row: `id, device_id, device_name, client_id, client_name, kind, name, status (queued|sent|running|success|failed|timeout|canceled|expired),
source (manual|policy|schedule|condition|system), script_id, run_as, created_at, not_before, sent_at, started_at, finished_at, exit_code, error, timeout_seconds, created_by_name`.
`GET /rmm/jobs/{id}` adds `output` (text, grows while running; poll every 1-2 s until the status is final), `result` (object), `note`, `payload`, `device_online`.
`note` (text or null) names custom fields a script ran without (see Custom fields), or says why a `patch_scan` left out
third-party updates.
`POST /rmm/jobs/{id}/cancel`.

A job sent to a device that went away before its agent said it started goes back to `queued` and waits for the
device until it expires (7 days for manual runs). A started job with no result `timeout_seconds` plus 15 minutes after
it started becomes `timeout` ("no result was received from the agent"); if the agent sends the result later (after a
sleep or a lost connection it sends it again on reconnecting), the job takes that result after all.

A job is not sent without a secret it needs. When a stored value does not open (the server's master key changed), or a
secret script variable was renamed or is no longer secret since the job was queued, the job becomes `failed` with an
`error` that names the value: `the value of PASSWORD could not be read`, `the password of the package source corp could
not be read`. The same goes for the Chocolatey license and for a secret custom field the script names. When the
database does not answer while a job is being sent, the job goes back to `queued` with `not_before` a minute later, or as
soon as the database answers again.

Jobs that reach Chocolatey's community repository (`software_install`, `software_upgrade`, `software_replace`, and
`patch_scan`, whose `choco outdated` asks it about every installed package) take turns per internet line, since the
repository turns downloads away (HTTP 429) when many come from one address at once. A device's line is its
`public_ip`, the public address its agent last connected from (behind a trusted proxy, the address the proxy names).
A device whose agent connects from a private address (on the server's own network, or through a proxy the server does
not trust) has no `public_ip` and shares one line with its client's other devices without one. The first job on a line
runs at once; each later one gets `not_before` 30 seconds after the one before (2 minutes once a job on that line
failed with a 429 in the last 2 hours), plus up to 10 random seconds, and stays `queued` until then. The more devices
share a line, the longer it is. Other jobs are not held.

## Scripts

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/scripts` | filters `q, category, language, archived=1`. Row: `id, name, description, category, language, os, default_run_as, timeout_seconds, variables, builtin, updated_at, updated_by_name, runs_30d, last_run_at` |
| GET | `/rmm/scripts/{id}` | adds `content` |
| POST / PATCH | `/rmm/scripts`, `/rmm/scripts/{id}` | `name*, description, category, language (powershell|cmd|bash|python), os (windows|linux|macos|any), content, default_run_as (system|user), timeout_seconds (5-86400), variables` |
| DELETE | `/rmm/scripts/{id}` | archive; `POST .../restore` |
| GET | `/rmm/scripts/{id}/versions` | previous contents: `id, content, created_at, created_by_name` |

`variables`: `[{name (environment variable name: letters, digits, underscore), label, type: string|integer|decimal|checkbox|date|dropdown|ip|secret, default, required, options[] (dropdown)}]`.
The run dialog renders these as a form; values are sent as `variables: {NAME: "value"}` (checkbox as `"true"`/`"false"`).

The `default` of a `secret` variable is sealed when the script is saved and read back as `__kajigger_secret_set__`
(send that back to keep it; `""` clears it); a run that gives no value uses it, except ad hoc code (a test run from the
editor), which has to be given the value. Secret values are sealed when a run, task, or policy stores them, and opened
only when the job is sent to the agent,
only for variables the script declares `secret`. A value sent by a client that starts with `kjsealed:` (the stored
format) is refused with 400 in runs, tasks, and policies, so a sealed value copied from elsewhere (a database dump, a
backup) cannot be opened through a script.

Scripts that run as jobs also get the device's custom field values as environment variables, and set them by printing
`KJ-FIELD` lines (see Custom fields). The check-and-fix scripts of a configuration do neither.

Scheduled tasks (`/rmm/tasks`, crud): `name*, script_id*, targets: {all, client_ids[], device_ids[]}, schedule, run_as, variables: {NAME: value}, enabled`. Rows add `script_name, last_run_at`.

## Policies

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/policies` | Row: `id, name, description, device_class (all|windows_workstation|windows_server|linux|macos), parent_id, parent_name, enabled, version, updated_at, devices (approved devices it applies to), assignments (folder levels that list it), global (the global level lists it), children` |
| GET | `/rmm/policies/{id}` | adds `config` (what this policy sets), `effective` (merged with ancestors), `parent_effective` (what it would inherit), `inherited_sections[]`, `assignments: [{folder_id, kind, client_id, folder_name, position, level_policies}]` |
| POST / PATCH | `/rmm/policies`, `/rmm/policies/{id}` | `name*, description, device_class, parent_id, clear_parent, config, enabled` -> `{id}`. Parent must have the same device class. A policy assigned to folders (or the default folders) keeps its device class |
| DELETE | `/rmm/policies/{id}` | 409 while other policies inherit from it. Folders that list it lose it |
| POST | `/rmm/policies/{id}/duplicate` | `{name?}` -> `{id}` |

A policy of class `all` applies to every device; any other class applies to devices of that class only (`windows_server` is a Windows
device with the server role). Policies reach devices through device folders (below).

A policy stores only what it sets. A policy with a parent is its ancestors merged root-first: objects merge key by key; lists whose
items have an `id` (conditions, scripts, software.packages) merge by id, so a child overrides an inherited item by repeating its id
(set `"disabled": true` to switch an inherited item off); other lists are replaced. The editor should show, per section, whether the
value is inherited or overridden, with a "revert to inherited" action that deletes the key from `config`.

### Device folders

Every client has a tree of device folders under its root, and one global level sits above all clients. Every level (the global level, a
client root, a folder) has an ordered list of policies. A device sits in one folder of its client (its root when nothing else). Its
effective policy merges, weakest first:

1. the global level, then the client root, then each folder down to the device's own;
2. within one level, the list from the bottom up, so the policy listed first wins over those below it;
3. the device's own `policy_overrides` last.

Only enabled policies of the device's class (or `all`) apply. A level with `replace_inherited` ignores every level above it for a device
that gets at least one policy from it (a level with no policy for that device's class does not replace anything). Each applied policy
contributes its parent chain. Merging is setting by setting, with the same rules as policy inheritance: objects key by key (ASR rules
per rule, patch approvals per category), lists of items with an `id` item by item (a stronger level's item replaces a weaker one with the
same id, so duplicated policies share ids and the stronger copy wins), other lists and plain values replaced whole by the strongest level
that sets them. The agent receives one merged policy (docs/agent-protocol.md section 4), so nothing changes for it.

`GET /rmm/devices/{id}/policy` shows where each setting came from. `layers` lists every policy on the device's folder path, strongest
first: `{kind (global|client|folder|overrides), folder_id, folder_name ("All clients", "Client", "Client › Folder"), policy_id,
policy_name, position, applied, reason? (disabled|other_class|replaced)}`; a device with overrides has them as layer 0. `sources` maps
each setting path to the index of the layer that supplied it: `patching.defer_days`, `antivirus.asr_rules.<guid>`, `conditions[<id>]`
for items of id lists, `third_party.exclude` for a whole list.

New devices land in the folder whose deployment ID they were installed with (or their enrollment token's folder), else in the
deepest folder of their client whose `auto_classes` lists their class (the first in tree order among equals), else in the client
root. Existing devices never move on their own.

Every client root and folder has a deployment ID (`deploy_id`, a GUID that never changes and is not a secret), which the install
command passes to the agent (docs/agent-protocol.md section 1).

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/device-folders?client_id=` | The global level and every client's folders (or one client's): `id, client_id, client_name, parent_id, kind (global|client|folder), name, position, replace_inherited, auto_classes[], policies: [{id, name, device_class, enabled}] (top first), devices (approved devices directly in it)` |
| POST | `/rmm/device-folders` | `{parent_id* (a client root or folder), name*, replace_inherited?, auto_classes?, policy_ids?, position?}` -> `{id}`. Names are unique among siblings; at most 8 levels below a client root |
| PATCH | `/rmm/device-folders/{id}` | any of `name, parent_id (within the same client), position (among siblings), replace_inherited, auto_classes, policy_ids (the whole ordered list, at most 20)`. The global level has only `policy_ids` (technicians limited to some clients cannot change it); a client root has `policy_ids` and `replace_inherited` |
| DELETE | `/rmm/device-folders/{id}` | Its devices (and enrollment tokens) move to the parent folder. 409 while it has subfolders; roots cannot be deleted. Its deployment ID stops working; agents keep their client's |
| GET | `/rmm/device-folders/{id}/install` | `devices.manage`. For a client root or folder (404 for the global level): `{folder_id, kind (client|folder), name, deploy_id, client_id, client_name, device_approval, install_command, reinstall_command, manual_command, download_url, agent_published, plain_http}`. `install_command` changes nothing on a computer where the agent is already installed; `reinstall_command` (the same with `-Force`) replaces it there and enrolls it again with this server and ID. `manual_command` always installs. The Add device dialog |
| POST | `/rmm/device-folders/{id}/devices` | `{device_ids[]}` (1-1000, all of the folder's client) -> `{moved}`. `devices.manage` |
| GET / PUT | `/rmm/folder-template` | The default structure every new client gets (administrators): `{folders: [{id?, name, replace_inherited, auto_classes[], policy_ids[], policies?, children: [...]}]}`; PUT replaces it (at most 100 folders) |
| POST | `/rmm/folder-template/apply` | `{client_ids? (empty: every active client), place_devices?}` -> `{clients, folders_created, devices_placed}`. Adds the template folders a client does not have yet (matched by name under the same parent; existing folders are left alone). `place_devices` also moves devices sitting in a client's root to where a new device of their class would land |

Folder structure and policy lists need `automation.edit`; moving devices needs `devices.manage`. A new client gets its root and the
template's folders from the database itself (trigger on `clients`), whichever way it is created.

Policy `config` (every key optional):

```jsonc
{
  "agent": { "heartbeat_seconds": 60, "inventory_minutes": 60, "threat_poll_seconds": 60, "escrow_recovery_keys": true },
                                       // heartbeat_seconds: at least 15 (400 below that)
  "tray": { "enabled": true, "help_request": true, "company_name": "", "support_phone": "", "support_email": "" },
  "conditions": [
    { "id": "cpu-high", "name": "High CPU usage", "type": "cpu", "params": { "threshold": 90, "duration_minutes": 15 },
      "severity": "moderate",            // none | minor | moderate | major | critical
      "auto_reset": true, "notify": true, "create_ticket": false, "run_script_id": 0, "disabled": false }
  ],
  "scripts": [ { "id": "s1", "name": "Weekly cleanup", "script_id": 1, "schedule": { /* Schedule */ }, "run_as": "system", "variables": { "DAYS": "7" }, "disabled": false } ],
  "software": { "packages": [ { "id": "p1", "package": "googlechrome", "name": "Google Chrome", "action": "install", "version": "", "disabled": false } ] },
  "third_party": { "enabled": false, "mode": "all | managed | manual", "schedule": { /* Schedule */ }, "exclude": ["packageid"],
    "proxy": { "address": "", "port": 0 } },   // see "Chocolatey proxy" below
  "patching": {
    "enabled": true, "scan_schedule": { /* Schedule */ }, "install_schedule": { /* Schedule */ },
    "approvals": {                       // approval by category; see "Patching" below
      "security_critical": "approve", "security_important": "approve", "security_moderate": "approve", "security_low": "manual",
      "security_unspecified": "approve",  // approve | manual | reject | severity (Follow severity)
      "critical_updates": "approve", "rollups": "manual", "updates": "manual", "service_packs": "manual", "tools": "manual",
                                          // approve | manual | reject | severity
      "feature_packs": "manual", "upgrades": "manual", "drivers": "reject", "definitions": "approve",   // approve | manual | reject
      "optional": "manual",               // category | manual | reject
      "critical": "approve", "important": "approve", "moderate": "approve", "low": "manual", "unspecified": "manual"
                                          // the severity settings: approve | manual | reject
    },
    "defer_days": 3,
    "reboot": { "mode": "none | if_required | force", "delay_minutes": 30, "message": "" }
  },
  "antivirus": {
    "manage": true, "realtime_protection": true, "behavior_monitoring": true, "cloud_protection": "advanced | basic | disabled",
    "sample_submission": "safe | all | never | prompt", "pua_protection": "enabled | audit | disabled",
    "network_protection": "enabled | audit | disabled", "controlled_folder_access": "enabled | audit | disabled",
    "scan_archives": true, "scan_removable_drives": false, "scan_network_files": false, "scan_email": false,
    "quick_scan": { "enabled": true, "time": "12:00" }, "full_scan": { "enabled": true, "day": "sunday", "time": "02:00" },
    "signature_update_hours": 4, "cpu_load_percent": 50,
    "exclusions": { "paths": [], "extensions": [], "processes": [] },
    "threat_actions": { "low": "quarantine", "moderate": "quarantine", "high": "quarantine", "severe": "remove" },   // quarantine | remove | allow
    "asr_rules": { "<rule guid, lowercase>": "block | audit | warn | off" },   // attack surface reduction; unlisted rules are not managed
    "asr_allow_own_programs": true,  // default true: while the prevalence rule (01443614-...) is block or warn, exempt the agent's and ITKJ Remote's folders from it
    "defender_alerts": true,  // default true: the av_health condition alerts when Defender is off, silent, or out of date and no other antivirus is active, and when the antivirus report is overdue (server only)
    "on_threat": { "lockdown": "never | severe | high | any", "create_ticket": true, "alert_severity": "critical" }
  },
  "lockdown": { "allow": ["203.0.113.10", "10.0.0.0/8", "dc01.corp.local"], "allow_dns": true, "allow_dhcp": true, "message": "..." },
  "desktop_preview": { "enabled": false, "interval_minutes": 5, "notify_user": false, "keep": 1 },
      // pictures of the console screen (see Desktop previews below); interval 2-60 minutes, keep 1-12
  "agent_update": {
    "auto": true,                 // automatic agent updates; false = only "update now" changes the version
    "pin_version": "",            // "0.1.6" keeps devices on exactly that version (moving up or down to it)
    "window": { "enabled": false, "days": [1, 2, 3, 4, 5], "start": "01:00", "end": "05:00" }
        // when automatic and pinned updates may start, in device local time; days 0 = Sunday, empty = every day;
        // start later than end means a window across midnight that belongs to the day it starts on
  }
}
```

`Schedule`: `{ "type": "interval", "every_minutes": 60 }` (5 minimum) | `{ "type": "daily", "time": "HH:MM" }` |
`{ "type": "weekly", "days": [0-6, 0 = Sunday], "time": "HH:MM" }` | `{ "type": "monthly", "day_of_month": 1-28 (0 = last day), "time": "HH:MM" }` |
`{ "type": "once", "at": "RFC 3339" }` | `{ "type": "onboarding" }` (once, when a device first gets the policy) | `{ "type": "manual" }`. Times are device-local.

A device that is offline (or in maintenance mode) at a scheduled time makes up the run once when it reconnects: a
scheduled script or task runs then, however late, and a `once` schedule within 7 days of its time. A daily, weekly, or
monthly schedule's first run on a device is made up only within a day. Install windows (`patching.install_schedule` and
`third_party.schedule`) are made up only within a day of their time: a laptop that was off all weekend does not install
updates, and restart, on Monday morning; it waits for the next window.

Condition types and `params`:

| type | params | meaning |
|---|---|---|
| `cpu` | `threshold` (%), `duration_minutes` | CPU at or above threshold for the duration. The duration counts readings of one connection: it starts over when the device reconnects or the server restarts (also for `memory`) |
| `memory` | `threshold` (%), `duration_minutes` | |
| `disk_free` | `threshold_percent`, `threshold_gb` (optional), `volume` (optional, e.g. `C:`) | any matching volume at or below the free threshold. Skips volumes not monitored on the device (see "Volumes not monitored"). The alert's `data.volume` names the volume |
| `offline` | `duration_minutes` | device not connected for the duration (one per policy), counted from `last_seen_at`: while the device is offline, that is when the server last heard anything from it, also after its last heartbeat |
| `reboot_pending` | `duration_hours` | a restart pending for the duration, counted from when the device first reported it (`devices.reboot_pending_since`), across disconnects and server restarts |
| `uptime` | `threshold_days` | |
| `av_health` | `max_signature_age_days` | Defender disabled, not running, not answering, in passive mode, real-time protection off, or definitions too old, while Windows reports no other active antivirus. Also when a Windows device's antivirus report is overdue or never came (`av_report_state` is `overdue`), once the device has been connected for two hours. Never while another product is known (`av_known_product`). Never when the policy sets `antivirus.defender_alerts` to false |
| `patch_failed` | `min_severity` (`unspecified`, `low`, `moderate`, `important` default, `critical`) | an update rated `min_severity` or higher failed to install, rated as a policy's Approval by severity rates updates (an unrated security update counts as `important`, an unrated critical update as `critical`; third-party updates are `unspecified`). The message lists the failed updates with their reasons, and `data.updates` holds them (`id, kind, update_id, kb, title, severity, error`, up to 25). An open alert follows the list as it changes, and resolves when none is left. |
| `service` | `name`, `state` (`stopped`), `duration_minutes` | Windows service not running (checked by the agent) |
| `process` | `name`, `state` (`running`|`not_running`), `duration_minutes` | (checked by the agent) |
| `event_log` | `log`, `source`, `event_ids[]`, `count`, `window_minutes` | (checked by the agent) |
| `script` | `script_id`, `every_minutes` (5-1440, default 60), `when` (`exit_nonzero` default, `exit_code` with `exit_codes[]`, `output_contains` or `output_missing` with `text`) | runs the check script on the interval (job source `condition`); the result raises or resolves the alert, with the script's last output line as the message. Timed-out or canceled runs change nothing. A run that was not sent, or that did without a custom field it reads, changes nothing either: it opens a separate `minor` alert "Check has no result: ..." (`condition_key` `no-result:cond:<id>`) with the reason, without a ticket, script, or notification. The next result closes it. |
| `custom_field` | `field` (a device field key, or `client.<key>` for the client's), `operator` (`is_empty`, `is_not_empty`, `equals`, `not_equals`, `contains`, `not_contains`, `greater_than`, `less_than`, `within_days`), `value`, `days` | checked on each heartbeat and right after the device's fields change. `within_days` is met for dates within `days` from today and for past dates. Secret fields can't be compared. |

### Attack surface reduction rules and per-device overrides

`GET /rmm/asr-rules` returns Microsoft's rule catalog: `id` (GUID), `name`, `description`, `category`, `standard` (one of Microsoft's
standard protection rules), `warn_supported`, `note`. A policy sets rules in `antivirus.asr_rules`; a rule that is not listed is
inherited from the parent policy or, with no parent, left as it is on each device. Unknown GUIDs are accepted (Microsoft adds rules).

A device can override parts of its policy: `PATCH /rmm/devices/{id}` with `policy_overrides`, a partial policy config limited to the
sections `antivirus`, `lockdown`, `tray`, `agent`, `patching`, `third_party`, and `agent_update` (send the whole overrides object each time; `{}` clears it).
It is merged over the device's effective policy with the same rules as policy inheritance, and pushed to the agent at once.
`GET /rmm/devices/{id}` returns `policy_overrides`, and `av.asr_rules: [{id, action}]` and `av.asr_exclusions: [{id, paths}]`
(per-rule exemptions) with what the device reports.
`GET /rmm/devices/{id}/policy` returns `config` (effective, overrides included), `policy_config` (the policy alone), and `overrides`.

### Desktop previews

A policy's `desktop_preview` section makes the agent send a small picture of the console session's screen every
`interval_minutes` (docs/agent-protocol.md section 13). Off by default. Nothing is taken while nobody is signed in at
the console, the session is locked, or the sign-in screen or a UAC prompt is showing; remote desktop sessions are
never captured. The server keeps the newest `keep` previews per device (default 1), never longer than 24 hours, and
deletes them all as soon as the device's policy turns previews off. The routes need the `desktop_preview.view`
permission ("See desktop previews"), which only administrators have until it is added to a role.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/devices/{id}/desktop-preview` | `{enabled, interval_minutes, notify_user, keep, online, supported (null while offline; false when the agent is too old), agent_version, state, items, pending_since}`. `state`: the agent's last report `{status: ok\|no_user\|locked\|disabled\|failed, message, user, reported_at}` or null. `items` (newest first, no pictures): `{id, captured_at, received_at, width, height, user, requested_by_name}`. `pending_since`: a Capture now still waiting for its answer. With previews off, deletes whatever was kept and returns `enabled: false` |
| GET | `/rmm/devices/{id}/desktop-preview/{pid}/image` | The JPEG (`Cache-Control: private, no-store`). The first picture a technician opens for a device in each quarter hour is audited (`desktop_preview.view`) |
| POST | `/rmm/devices/{id}/desktop-preview/capture` | Capture now -> `{request_id, requested_at}`. 400 when previews are off, 409 when the device is offline, waiting for approval, or its agent cannot take previews, 429 within 10 seconds of the last one. Audited (`desktop_preview.capture`) |

## File library

Files that devices receive: installers, tools, configuration files (design: `docs/plans/file-library.md`; the agent
side is section 15 of `docs/agent-protocol.md`). Each file has numbered versions; one is current, and devices get the
current one. Each file is available to all clients or to chosen clients; devices of other clients never get it.

Permissions: reading the library and each file's devices needs **View devices** (`devices.view`). Uploading, adding
versions, making a version current, changing a file, and deleting need **Manage the file library** (`library.edit`),
which acts across clients, so technicians limited to selected clients never have it. Downloading a version's content
needs `library.edit` or **Run on devices** (`devices.run`). Send now needs `devices.run`. Technicians limited to
selected clients see files available to all clients or to one of their clients.

File row (`GET /rmm/library`, and the top of `GET /rmm/library/{id}`):

```json
{ "id": 12, "name": "Acme installer", "file_name": "setup.exe", "description": "", "all_clients": false,
  "clients": [{ "id": 3, "name": "Acme" }], "hidden": false, "is_zip": false, "unpack": "none", "unpack_path": null,
  "current_version": { "id": 40, "version": 3, "size": 734003200, "sha256": "<hex>", "original_name": "AcmeSetup.exe",
                       "note": "", "created_at": "...", "uploaded_by_name": "Pat", "current": true,
                       "signature": null, "virustotal": null, "zip": null },
  "version_count": 3, "used_by_count": 2, "devices": { "present": 40, "pending": 3, "failed": 1 },
  "created_at": "...", "created_by_name": "Pat", "updated_at": "...", "updated_by_name": "Pat" }
```

- `file_name` is the name on the device: a file in `<IT folder>\Library`, or for an unpacked archive the folder name
  there. Letters, digits, spaces, and `._-()+,` only (nothing a script interpreter would read as syntax), no leading or
  trailing space, not ending in a dot,
  not a reserved device name, at most 120 characters; unique across the library (case ignored).
- `is_zip`: the current version is a zip archive (read from its content, not its name). `unpack` is `none` (keep the
  file as it is), `library` (unpack into `<IT folder>\Library\<file_name>`), or `folder` (unpack into `unpack_path`).
  Only a zip file may have `unpack` other than `none`; a file whose `unpack` is not `none` may only get zip versions.
- `unpack_path` (`folder` only): a path with the IT folder's rules (see "IT folder" below), not inside `Library`;
  unique across the library and not inside or around another file's `unpack_path` (case ignored).
- `hidden`: only SYSTEM and Administrators can read it on devices (scripts that run as the signed-in user cannot).
- `signature`: the Authenticode signature the first device that checked the version reported:
  `{ status: "valid" | "unsigned" | "invalid" | "untrusted", signer, device_id, device_name, reported_at }`.
- `virustotal`: null when no VirusTotal key is set (Administration › Settings › VirusTotal), otherwise
  `{ state: "pending" | "found" | "not_found" | "unavailable", reason, malicious, suspicious, harmless, undetected,
  fetched_at, link, flagged }`. Only the SHA-256 is sent to VirusTotal. `flagged` is true when `malicious` or
  `suspicious` is at least 1. `not_found` (never seen) is not the same as clean.
- `zip` (zip versions): `{ entries, unpacked_size, problem }`. `problem` names what makes the archive unsafe to unpack
  (below); such a version can only be kept as a file.
- `devices`: what agents reported: the file at the current version (`present`); waiting, downloading, or at an older
  version (`pending`); and `failed`. Devices that should have it but have not reported it yet are not counted here; the
  file's devices list shows them as `pending`.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/library` | `q` (name, file name, description, SHA-256 prefix), `client_id` (files available to that client), `limit`, `offset`, `sort` (`name`, `file_name`, `size`, `updated_at`, `-` for descending). |
| GET | `/rmm/library/{id}` | The row plus `versions` (newest first, each shaped like `current_version`) and `used_by: [{ kind: "policy" \| "script" \| "task" \| "configuration", id, name, detail }]`. |
| POST | `/rmm/library/uploads` | Starts an upload: `{ name, size, expected_sha256? }` -> 201 `{ id, chunk_size, received: 0, size, expires_at }`. 413 `TooLarge` over 4 GiB; 507 `InsufficientStorage` when the server's disk would keep less than 2 GiB free. `expected_sha256` (a vendor's published hash) makes the upload fail when the content differs. |
| GET | `/rmm/library/uploads/{uid}` | `{ id, received, size, expires_at }`, to resume. Only the technician who started it. |
| PUT | `/rmm/library/uploads/{uid}?offset=n` | The next chunk as the raw body (`application/octet-stream`), at most `chunk_size` (8 MiB) bytes, `offset` equal to `received` (409 `WrongOffset` with `received` otherwise). -> `{ received }`. An upload not finished within 24 hours of its last chunk is deleted. |
| DELETE | `/rmm/library/uploads/{uid}` | Cancels it. |
| POST | `/rmm/library` | `{ upload_id*, name*, file_name?, description?, all_clients, client_ids[], hidden?, unpack?, unpack_path?, note?, confirm_flagged? }` -> 201 the file with its first version. `file_name` defaults to the uploaded name (cleaned). The server checks the whole upload: size, SHA-256 (and `expected_sha256`), and for a zip every entry (below). 422 `ZipRefused` names the first entry it refused and why; 409 `Flagged` with the `virustotal` result when VirusTotal flags it and `confirm_flagged` is not true. A refused setting, archive, or flag keeps the upload, so the same `upload_id` can be sent again; a SHA-256 other than `expected_sha256` discards it. |
| PATCH | `/rmm/library/{id}` | `name, file_name, description, all_clients, client_ids, hidden, unpack, unpack_path`. Devices follow at their next policy refresh (a renamed file is placed under the new name and the old one removed). |
| DELETE | `/rmm/library/{id}` | 409 `InUse` with `used_by` while a policy, script, scheduled task, or configuration (a wallpaper part) names it. Devices delete it at their next sync. |
| POST | `/rmm/library/{id}/versions` | `{ upload_id*, note?, make_current? (default true), confirm_flagged? }` -> 201 the version. 409 `Flagged` (the upload is kept) when it is to be made current, VirusTotal flags it, and `confirm_flagged` is not true; a version that is not made current is stored without that check, which making it current does later. |
| POST | `/rmm/library/{id}/versions/{vid}/current` | `{ confirm_flagged? }`. Makes an older (or not yet current) version current -> the file. 409 `Flagged` with the `virustotal` result when VirusTotal flags it and `confirm_flagged` is not true. |
| DELETE | `/rmm/library/{id}/versions/{vid}` | Deletes a version that is not current. |
| GET | `/rmm/library/{id}/versions/{vid}/download` | The content as an attachment, with `X-Kajigger-SHA256`. Audited. |
| GET | `/rmm/library/{id}/versions/{vid}/entries` | A zip version's entries: `{ items: [{ path, size }], total }` (`limit`, `offset`). |
| POST | `/rmm/library/{id}/versions/{vid}/virustotal` | Looks the version up again (counts against the VirusTotal quota) -> the `virustotal` object. |
| GET | `/rmm/library/{id}/devices` | `client_id`, `state` (`present`, `pending`, `failed`), `limit`, `offset`. Rows: `device_id, device_name, client_id, client_name, online, state, version_id, version, error, path, sources[], checked_at, last_used_at, agent_supported, kept_by_policy, used_by_configuration`. `used_by_configuration`: a configuration part sent to the device names the file (a wallpaper image); `sources` then includes `configuration`. Lists devices whose policy keeps it and devices that reported it; one that has not reported it yet is `pending`. |
| POST | `/rmm/library/{id}/send` | `{ device_ids[] }` (at most 500) -> `{ queued, skipped: [{ device_id, device_name, reason }] }`. Queues `library_fetch` for the current version; devices of clients outside the file's scope, agents older than 0.1.38, and unapproved devices are skipped with the reason. |
| GET | `/rmm/devices/{id}/library` | The device's IT folder and library files as its agent last reported them: `{ supported, configured_folder, folder: { configured, path, state, detail, writable_by_others[] } \| null, files: [{ file_id, name, file_name, version_id, version, current, path, state, error, sources[], checked_at, last_used_at, updated_at }], foreign: [], reported_at }`. `configured_folder` is the folder the server gives the device's client. |

**Versions.** A new version is current unless `make_current` is false. The newest five versions of each file are
kept (the current one always, and any version a queued or running job names); older ones are deleted when a new one
is added. Equal content is stored once.

**Zip archives** (`is_zip`): the server refuses an archive with an entry that has an absolute path, a drive, a `..`
segment, a `:`, a reserved device name, a segment ending in a dot or space, a control character, a link, encryption, a
method other than stored or deflate, a name that differs from another only by case; with more than 20,000 entries,
more than 16 GiB unpacked, or a relative path over 200 characters.

**Uses.** Policies keep files on devices with the `files` section: `files: [{ id, file_id, disabled? }]` (merged by `id`
like the other lists). Scripts name files with variables of type `file` (`Library file`), whose `default` and values
are a library file's ID as text (`"12"`); on the device the variable holds the file's path (or an unpacked archive's
folder). A run on a device whose client is outside the file's scope fails with 400 naming the file; a device whose
agent is older than 0.1.38 answers 409 `AgentTooOld`. Scheduled and condition runs record such a job as failed with
that reason.

**Audit:** `library_file` records for create, update (what changed, including the client list before and after),
delete, `upload_version` (with the SHA-256), `make_current`, `delete_version`, `download`, and `send`.

### IT folder

The folder devices keep library files in (`Library` inside it) and the MSP's own tools and logs, created and locked on
every device. Default `%ProgramData%\ITKJ`.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/it-folder` | `{ path, default, clients: [{ client_id, client_name, path }] }` (clients with their own folder). |
| PUT | `/rmm/it-folder` | Admin. `{ path }`; empty sets the default. |
| PUT | `/rmm/clients/{id}/it-folder` | Admin. `{ path }`; empty or null removes the client's own folder. -> `{ client_id, path, effective }`. |

A path is on a local drive (`C:\IT`) or starts with `%SystemDrive%`, `%ProgramData%`, or `%ProgramFiles%` (other
variables are refused). The agent locks the folder and resets permissions below it, so system folders are refused
(400 with the reason): network and device paths, a drive root, `%ProgramData%` and `%ProgramFiles%` themselves (and
`C:\ProgramData`, `C:\Program Files`, `C:\Program Files (x86)`), `Windows`, `Users`, `Recovery`, `Boot`, `EFI`,
`PerfLogs`, `System Volume Information`, and names starting with `$` at a drive root, and anything below them; the
agent's program and data folders (`%ProgramFiles%\ITKJ`, `%ProgramFiles%\ITKJ-Remote`, `Endpoint Agent` in
`%ProgramData%\ITKJ`) and below; relative paths, `..`, segments ending in a dot or space, reserved device names,
`<>:"|?*%` and control characters, and paths over 200 characters. Every device's policy carries its folder, so changes
reach devices at once.

## Configurations

Named bundles of Windows settings a technician defines once and policies apply, much as a group policy object holds
settings of several kinds (design: `docs/plans/configurations.md`; the agent side is section 16 of
`docs/agent-protocol.md`). A configuration holds 1 to 50 **parts**; each part has a `type` and settings in that
type's shape (agent protocol 16.2 to 16.40; the table below). A configuration may hold several parts of a type
marked "several" (one per Wi-Fi network, say), and at most one part of any other type. Each configuration is available to all
clients or to chosen clients; devices of other clients never get it.

Permissions: reading configurations and their device states needs **View devices** (`devices.view`), limited to the
technician's clients (a configuration is visible when it is available to all clients or to one of theirs; its device
rows only for their clients). Creating, changing, deleting, restoring a revision, and adding to or removing from a
policy need **Edit automation** (`automation.edit`), like policies. Retry needs `automation.edit` or **Manage devices**
(`devices.manage`), also for technicians limited to selected clients, and reaches only devices of their clients.
Stored secrets are never returned, to anyone.

Row (`GET /rmm/configurations`, and the top of `GET /rmm/configurations/{id}`):

```json
{ "id": 7, "name": "Office", "description": "", "types": ["wifi", "browser"],
  "all_clients": false, "clients": [{ "id": 3, "name": "Acme" }], "device_class": "workstation",
  "parts": [
    { "id": 71, "type": "wifi", "label": "Acme", "scope": "machine",
      "settings": { "ssid": "Acme", "security": "wpa2_personal", "auto_connect": true, "hidden": false },
      "secret_fields": ["password"], "secrets_needed": ["password"], "has_secrets": { "password": true }, "secret_version": 2,
      "credentials_refused": null },
    { "id": 72, "type": "browser", "label": "Chrome and Edge", "scope": "machine", "settings": { "browsers": ["chrome", "edge"], ... },
      "secret_fields": [], "secrets_needed": [], "has_secrets": {}, "secret_version": 0, "credentials_refused": null } ],
  "mode": "apply", "rollout": null,
  "revision": 3, "used_by_count": 2, "devices": { "applied": 40, "waiting": 3, "differs": 0, "failed": 1, "other": 2 },
  "created_at": "...", "created_by_name": "Pat", "updated_at": "...", "updated_by_name": "Pat" }
```

- A part's `id` is set by the server, unique across all configurations, and stays the same while the part exists;
  a removed part's id is never used again. Agents key everything they hold by it.
- `types`: the distinct part types, in part order. `label`: a `wifi` part's SSID, a `vpn` part's connection name,
  a `browser` part's browsers ("Chrome and Edge"), otherwise the type's name ("Taskbar and Start", "Registry values",
  ...). `scope` as the type table below says.
- `device_class`: `workstation` (default), `server`, or `all`: which devices of the policies that list it get it.
- `mode`: `apply` (default), or `report`: devices change nothing and report what differs (agent protocol 16.38). A
  `report` configuration takes no conflict key from another one and opens no alert.
- `rollout`: null, or the running pilot (below): `{ stage: "pilot", percent, group_id, group_name, release_hours,
  started_at, releases_at, hold, everyone_revision, everyone_mode, devices }`, `devices` counted like the row's for the
  pilot devices alone.
- `secret_fields`: the secrets the part's type has (`wifi` and `domain_join`: `password`; `vpn`: `psk`); `has_secrets`
  says which are stored. `secrets_needed`: the ones the part's settings use (none for an `open` or enterprise Wi-Fi
  network or a VPN connection that is not L2TP; such a part keeps no secret). `secret_version` rises whenever the
  part's secrets change, and for a `domain_join` part also when its password is entered again or its `domain` or
  `username` changes.
- `credentials_refused` (`domain_join` parts; null otherwise and once a new `secret_version` is saved): the domain
  refused the join account's sign-in on a device, so no device gets this password until it is entered again (below):
  `{ secret_version, at, detail, device: { id, name } }`, `device` null when that device is not one of the technician's
  clients' or is gone.
- `details` (`certificates` parts): what the server read from each certificate,
  `{ certificates: [{ store, thumbprint, subject, issuer, not_before, not_after, self_signed, expired, not_yet_valid }] }`
  (`thumbprint`: SHA-1, lowercase hex, as Windows shows it).
- `settings` for `browser`: each entry of `policies` is `{ name, value, level, browsers? }`. `browsers` (optional) is
  a non-empty subset of the part's `browsers` and limits the entry to those; absent, it applies to all of them.
  It is for policies one browser alone has (`TorDisabled` in Brave) or whose names differ between browsers
  (`IncognitoModeAvailability` in Chrome and Brave, `InPrivateModeAvailability` in Edge). The name `Recommended` (any
  case) is refused: it is the browsers' subkey for recommended policies. A name may appear once per browser: `HomepageLocation` for Chrome and again
  for Edge is two entries, the same name twice for one browser is refused.
- `devices`: what devices of the technician's clients last reported, each device counted once by its worst part:
  `failed`, then `differs`, then `waiting` (`waiting_sign_in`, `waiting_secret`, `waiting_download`, `waiting_network`,
  `waiting_restart`, `in_progress`, `removing`, or applied at an older revision than the device should have), then
  `applied` (at the current revision, warnings included), then `other` (`not_applicable`, `acknowledged`). `acknowledged` counts
  the devices with an acknowledged failure, whichever of the others they are in. Devices that have not
  reported yet, and the server-side states `pending`, `overridden`, and `unsupported`, are not counted here; the
  configuration's devices list shows them.

| Type | Settings | Scope | Parts |
|---|---|---|---|
| `wifi` | Wi-Fi network, 16.2 (secret `password`) | machine | several |
| `browser` | Chrome, Edge, and Brave policies, 16.3 | machine | one |
| `firefox` | Firefox policies, 16.36 | machine | one |
| `taskbar` | Taskbar and Start, 16.4 | user | one |
| `time` | time zone and NTP, 16.6 | machine | one |
| `registry` | registry values, 16.7 | `machine` or `user` (`settings.hive`) | several |
| `group_policy` | Group Policy settings from templates, 16.39 | `machine` or `user` (`settings.hive`) | several |
| `script` | check-and-fix script, 16.8 | `machine` or `user` (`settings.run_as`) | several |
| `power` | power plan and timeouts, 16.9 | machine | one |
| `screen_lock` | screen lock and sign-in, 16.10 | machine | one |
| `wallpaper` | desktop and lock screen image, 16.11 | `user` with `desktop`, else `machine` | one |
| `local_accounts` | built-in Administrator and Guest, 16.12 | machine | one |
| `explorer` | File Explorer options, 16.13 | user | one |
| `hardening` | security hardening switches, 16.14 | machine | one |
| `restrictions` | device restrictions and privacy, 16.15 | machine | one |
| `password_policy` | local password and lockout policy, 16.16 | machine | one |
| `features_services` | Windows features and services, 16.17 | machine | one |
| `domain_join` | join an Active Directory domain, 16.19 (secret `password`) | machine | one |
| `device_name` | name devices from a pattern, 16.20 | machine | one |
| `admin_password` | rotate a local administrator's password, 16.21 | machine | one |
| `local_groups` | local group membership, 16.22 | machine | several |
| `mapped_drives` | mapped network drives, 16.23 | user | several |
| `printers` | shared and TCP/IP printers, 16.24 | machine | several |
| `certificates` | root, intermediate, and publisher certificates, 16.25 | machine | several |
| `firewall_rules` | Windows Firewall rules, 16.27 | machine | several |
| `vpn` | VPN connections, 16.28 (secret `psk`, L2TP only) | machine | several |
| `onedrive` | OneDrive folder backup and sign-in, 16.29 | machine | one |
| `remote_desktop` | Remote Desktop, 16.30 | machine | one |
| `office` | Office security settings, 16.31 | `user` with a user setting, else `machine` | one |
| `firewall_profiles` | Windows Firewall kept on, 16.37 | machine | one |
| `background_activity` | Microsoft's background services and tasks off, 16.41 (agent 0.1.48) | machine | one |
| `bitlocker` | BitLocker turned on automatically, 16.40 | machine | one |

`wifi` also takes enterprise networks (16.26): `security` `wpa2_enterprise` or `wpa3_enterprise` with `eap`.

The server applies each section's rules when a part is saved (400 naming the field, `parts[2].settings.values[0].path:
...`), and in the types from `time` on (stage 2) also these:

- An unknown field is refused, an absent or `null` optional field means "leave it alone" (it is not stored), and a
  part must set at least one setting.
- `registry` values are refused at the places 16.7 never writes (IT-Kajigger's own registration, LSA, sign-in
  hooks, Image File Execution Options, Defender, the firewall policy and Group Policy's firewall store, the
  `SecurityProviders` value, the user's classes hive, and everything under
  `SYSTEM\CurrentControlSet\Services\<name>` for a service `features_services` never manages) and at the places a
  typed configuration writes ("typed places", 16.5): `use the screen_lock type for SOFTWARE\...\InactivityTimeoutSecs`.
  Every service's `Start` and `DelayedAutostart` values belong to `features_services`. Paths are compared
  case-insensitively, as prefixes for keys, with `WOW6432Node` removed.
- `features_services` refuses the features and services 16.17 never manages (IT-Kajigger's, the ones the agent
  needs to run and stay connected, elevation and sign-in, patching, the antivirus section's, and `W32Time` and
  `tzautoupdate`).
- `password_policy` refuses `lockout_threshold` above 0 with `lockout_duration_minutes` 0 (accounts would stay
  locked until an administrator unlocks them, the built-in Administrator included).
- **Size.** A configuration's settings take at most 1 MiB together (serialized; 400 otherwise), and a device's
  configurations section at most 3 MiB, so its policy stays under the agent's 4 MiB frame limit: parts are counted
  strongest first, and the first part that does not fit, and every weaker one, is not sent and shows `failed` with
  `the device's configurations are too large to send`.
- `time_zone` must be a Windows time zone ID the server knows (the IDs of CLDR's Windows mapping).
- `script`: `detect` and `fix` are 1 to 65,536 characters each. Scripts are shown to everyone who can read the
  configuration, as policies' scripts are; they hold no secrets.
- `hardening.smb1_off` and a `features_services` entry for `SMB1Protocol` share a conflict key, so one configuration
  cannot hold both. The same goes for the services and policies of `background_activity`'s switches and an entry for
  them in `features_services`, `registry`, or `group_policy`.
- `wallpaper` names files of the file library: `desktop.file` and `lock_screen.file` are `{ file_id }` (the other
  fields of the agent's shape may be sent back and are dropped). Each file must have a version, be a `.jpg`, `.jpeg`,
  `.png`, or `.bmp` of at most 50 MiB, and be available to every client the configuration is available to (to all
  clients when it is): a save that changes the parts or the configuration's clients is refused otherwise (a rename
  is not). The server
  fills in the file's current version (`version_id`, `name`, `sha256`, `size`) when it builds each device's policy,
  so a new version reaches devices without a new revision. A device whose client the file is no longer available to
  (its scope changed later) does not get the part: it shows `failed` with `the image is not available to this
  client`. A file a configuration names cannot be deleted from the library (`used_by` kind `configuration`). Devices
  keep the images with their file library and list them in its report, so the file's devices list shows them
  (`used_by_configuration`, source `configuration`).
- A part the agent has not reported yet shows `pending`. A `script` part stays out of the agent's report until it has
  run at the current revision (16.8), so it is `pending` until then (the configuration's row too, when that is its
  worst part).
- Agents get a part only when they announce its type (`config.<type>`); an offline device goes by its last reported
  agent version. A part the agent cannot apply shows `unsupported`. An enterprise Wi-Fi network also needs
  `config.wifi_enterprise`.

In the stage 3 types (from `domain_join` on) the stage 2 rules hold too, and:

- `domain_join` needs `secrets.password` (1 to 256 characters). `ou`, when given, must end with the `DC=` parts of
  `domain`. `domain_join` and `device_name` take `restart: { mode: none | when_idle | at_time, time, message }`
  (default `none`; `time` `HH:MM` is required with `at_time` and dropped with the others; `message` defaults to "IT is
  restarting this computer to finish setting it up.").
- `device_name`: the `pattern`'s tokens are checked (`{type}` is replaced by `device_type` for each device), and a pattern whose literal text and `{random4}` tokens alone
  exceed 15 characters is refused. `{serial:N}` takes digits only (1 to 15; no sign or spaces), and so does `{type:N}` (1 to 7). `client_code` is never written by a technician (400): the server adds it to each
  device's policy from the device's client's **abbreviation** (uppercase, letters, digits, and `-` only); a client
  without one gets none, and a pattern with `{client}` then fails on its devices (`this device's client has no
  abbreviation; set one on the client`). On a domain-joined device the agent renames only with the `domain_join` part
  of the same configuration, asking for that part's password.
- `admin_password`: `name` (with `account: named`) follows `local_accounts.rename_to` and may not start `itkjjit_`.
- `local_groups`: a group is named by its built-in name (`administrators`), its English display name
  (`Remote Desktop Users`), its SID `S-1-5-32-<rid>`, or another local group's name; one group appears once per part.
  Removing the built-in Administrator (a `-500` SID), the JIT module's `itkjjit_` accounts, or Interactive and
  Authenticated Users from Users is refused; the agent checks the rest by SID.
- `certificates`: each `data` is parsed and checked as 16.25 says (not expired, RSA of at least 2,048 bits or EC of at
  least 256, self-signed in `root`, a CA that is not self-issued in `ca`, not a CA in `trusted_publisher`, no private
  key) and stored as given. A `root` must be signed in an algorithm the agent verifies: RSA PKCS #1 with SHA-256,
  -384, or -512 (a key of at most 8,192 bits), or ECDSA on P-256 or P-384 with SHA-256 or -384 (RSA-PSS, P-521, and
  others are refused). Two parts holding the same certificate in the same store conflict.
- An enterprise `wifi` part's `eap.trusted_root_thumbprints` must each be a `root` certificate of a `certificates` part
  in the same configuration, unless `eap.roots_on_devices: true` says the devices have them already (that field stays
  on the server; agents never get it). Enterprise networks keep no password and their items carry no
  `secret_version`.
- `vpn` with `tunnel: l2tp` needs `secrets.psk` (1 to 255 printable ASCII characters); a connection changed to
  another tunnel drops it.
- `printers`: a printer's name (the last part of a shared printer's path, a TCP/IP printer's `name`) holds none of
  `\ , ! * ? [ ]` (the printer cmdlets read the last four as wildcards).
- `firewall_rules`: rules of different parts never conflict (their keys hold the part id); names are unique in a part.
  A port is digits only (`80`, `9000-9010`; no sign or spaces).
- `registry` values are also refused at the stage 3 places (16.18): the certificate stores (the machine's, and the
  user's `Software\Microsoft\SystemCertificates` and `Software\Policies\Microsoft\SystemCertificates`), the device's name and
  domain, per-machine printer connections, the Remote Desktop port, Windows' own local administrator password
  management, the user's `Network` key, and each stage 3 type's typed places (`mapped_drives`: the keys
  `Network\<one letter>` and the `_LabelFromReg` values of `MountPoints2\##<server>#<share>` keys; `office`: the
  `Security` values of each app it sets, and `Security\ProtectedView` of Word, Excel, and PowerPoint, so other apps'
  values stay open to `registry` parts).

**Group Policy settings.** A `group_policy` part names settings of the imported templates (Policy templates, below):

```json
{ "hive": "machine", "policies": [
  { "policy": "Acme.Policies.Client::AutoUpdate", "title": "Update Acme Client automatically", "category": "Acme > Acme Client",
    "state": "enabled", "options": { "Channel": "Stable", "Hours": 12 },
    "values": [{ "path": "Software\\Policies\\Acme\\Client", "name": "AutoUpdate", "action": "set", "type": "dword", "data": 1 }] } ] }
```

- Send `policy` (`<target namespace>::<name>`, case ignored), `state` (`enabled` or `disabled`), and with `enabled` the
  `options` by element id. While a template defines the setting, the server fills in `title`, `category`, and `values` at
  each save and ignores the ones sent. Once the template is deleted, it keeps the ones sent, and `values` is required.
- `options`: `boolean` a boolean; `decimal` and `long_decimal` a number or a string of digits (stored as a string
  for `long_decimal`); `text` a string; `multi_text` a list of strings; `enum` the `id` of a choice; `list` a list of strings, or of
  `{ name, value }` when the element is `named`. An option left out takes the template's default. An unknown id is refused.
- `values` have the shape of 16.7 without `mode`. A value Group Policy deletes is `{ path, name, action: "delete" }`.
- 1 to 200 settings with at most 500 values together; the same setting or value twice is refused. `skip_admins` only with
  `hive: "user"`.
- The values follow every rule of a `registry` part. A setting whose place another section owns is refused with that
  section's label, and one that sets no value in its state is refused too.
- Conflict keys are those of the registry values, so a `registry` part and a `group_policy` part can conflict. Agents get
  the part as a `registry` item, so it needs `config.registry`.
- Device rows of these parts carry `key_labels` when a key is not simply applied: the setting's title by conflict key
  (lowercase).

**Pilots.** `rollout: { stage, group_id?, percent?, release_hours? }` in a POST, or in a PATCH that changes the parts or
the mode, decides who gets the new revision:

- `stage: "all"` (default): every device. In a PATCH during a pilot it also releases the pilot.
- `stage: "pilot"`: `percent` of the devices (0 to 100; the same devices each time, chosen by a hash of device and
  configuration), the devices in the group `group_id` when the pilot starts, or both. At least one is needed.
- The other devices keep the parts and mode of `everyone_revision`; null means they do not have the configuration yet.
- `release_hours` (1 to 720): released by itself that long after `started_at`, unless a pilot device failed or none has
  applied it yet. `hold` then says why it waits, and it is released once the reason is gone. Null: only by hand.
- A PATCH that changes the parts or the mode during a pilot goes to the pilot devices and sets `started_at` to now.
  Restoring a revision does the same.
- 400 when a pilot is asked for and nothing would change for devices.

**BitLocker** (`bitlocker` parts, `{ method: "XtsAes128" | "XtsAes256", used_space_only }`). No item is sent to the agent.
Within a minute of a device's report the server queues the `bitlocker_enable` job of Turning BitLocker on (above) when
the drive is ready, the policy stores recovery keys, and the device is online; the job's `source` is `policy` and its `source_ref` `configuration:<id>`. Part states:
`applied` (protected), `in_progress`, `waiting_restart`, `waiting_network` (offline, also while a technician's job waits in the queue for the device), `failed` (with the prerequisite or
the job's error), and `not_applicable` (a Windows edition without BitLocker, or a virtual machine without a TPM). After a
failed job the next one waits 1 hour, then 4, then 24; Retry ends the wait. A suspended drive is resumed with
`bitlocker_resume` once the device has restarted since, a day has passed, and its recovery key is stored.

**Refused join credentials (cross-device lockout protection).** When a device reports a `domain_join` part (or a
`device_name` part renaming a joined device with its bundle's join account) with a key whose `reason` is
`credentials_refused` and the `secret_version` it tried, the server holds that against that version while it is still
the part's, and from then on answers every device's request for that password with `the join account's sign-in was
refused on another device; enter the password again`. So a wrong password reaches the domain controller once for the
whole fleet. A refusal of an older version, or one that names no version, is ignored. The part shows
`credentials_refused`. Saving the part with its password entered (even the same one, after the account was unlocked
or its rights fixed), or with another `domain` or `username`, gives it a new `secret_version`: that ends the refusal
and devices try again. The device's activity records `configuration.credentials_refused`.

**Restarts.** `domain_join` and `device_name` parts may restart the device (their `restart` setting). The agent reports
it with a `reboot_initiated` event whose `data.source` is `configuration`; the device's activity shows it as
`configuration.restart_scheduled`, "Restart scheduled by a configuration in 15 minutes: Office: Domain join", with
`data: { source, reason, delay_seconds, item_ids[], parts: [{ item_id, configuration_id, name, label }] }` (the parts
the device reported, by the server's names). Other `reboot_initiated` events stay `agent.reboot_initiated`.

**Local administrator passwords** (`admin_password` parts, agent protocol 16.21). The agent generates each new
password, escrows it here before it sets it (the server seals it with its master key, commits it, reads it back, and
opens it again before it answers), and then confirms `set`, `not_set`, or `unknown`. Stored passwords per device:
`pending` (escrowed, not yet confirmed), `current`, `unknown` (the device could not tell whether it was set: it and
`current` are "one of these works" until a later rotation is `set`), and `replaced` (kept 30 days after a later
rotation was set, for devices restored from an older image, then deleted). `not_set` discards the password. When the
part is removed the account keeps its last password and the server keeps it, marked no longer rotated (`rotated:
false`), until an administrator deletes it. As with BitLocker recovery keys, passwords outlive the device record: a
device deleted here may still be in use, and its escrowed password may be the only one anyone knows. They keep the
device's name, serial, and client (refreshed at each rotation, at each system inventory, and when the device moves to
another client, whose technicians then see them and the old client's no longer do) and are found through `GET /rmm/admin-passwords`
(`orphaned=1`). Every escrow, view, and rotation request is in the device's activity (the client's once the device
record is gone) and the audit log (`admin_password` / `device`); passwords are never logged or returned anywhere but
the reveal.

The server asks for a rotation by itself when a device reports that it set a password the server does not hold, or holds only
an older one: after a copied computer became a separate device, a removed device enrolled again, or the server was restored
from a backup. It is in the activity and the audit log like a technician's request, without a user.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/devices/{id}/admin-passwords` | `{ items: [{ id, part_id, configuration_id, configuration_name, account_name, account_sid, builtin, state, escrowed_at, set_at, replaced_at, delete_after, rotated }], total, parts: [{ part_id, configuration_id, configuration_name, state, detail, rotation, rotated }], connected }`. Items newest first by state (`pending`, `current`, `unknown`, `replaced`); no passwords. `parts` are the device's `admin_password` reports, `rotation: { account, sid, rotated_at, due_at }`. `devices.view`. |
| POST | `/rmm/devices/{id}/admin-passwords/{pid}/reveal` | -> `{ id, account_name, state, device_name, password }`. **Reveal secrets** (`credentials.reveal`) and the right to view the device. Audited (`view_secret`, `admin_password`) and in the device's activity. |
| POST | `/rmm/devices/{id}/admin-passwords/rotate` | `{ part_id? }` (default: every `admin_password` part the device's policy sends) -> `{ requested: [{ part_id, label }] }`. Sends `admin_password_rotate` to the connected agent. 409 while the device is offline, when its agent does not announce `config.admin_password`, when no such part applies, or when a rotation of each part was asked for in the last 5 minutes. **Manage devices**. The device's report (`rotation.rotated_at`) shows whether it happened. |
| DELETE | `/rmm/devices/{id}/admin-passwords/{pid}` | Admin. Forgets a `replaced` password, or any password of a part that no longer rotates this device's (`rotated: false`); 409 otherwise. |
| GET | `/rmm/admin-passwords` | Stored passwords across devices, deleted device records included. Filters: `q` (device name, serial, account, client), `client_id`, `device_id`, `state`, `orphaned=1` (device record deleted), `limit`, `offset`. Row: `id, device_id (null once deleted), client_id, client_name, device_name, serial, part_id, configuration_id, configuration_name, account_name, account_sid, builtin, state, escrowed_at, set_at, replaced_at, delete_after, device_exists, device_online`. No passwords. `devices.view`, limited to the technician's clients. |
| POST | `/rmm/admin-passwords/{pid}/reveal` | As the device route, also for a deleted device record -> `{ id, account_name, state, device_name, password }`. `credentials.reveal`; audited. |
| DELETE | `/rmm/admin-passwords/{pid}` | Admin. As the device route; a password whose device record is gone can always be forgotten. |

Writing parts: `parts: [{ id?, type, settings, secrets?: { password } | { psk } }]` replaces the whole list, in order. A part
with an `id` the configuration has keeps its stored secrets unless `secrets` gives new ones, and keeps its settings
when `settings` is left out; its `type` cannot change (400). A part without `id` is new. A part left out is removed.
Two parts may not set the same thing (the same SSID, case ignored): 400 names both (`parts[0] (Acme) and parts[2]
(ACME) both set wifi:acme`). Errors in a part name it (`parts[1].settings.ssid: at most 32 bytes`).

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/configurations` | `q` (name, description), `type` (configurations with a part of that type), `client_id` (available to that client), `state` (`failed`: only those with failing devices), `mode` (`apply`, `report`), `stage` (`pilot`, `all`), `limit`, `offset`, `sort` (`name`, `type` (the first part's), `updated_at`, `failed`; `-` for descending). |
| GET | `/rmm/configurations/{id}` | The row plus `used_by: [{ policy_id, policy_name, disabled }]` (policies listing it) and `overrides: [{ device_id, device_name, disabled }]` (device overrides naming it). |
| GET | `/rmm/configuration-templates` | Starting points for a new configuration: `{ items: [{ id, name, description, device_class, notes[], parts: [{ type, label, settings }] }], total }`. A client copies the parts into its own POST. |
| POST | `/rmm/configurations` | `{ name*, description?, all_clients, client_ids[], device_class?, mode?, parts*, rollout?, note? }` -> 201 the row. Names are unique (case ignored; 409 otherwise), at most 200 characters. A personal `wifi` part needs `secrets.password`, a `domain_join` part `secrets.password`, an L2TP `vpn` part `secrets.psk`. |
| POST | `/rmm/configurations/{id}/copy` | `{ name }` -> 201 the copy: the same parts, stored secrets, mode, clients, and device class, in no policy. During a pilot the pilot's parts are copied. |
| POST | `/rmm/configurations/{id}/rollout/release` | Gives the pilot's revision to every device -> the row. 409 when no pilot runs. |
| POST | `/rmm/configurations/{id}/rollout/undo` | Ends the pilot with what the other devices have, saved as a new revision -> the row. 409 when no pilot runs, or when the other devices have nothing (`everyone_revision` null). |
| PATCH | `/rmm/configurations/{id}` | `name, description, all_clients, client_ids, device_class, mode, parts, rollout, note`. Without `parts` the parts stay as they are. A part whose settings no longer use a secret (`wifi` changed to `open` or enterprise, `vpn` no longer L2TP) drops it. Any change to the parts (settings, secrets, a part added, removed, or moved) or the `mode` makes a new `revision`; `note` goes into that revision. Name, description, clients, and device class alone do not. |
| DELETE | `/rmm/configurations/{id}` | 409 `InUse` with `used_by` and `overrides` while a policy or device override names it. 409 `StillRemoving` with `devices` (a count) while devices are still undoing it, since deleting would drop their reports: a device that reports a part of it as `removing`, or that reported it within the last hour and not yet as removed. Devices that have not reported it for 30 days are not waited for. |
| GET | `/rmm/configurations/{id}/revisions` | `{ items: [{ revision, mode, parts: [{ id, type, label, settings, secret_changed }], secret_changed, note, changed_at, changed_by_name }], total }`, newest first (the newest 20 are kept). Revisions keep no secrets. |
| POST | `/rmm/configurations/{id}/revisions/{revision}/restore` | Saves that revision's parts as a new revision -> the row. Parts that still exist keep their stored secrets. A part removed since comes back with a new id; when it needs a secret (a personal `wifi` part, a `domain_join` part, an L2TP `vpn` part), the restore is refused with 400, since revisions keep no secrets: add that part again with its password instead. |
| GET | `/rmm/configurations/{id}/devices` | `client_id`, `pilot` (`true`, `false`), `state` (a group of the device's state: `applied`; `differs`; `waiting` = `pending`, `waiting_sign_in`, `waiting_secret`, `waiting_download`, `waiting_network`, `waiting_restart`, `in_progress`, `removing`; `failed`; `other` = `not_applicable`, `acknowledged`, `overridden`, `unsupported`; or `acknowledged`: devices with an acknowledged failure, whatever their own state), `q` (device name), `limit`, `offset`. One row per device: `device_id, device_name, client_id, client_name, online, state, detail, revision, pilot, mode, parts[], sources[], agent_supported`. `state` is its worst part's (failed, then waiting, then applied, then the others) and `detail` that part's, after its label when the configuration has several parts; `revision` is the lowest revision a part reported. `parts: [{ part_id, type, label, state, detail, revision, warnings[], keys[], users[], applied_at, checked_at, drift_corrections, last_drift_at, skipped_keys[], overridden_by[], rotation?, acknowledged? }]` (`keys[]` may carry `reason: "credentials_refused"`; `rotation` for `admin_password` parts). Lists devices whose effective policy applies it (unreported parts as `pending`; a part skipped entirely as `overridden` with `detail` naming the stronger configuration; too old an agent as `unsupported`) and devices still reporting a part of it (`removing`, also for a part removed from the configuration). `sources`: `[{ kind: "policy", policy_id, policy_name } \| { kind: "device" }]`. |
| POST | `/rmm/configurations/{id}/retry` | `{ device_ids[] }` (at most 500; empty = every device of the configuration in the technician's clients with a failing part that is not acknowledged) -> `{ sent, skipped: [{ device_id, device_name, reason }] }`. Sends `configurations_retry` naming the configuration's part ids to online agents. |
| POST | `/rmm/configurations/{id}/acknowledge` | `{ device_ids*[], part_ids?[], note?, excuse? }` (at most 500 devices) -> `{ devices, parts }`, how many were acknowledged. Acknowledges what fails there now (without `part_ids`, every failing part that is not yet as asked). With `excuse: true`, which needs a `note` and `devices.manage`, these failures do not count against compliance either ("Compliance"); `false` takes that back, and without it nothing changes there. Such a part has the state `acknowledged` and `acknowledged: { at, by_name, note, excused }`, keeps its `detail`, and does not count as failed for the configuration's state, the counts, the alert, **Retry** without `device_ids`, or a pilot's release. It is `failed` again when it fails for a reason not acknowledged before; a new revision alone changes nothing. Applying once ends the acknowledgment. Needs `automation.edit` or `devices.manage`, on the technician's clients' devices. |
| POST | `/rmm/configurations/{id}/unacknowledge` | `{ device_ids*[], part_ids?[] }` -> `{ devices, parts }`. The failures count again. |
| POST | `/rmm/configurations/{id}/policies` | `{ policy_id }`: appends the configuration to the policy's `configurations` list (item `id` `cfg-<configuration id>`, the same in every policy, so a stronger policy can cancel it with that `id` and `disabled: true`) -> `{ used_by }`. 409 when the policy already lists it (an item with `disabled: true` is switched back on instead). |
| DELETE | `/rmm/configurations/{id}/policies/{policy_id}` | Removes the policy's items naming it -> `{ used_by }`. |
| GET | `/rmm/devices/{id}/configurations` | `{ supported, items: [{ configuration_id, name, state, detail, revision, current_revision, pilot, mode, sources[], parts[] }], reported_at }`: one item per configuration the device's policy applies or its agent still reports, `state` and `detail` its worst part's, `parts` as in the devices list above (`overridden_by: [{ key, configuration_id, part_id, name }]`). `supported` is false for an agent without the capability. |

**Policies.** A policy applies whole configurations with `configurations: [{ id, configuration_id, disabled? }]`,
merged by `id` like `files`: a stronger level lists the same `id` with `disabled: true` to cancel one. Device overrides
(`PATCH /rmm/devices/{id}` `policy_overrides`) accept the same key, for one device (needs `automation.edit`). A
configuration listed for a device whose client is outside its scope, or whose `device_class` does not match, is left
out for that device. Agents get one item per part (agent protocol 16.1).

**Conflicts.** Two parts that set the same thing (agent protocol 16.2 to 16.31 name each type's conflict keys: the
Wi-Fi network, a browser policy, a taskbar value) do not both apply it: the part of the stronger configuration wins
(device override, then the device's own folder up to the global one, then the order of policies on a folder, then the
order in the policy). Within one policy, its own items are stronger than those it inherits from its parent policies,
and otherwise the first in the list is the strongest. Within one configuration no two parts may share a key. The
weaker part still applies its other keys; one that loses all of them is `overridden`, while the configuration's other
parts still apply. A part the device's agent cannot apply (`unsupported`) takes no key from weaker ones.

**Alerts.** One alert per device, key `configuration`, severity `minor` (alert severities have no "warning"), opens
when a part of a configuration on it has been `failed` for an hour without a break. Its message and data name those
configurations and follow while it is open; it resolves when nothing has been failing for an hour.

**Audit:** `configuration` records for create, update (what changed, per part; secrets only as "password changed"),
delete, restore, `copy`, `release` and `undo_pilot`, `add_to_policy`, `remove_from_policy`, and `retry`. Each secret sent to a device is recorded in that
device's activity. Local administrator passwords: `admin_password` records for `escrow`, `view_secret`, and `delete`,
and `device` records for `rotate_password`.

### Policy templates

Administrative templates (`.admx` files with their `.adml` texts) that `group_policy` parts pick settings from. The server
keeps the files compressed in the database and their settings in memory. Reading needs `devices.view`; importing and
deleting need an administrator and are audited (`policy_template`: `import`, `delete`).

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/policy-templates` | `q` (file name, namespace), `sort` (`file_name`, `settings`, `imported_at`; `-` for descending), `limit`, `offset` -> `{ items: [{ id, file_name, namespace, language, size, settings, problems: [{ policy, reason }], imported_at, imported_by_name, used_by_count }], total, settings }`. `settings` of a row: how many it defines; at the top: of all files. `problems`: settings that cannot be used, with the reason. `used_by_count`: configurations that use its settings. |
| POST | `/rmm/policy-templates` | Multipart: `.admx` and `.adml` files, or a `.zip` of a PolicyDefinitions folder with its language folders -> 201 `{ imported: [{ id, file_name, settings, problems, replaced }], refused: [{ file_name, reason }], settings }`. A template with the same file name or namespace is replaced. An `.adml` file alone replaces the texts of a template imported before. Texts are taken in `en-US` when there, otherwise the first language found. Other files in a `.zip` are not read. 400 with the reasons when nothing could be imported. |
| DELETE | `/rmm/policy-templates/{id}` | `{ ok: true }`. Configurations keep the settings and values they have. |
| GET | `/rmm/policy-templates/settings` | Search: `q` (every word, in the name, category, explanation, or registry value names; matches in the name first), `class` (`machine` or `user`), `category` (a path such as `Acme > Acme Client`, with everything under it), `limit` (default 50, at most 200), `offset` -> `{ items: [{ policy, title, class, category, supported_on, refused }], total, categories: [{ category, name, count }], settings }`. `class` of an item: `machine`, `user`, or `both`. `refused`: `{ machine?: { type, reason }, user?: { type, reason } }`, why a part of that hive cannot use the setting (`type`: the part type that owns its place, or `""`). `categories`: the next level under `category`, with the matches in each. `settings`: how many all templates define, 0 when none is imported. |
| GET | `/rmm/policy-templates/setting` | `policy` -> the setting: the search row's fields plus `explain`, `needs_extension` (Windows applies it through a Group Policy component, not from the registry alone), `key`, `value_name`, `enabled_value`, `disabled_value`, `enabled_list`, `disabled_list`, `options: [{ id, kind, label, key, value_name, required, default, ... }]`, and `layout: [{ option } \| { text }]`, the template's order of options and texts. 404 when no template defines it. |

Limits of one upload: 64 MB, 8 MB for each file and 128 MB in all once uncompressed, 1,000 `.admx` files, and 20,000 entries
in a `.zip`. The server keeps at most 2,000 templates.

## Compliance

Whether each approved Windows device meets the security requirements, worked out from what its agent already reported.
Reading needs `devices.view`, limited to the technician's clients.

Checks: `encryption`, `firewall`, `antivirus`, `updates`, `windows` (Microsoft still sends updates for the version), and
`configurations`. States of a check: `pass`, `fail`, `unknown` (not reported, or the device was not online within
`stale_days`), `excepted` (it fails or is unknown, and a technician excused the device, or excused every failure of its
configurations), and `not_applicable`. A device is `fail`
when any counted check fails, otherwise `unknown` when any counted check is unknown, otherwise `pass`.

`updates` fails when a critical or important Windows update by `rated_severity` ("Patches"), pending, approved, or failed,
has been missing for more than `update_days`. Rejected ones do not count; `detail` says how many there are. An update that
replaces one the device never installed goes on counting from the day the first was reported. Without a late update, a device
whose last complete search is more than 30 days old, or that has none, is `unknown`.

`configurations` compares the configurations the device's policies give it with what the device reported. It fails when a part
is `failed` or `differs`, and is `unknown` when one is not applied yet (`pending`, `unsupported`, or waiting for anything but a
sign-in) or when the policy cannot be read. `detail` names the configurations. Without one it is `not_applicable`. A failure
acknowledged with `excuse` does not count: `excused` lists these, `[{ configuration_id, configuration_name, part, detail,
reason, created_by_name, created_at }]`, and the check is `excepted` when nothing else is wrong.

`antivirus` passes only by a report that counts. It is `unknown` while `av_report_overdue` is true (any `av_report_state` but
`current` and `kept`), before the first report, while only `av_known_product` is known, and when the report says nothing about an
antivirus. It fails when the report says that none is on, or that Microsoft Defender does not answer. `fix` says what to do, also
for `unknown`. While `av_last_online_at` is set, `detail` begins with that time ("Protected when last online, Dec 22, 6:10 PM", or
"When last online, Dec 22, 6:10 PM: " and what was wrong) in the business time zone, `as_of` is `av_last_online_at`, and
`then` is what was wrong, left out when nothing was. The pages write the time in the browser's time zone.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/compliance/summary` | `client_id` -> `{ devices: { total, pass, fail, unknown }, checks: [{ id, label, requirement, counted, pass, fail, unknown, excepted, not_applicable }], settings }`. |
| GET | `/rmm/compliance/devices` | `client_id`, `state`, `check` (then `state` is that check's), `q` (device, client), `limit`, `offset`. Row: `device_id, device_name, client_id, client_name, device_type, role, os_name, online, last_seen_at, state, checks: { <id>: { state, detail, fix, as_of? } }, exceptions: { <id>: { reason, until, created_by_name, created_at } }, ended_exceptions }`. `ended_exceptions`: the same for exceptions whose last day is over. A check has `excused` as above. |
| GET | `/rmm/devices/{id}/compliance` | `{ checked, state, checks: [{ id, label, requirement, counted, state, detail, fix, as_of?, then?, excused?, exception, ended_exception }] }`. `checked` is false for a device the checks are not for (not approved, or not Windows). |
| PUT | `/rmm/devices/{id}/compliance/{check}/exception` | `{ reason*, until? }` (`until`: the last day it counts, `YYYY-MM-DD`, after today in the business time zone; left out or null: no end) excuses the device from the check -> as the GET. **Manage devices**; audited. |
| DELETE | `/rmm/devices/{id}/compliance/{check}/exception` | Ends the exception -> as the GET. **Manage devices**; audited. |
| GET | `/rmm/compliance/settings` | `{ settings, defaults, checks }`; `settings`: `{ checks: { <id>: bool }, encryption_for: laptops \| workstations \| all, update_days, signature_days, stale_days }`. |
| PUT | `/rmm/compliance/settings` | Admin. The fields of `settings`; one left out keeps its value. At least one check must count. |

The report `compliance` (`docs/api/reports.md`) prints the same results.

## Custom fields

Typed fields of your own on devices, clients, tickets, and contacts. Definitions: `GET /custom-fields?entity=device|client|ticket|contact`
(every technician; rows add `env_name` and `value_count`), `POST /custom-fields`, `PATCH /custom-fields/{id}`,
`DELETE /custom-fields/{id}` (deletes the values too; "Edit automation" for device and client fields, administrators
for ticket and contact fields). Fields:
`entity* (device|client|ticket|contact), key* (^[a-z][a-z0-9_]{0,62}$), label*, type (text|multiline|number|checkbox|date|select|url|secret),
options[] (select), description, technicians (edit|read|hidden), scripts (read_write|read|none), sort_order, required`. The entity
and key never change; the type changes only while no record has a value. Ticket and contact fields have no scripts
(`scripts` is always `none`, `env_name` is `""`) and can be `required` (only with `technicians: edit`): a technician
then has to give a value when creating the record and can't clear it. Records that already exist without a value
keep working until the field is saved. Ticket and contact values: see psa.md.

Values: `GET /rmm/devices/{id}/custom-fields` and `GET /clients/{id}/custom-fields` list the fields that are not hidden,
each with `value` (typed: numbers, booleans, `YYYY-MM-DD` dates, text), `has_value`, `source (technician|script)`,
`updated_at`, `updated_by_name`. `PUT` the same path with `{values: {key: value}}` ("Manage devices" or "Manage
clients"; fields with `technicians: edit` only); keys left out are unchanged and `null` or `""` clears one. Values are
checked against the type: dates accept `2027-03-31`, RFC 3339, and `3/31/2027`; a list value must be one of its options.
Secret values are sealed and never listed: `POST .../custom-fields/{key}/reveal` returns one ("Reveal secrets",
audited).

In scripts: device fields are environment variables `KJ_FIELD_<KEY>` and client fields `KJ_CLIENT_FIELD_<KEY>` (fields
with `scripts` other than `none`). They are added when the job is sent to the agent, so they are current and never
stored with the job. Agents up to 0.1.43 do not pass them to scripts: there a script runs without the values, and when
it reads any (its text has a name starting with `KJ_`), the job's `note` says so. Newer agents leave out only a value
they cannot accept (longer than 32 KB, for example), and the `note` names it.

A secret field goes only to a script that has the variable's whole name in its text; other values go to every script.
What a script gets is in its process's environment, which the signed-in user can read when the script runs as that
user, and every program it starts gets it too. So a script that lists the variables (`Env:KJ_FIELD_*`) or puts a name
together does not get secrets, and the `note` names the ones left out: name them in the script, in a comment for
example. The text of library files does not count. A script that names a secret field fails without running when the
value cannot be read or the agent is too old to pass it on. Saved scripts (runs, scheduled tasks, policy scripts,
checks) get the secrets they name, and ad hoc code only when the technician who started it has "Reveal secrets": ad hoc
code can print what it reads, so "Run scripts" alone does not reveal secrets (`jobs.field_secrets`).

Saved scripts are written by technicians who can edit automation, and anyone who can run them gets what they print:
a script that prints a secret shows it, so secret values of the device and its client (4 characters or longer) are
masked as `********` in job output, stored and shown. A new secret field defaults to `scripts: none` when the request
does not say; existing fields keep their setting. A script sets a value by printing a
line `KJ-FIELD key=value` (or `KJ-CLIENT-FIELD key=value` for its client), for fields with `scripts: read_write`. An
empty value clears the field, and a value starting with `"` is read as a JSON string (for line breaks). The lines are
applied when the job finishes, whatever its exit code; secret values are masked in the stored output, and lines that
could not be applied are listed in a `fields.updated` activity.

A client field with `scripts: read_write` can be set by any device of the client: a device reports its job's output,
so one compromised device (or anyone holding its key) can change the value that scripts on the client's other devices
then receive. Scripts must treat such a value as untrusted input (never put it unquoted into a command line, a path,
or a URL), and fields that steer what scripts do are better `read` and set by technicians or the API. The Custom
fields page proposes `read` for new client fields (device fields: `read_write`); existing fields keep their setting.

## Backups

Backup monitoring is per client. A **backup monitor** watches one backup job (or, with an empty job match or one with
`*`, every matching job a source reports) for a client; a job can protect several devices, linked optionally. Results arrive by email, webhook,
SNMP trap, the agent, or the API. Each monitor's rules turn a notification into `success`, `warning`, `failed`, or
`running` and name its job; its schedule says when a result is due; its health is `ok`, `warning`, `failed`, `missed`,
`blocked` (results cannot arrive: its SNMP relay cannot listen on the monitor's port, could not open its firewall, runs
an agent older than 0.1.19, or has been offline for more than 30 minutes; a failed backup still shows as `failed`),
`running`, `pending` (waiting for the first result), or `paused`. `failed` (after `failures_to_alert` failures in a
row), `missed` and `blocked` (both with `alert_missed`), and (optionally) `warning` raise a client alert (`condition_key` `backup:<id>`, no device) that resolves
itself when the backup is healthy again, with an optional ticket and notifications. Results are kept 400 days.

A monitor that takes several jobs keeps the latest state of each and is as healthy as its worst one: a failed job
counts until that job succeeds, whatever the others report, and failures in a row are counted per job. Its one alert
stays open while any job has a problem, and a job that joins it is told with an activity, a note on the ticket, and a
notification. Results that name no job share one state. The monitor's schedule is met by a result of any job; a job is
missed by itself only when it has a schedule of its own (Jobs, below). When no job reports any more (`missed`) or
results cannot arrive (`blocked`) while the alert is already open for a failed job, that is told in the same way.

A job is known by its name and its **part**: the task, plan, or computer that the message names, as the rules
read it (`part_field`, below). Two parts with one name are two jobs, each with its own state, on a monitor for
every job and on one that names that job. `job_match` compares the name only. Results without a part share one state
per name. The presets read:

| Source | Part |
|---|---|
| `proxmox_bs` | the kind of task (a sync with its remote) and the job ID by email; the kind of task and the host by webhook |
| `proxmox_ve` | the node (webhook) |
| `macrium`, `veeam_agent_windows` | the computer in the subject |
| `veeam_br` | what follows the name when it holds a number in parentheses: `2019` in "SQL (2019) (3 objects)" (email) |
| `acronis` | the plan |
| `datto` | `verification` for a screenshot, `warning` or `missed` for a warning; none for a backup, also when the message about a failed backup mentions a screenshot |
| `synology` | an integrity check, a version rotation, or a restore that finished; none for a backup and for every message with a problem |
| `sql_server` | the server and its instance (email; by webhook in `host`) |
| SNMP (Veeam, generic) | the sender's address, unless `snmp_source` is a single address |
| webhooks with the sample scripts | `host` |
| agent, for a monitor without a collecting device | the device |

Where a product's messages name none of these, or its wording is not documented (`synology`, `datto`), `one_per` says
what needs a monitor of its own, or that an alert can stay open longer than the problem: where the wording leaves a
doubt, the rules keep the alert open. Reports through the API have no part.

Only a message that says how the backup went ends a job's failure. One that no rule recognizes (`otherwise: warning`,
such as the status `unknown` that the sample scripts send when they cannot read a result) counts as a warning, but a
failed job stays failed, and its failures in a row go on.

The agent on the collecting device and a script or email that names that device report the same job. The names are
compared without case and domain, and by the first 15 characters where one is cut there, as Windows does. A result that
names another computer, or a SQL Server instance (`SQL01\SALES`; the agent has the instance in the job's name), is
another job. Results that name no computer share the state of the agent's.

A database that SQL Server has no backup of on record ("Database <name>") alerts at once, whatever
`failures_to_alert` says. The system databases `master`, `model`, and `msdb` are the exception on a monitor that takes
several jobs: one without any backup in the history is `pending` ("has no backup yet") and does not alert; one that had
a backup counts like any other database.

### Sources

`GET /rmm/backup-sources` lists the presets: `key, name, platform, summary, channels, job_label, job_hint, schedule`,
the rule sets per channel (`email`, `webhook`, `snmp`), `agent_script`/`agent_product`, `lists_jobs` (the agent's
script also lists the product's jobs; Veeam Backup & Replication and SQL Server), and `one_per` (by channel: what needs
a monitor of its own because the product's messages do not tell it apart; left out when nothing does):

| Key | Product | Channels |
|---|---|---|
| `veeam_br` | Veeam Backup & Replication | email, webhook (post-job script), SNMP, agent |
| `veeam_agent_windows` | Veeam Agent for Windows | agent (event 190), webhook (event-triggered task), email |
| `veeam_agent_linux` | Veeam Agent for Linux | webhook (post-job script) |
| `windows_server_backup` | Windows Server Backup | agent, webhook (event-triggered task) |
| `sql_server` | Microsoft SQL Server | webhook (report steps added to the job), agent (msdb), email |
| `proxmox_ve` | Proxmox VE backups (vzdump) | webhook (notification target, 8.3+), email |
| `proxmox_bs` | Proxmox Backup Server | webhook (3.3+), email |
| `synology` | Synology Active Backup / Hyper Backup | email, webhook |
| `acronis` | Acronis Cyber Protect | email |
| `datto` | Datto BCDR / Endpoint Backup | email (problems only) |
| `cove` | N-able Cove Data Protection | email (problems only) |
| `macrium` | Macrium Reflect | email |
| `linux_script` | restic, Borg, rsync, database dumps (wrapper script) | webhook |
| `generic` | anything else, with your own rules | email, webhook, SNMP |

Where a vendor documents its formats (Veeam's subject and SNMP variables, SQL Server's job email, Proxmox's
notification fields) the rules follow them; elsewhere they look for the usual failure, warning, and success words.
Every monitor can replace its source's rules, and the rule tester shows what a real message turns into.

### Monitors

`GET /rmm/backups` filters `client_id, device_id` (linked, collecting, or relaying), `q, state` (`problem`: failed, blocked, missed,
or warning; or one health), `limit, offset`; returns `{items, total, unmatched}` (the unmatched count in scope). Problems
sort first. Row: the settings below plus `client_name, source_name, email_address` (the monitor's own address),
`has_snmp_community, snmp_relay_device_name, agent_device_name, agent_last_run_at, agent_problem, health, health_reason, last_status, last_result_at,
last_success_at, last_message, last_job, last_size_bytes, consecutive_failures, devices[] {id, name, online}, open_alert_id`, and
`days[]` (the last 14 days in the monitor's time zone: `{date, status, count}`, status
`success|warning|failed|missed|none` from the day's latest result, the worst of them when several jobs reported;
`missed` when a `days` schedule's result never came). `last_*` describe the latest result of any job, and
`consecutive_failures` is the highest of its jobs. `GET /rmm/backups/{id}` is one row, with `jobs[]` and `jobs_limit`
(the most jobs a monitor keeps).

`POST /rmm/backups` and `PUT /rmm/backups/{id}` ("Manage devices"; a monitor stays with its client) take:
`client_id*` (create), `name*`, `source*`, `job_match` (the job as the product names it; empty for any job; `*` is a
wildcard; case is ignored), `notes`, `enabled`, `email_enabled`, `email_from` (addresses or `@domain`,
comma-separated), `webhook_enabled`, `snmp_enabled`, `snmp_source` (IP addresses or CIDR ranges; empty for any),
`snmp_community` (omitted keeps it, `""` clears it; sealed; for a monitor on the server's own receiver a new one must
be at least 8 characters and not a well-known default such as `public` or `private`, since a direct trap is accepted
on its sender address, which can be forged, and the community alone; a community saved earlier keeps working until it
is changed), `snmp_relay_device_id` (the client's device whose
agent receives the traps; `null`: the server's own receiver; with SNMP on, `snmp_source` is then required, no range
broader than /8 for IPv4 or /32 for IPv6, and at most 200 entries across the relay's monitors), `snmp_relay_port`
(1-65535, default 162), `agent_enabled`, `agent_device_id` (required with the
agent; the client's device), `agent_every_minutes` (5-1440, default 240), `rules` (per channel, below; `null` uses the
source's), `schedule`, `timezone` (IANA, default UTC), `alert_failure` (default true), `failures_to_alert` (1-20,
default 1), `alert_missed` (default true), `alert_warning`, `severity` (`minor|moderate|major|critical`, default
major), `notify` (default true), `create_ticket`, `device_ids[]` (the client's devices). Each enabled channel must be
one the source supports.

`schedule`: `{"type": "interval", "hours": 26}` (a result at least every `hours`; missed after that long without one),
`{"type": "days", "days": [1,2,3,4,5], "due": "08:00"}` (a result due by `due` on each day, 0 = Sunday; missed when no
result came since the previous due time), `{"type": "failures", "hours": 24}` (the product reports only problems, as
Datto and Cove do; a problem clears after `hours` without another), or `{"type": "none"}`.

`DELETE /rmm/backups/{id}` deletes the monitor and its history and resolves its alert.

**Jobs.** `jobs[]` has the jobs a monitor has heard from (at most 500), those with a problem first: `id, job` (as its
latest result named it; `""` for results that name no job), `part` (`""` for none), `health, health_reason, last_status,
last_result_at, last_success_at, last_message, last_size_bytes, consecutive_failures, schedule, created_at`. For a
monitor that takes several jobs, by its job match or because several parts report under one name ("Manage devices"; 400
for any other):

- `PUT /rmm/backups/{id}/jobs/{job} {schedule}` (`{job}` is the job's `id`) sets when that job's own result is due: a
  `schedule` of type `interval` or `days`, in the monitor's time zone, or `null` for none. Not for a monitor whose own
  schedule is `failures`. Returns the monitor.
- `DELETE /rmm/backups/{id}/jobs/{job}` removes a job that was renamed or retired: it no longer counts, and the alert
  resolves when no other job has a problem. Its results stay in the history, and its next new result brings it back.

Changing `job_match` drops the jobs it no longer takes; changing the source of a monitor that takes several jobs drops
them all. When a job's next result goes to a more specific monitor, such as a new one that names the job, the job leaves
the monitor that had it, with an activity (`backup.job_moved`) and a note on that monitor's open ticket. A job that is
sent to another monitor's own address or URL instead has to be removed from the first one.

At 500 jobs, a new job takes the place of the healthy one that has been quiet the longest. A job with a problem or with
a schedule of its own is never dropped; when no other is left, the new job is not watched and its result is only in the
history. `health_reason` names the limit when it is reached and all is well, and an activity (`backup.job_limit`)
records it once.

`GET /rmm/backups/{id}/runs?status=&limit=&offset=` lists results newest first (`id, status, channel, job, part,
started_at, finished_at, received_at, size_bytes, duration_seconds, message, has_raw`); `GET
/rmm/backups/{id}/runs/{run}` adds `raw`, what arrived (the email, payload, or trap variables). `POST
/rmm/backups/{id}/collect` runs the agent's collection now. When the monitor watches more than one job, `health_reason`
names each job with a problem, the worst first (five at most, then how many more), with its result's message (for Veeam,
each VM that warned or failed and why).

`GET /rmm/devices/{id}/backup-jobs?source=` ("View devices") returns the jobs a device's backup product has, for a
source with `lists_jobs`: `device_id, device_name, online, source, jobs[] {name, type, scheduled}, collected_at`
(when the device last listed them; null if never), `pending` (the device is being asked), and `problem` (why the last
time it was asked brought no list). `POST /rmm/devices/{id}/backup-jobs {source}` ("Manage devices") asks the device
now: it runs the source's script with its results set aside (job source `system`, `source_ref` `backup-list:<source>`;
one at a time; it waits up to 15 minutes for an offline device) and returns the same. `POST /rmm/backups/{id}/webhook/rotate` replaces the webhook URL (the old one stops working). `POST /rmm/backups/{id}/email/rotate` replaces the monitor's email address (mail to the old one goes to Unmatched).

`GET /rmm/backups/{id}/setup` returns, per channel the source supports, `enabled`, `one_per` (`""` for a monitor with
rules of its own), and `steps[] {title, text, code, lang, file}` with this monitor's address, URL, job, and file names
filled into the sample scripts, plus `email {address, shared, sender}`, `webhook {url}`, `snmp {listening, host, port,
community, source, relay}`, `agent {script, device_id, every_minutes}`, and `job_missing`. With a relay, `host` and
`port` are the relay device's first IPv4 address (private ones first) and the monitor's relay port, and `relay` is
`{device_id, device_name, agent_version, online, addresses[], desired {ports, allow}, sent_at, unsupported_version,
state, state_at, traps, last_trap_at, last_trap_from}`: `state` is the agent's last report (`docs/agent-protocol.md`
section 12), `unsupported_version` the version of an agent that connected without the relay (older than 0.1.19), and
`traps` the number it forwarded. The webhook URL and community string are masked; `POST /rmm/backups/{id}/setup/reveal`
shows them and is audited.

### Rules

A rule set per channel: `only[]` (every rule must match, or the message is skipped: other notifications on the same
channel), then `failure[]`, `warning[]`, `running[]`, `success[]` (the first list with a matching rule gives the
status), `otherwise` (`warning`, `failed`, or `ignore`), `job_field` and `job_pattern` (group 1, or the whole match, is
the job), `part_field` and `part_pattern` (what tells jobs with one name apart: all groups, or the whole match; a comma
joins fields that all count, as in `fields.type, fields.hostname`; leave out anything that changes with each run),
`message_field`. Rules that leave `part_field` out take the source's when they read the job as the source does; `""`
means none. A rule is `{field, op, value}`; ops `contains`, `not_contains`, `equals`, `matches` (a
regular expression, case-insensitive, multi-line), `present`, `absent`. A field may list several, `a|b`: the first set.

Fields: email `subject, body, from, from_name, to, any`; webhook `body` (as received), every JSON key (nested keys
joined with dots: `fields.job-id`), form field, and query parameter, with `status` also read from
`result|outcome|state`, `job` from `job_name`, and `message` from `msg|details`; SNMP `trap` (the trap OID), `source`,
each variable by its OID (no leading dot), and `varbinds`. `any` is all of the text.

`POST /rmm/backups/{id}/test {channel, rules?, job_match?, text | subject, from, body, content_type, address, run_id}`
tries rules (the monitor's, or edited ones) on a sample or on a stored result (`run_id`); `POST /rmm/backup-rules/test
{source, channel, ...}` does the same before a monitor exists. Both return `{outcome {status, ignored, reason, job, part,
message, explicit}, fields[], job_matches, note}`. For email, `text` is the message with its headers, a blank line,
and the body.

### Channels

**Email.** Ticket email reads backup notifications before they could become tickets (logged as `backup` in the
inbound log). A message to a monitor's own address, `<local>+bk-<code>@<domain>`, belongs to it; the address is built
on the shared backup address (`GET/PUT /rmm/backup-settings {email_address}`, administrators; default: the first
ticket mailbox with `+backups`), so the mailbox must accept plus addresses. The same setting holds `defaults` for new
monitors (`{severity, failures_to_alert (1-20), alert_warning, notify, create_ticket, timezone}`; the form fills them
in, existing monitors keep their own); GET adds `company_timezone`, and PUT changes only the fields it sends. Envelope recipients (`Delivered-To`,
`X-Original-To`) count, so Bcc and forwarding work. Without the tag, a message from a monitor's `email_from` is taken
when the monitor's rules recognize it (a rule, not `otherwise`, gave the status) and its job matches; the most
specific monitor wins (one that names the job before one with `*`, and that before one for every job). A message to the
shared address that no monitor claims goes to Unmatched, and so does one for a
job its monitor does not watch. Anything else becomes a ticket as usual.

**Webhook.** `GET, POST, or PUT /api/v1/public/backup-hooks/{token}` (no sign-in; the token is the monitor's, sealed at
rest; 120 calls a minute). The body may be JSON (read leniently: raw control characters are tolerated), a form, or text;
query parameters count too. Read: `status`, `job`, `host` (the computer, when several report to one URL), `message`,
`started_at` and `finished_at` (RFC 3339, Unix seconds, or `/Date(ms)/`; `timestamp` counts as the finish),
`size_bytes`, `duration_seconds`. Replies `202 {ok, status, job, duplicate}`, or `200 {ok, ignored, reason}` when the
rules skip it or the job is another one's. A result with a finish time is stored once per job and part. The body has 30
seconds to arrive (then `408`), and the first 256 KiB of it are read.

**SNMP traps.** Two ways in. Through a relay (`snmp_relay_device_id`): the agent on a device in the client's network
listens on `snmp_relay_port` and forwards each trap over its own connection (agent 0.1.19 and later;
`docs/agent-protocol.md` section 12). The relay accepts only the senders its monitors name (a relayed monitor must
name at least one) and keeps a Windows Firewall rule limited to them; a monitor saved without a sender is left out
of the relay and shows as `blocked`. A relayed trap goes only to the monitors that use that relay,
and one they do not claim is listed under Unmatched with the relay's client and device. Or at the server's own
receiver: off unless `KAJIGGER_SNMP_LISTEN` is set (for example `:162`; publish the UDP port in Docker), at most 200
traps a second and 50 a second from one address, for monitors without a relay. A trap is matched against every
client's monitors without a relay, so two clients that use the same sender range would be told apart only by their
community strings; prefer a relay on the client's own network. Traps are not encrypted, so the receiver needs a VPN or site-to-site
link; the relay does not. Either way SNMP v1 and v2c, and a trap goes to the monitor whose `snmp_source`, community
string, rules, and job match; otherwise to Unmatched (one row per sender and trap, at most 500 a client, or without a
client, and 50 from one sender). Veeam's job trap carries the job
name in `1.3.6.1.4.1.31023.1.1.102` and the result in `.103`; per-machine traps (with `.107`) are skipped.

**Agent.** A monitor with the agent on runs its source's built-in script ("Report backup status: Veeam Backup &
Replication", "Veeam Agent", "Windows Server Backup", or "SQL Server") on `agent_device_id` every
`agent_every_minutes` while the device is online (job source `system`, one run per device and source). Any script can
report with lines `KJ-BACKUP {json}`: `product*`, `job`, `status*` (`success|warning|failed|running`), `started_at`,
`finished_at`, `last_success_at`, `size_bytes`, `duration_seconds`, `message`. A line goes to the client's monitor
that collects on that device (or, without a collecting device, is linked to it) for the same product and job; else to
Unmatched with the client and device. The same run reported again is stored once: a line with `finished_at` by that
time, and a line without one when it has the status of the latest result stored for that device, product, and job (so
failed, success, failed stores the second failure too). A collection run that stores no
result leaves what it printed in `agent_problem` on the monitors it serves (for example that it cannot read the
product's history), or how the run ended; the next run that stores one clears it. The SQL Server script reads job
history through `sp_help_job` and `sp_help_jobhistory` and needs the agent's account (SYSTEM) in msdb's
`SQLAgentReaderRole` with `SELECT` on `dbo.backupset`; the setup shows the T-SQL. A script can also list the
product's jobs with one line `KJ-BACKUP-JOBS {"product": ..., "jobs": [{"name", "type", "scheduled"}]}` (at most 500
jobs); the latest list for a device and product replaces the one before. Built-in scripts that a release
fixes are updated on existing installs unless someone edited them; the old content stays in the script's history.

**API.** `POST /rmm/backup-reports` ("Manage devices"; for integrations with an API key) takes the `KJ-BACKUP` object
plus `monitor_id` (stored on that monitor) or `device_id` (routed like an agent report).

### Unmatched

`GET /rmm/backup-unmatched?client_id=` lists results no monitor claimed, newest first: `id, channel, client_id,
client_name, device_id, device_name, source` (the preset it looks like), `source_name, sender, job, status, summary,
raw, count, first_seen_at, last_seen_at`. Repeats of the same sender, source, and job add to `count`. `POST
/rmm/backup-unmatched/{id}/monitor` takes monitor settings, creates the monitor, and records the result as its first;
`DELETE /rmm/backup-unmatched/{id}` dismisses it. Entries are dropped after 30 days without a repeat.

## Alerts

`GET /rmm/alerts` filters `client_id, device_id, status` (default open + acknowledged; `open`, `acknowledged`, `resolved`, `all`), `severity` (comma list), `q`.
Row: `id, device_id, device_name, device_online, client_id, client_name, condition_key, kind, severity (none|minor|moderate|major|critical), title, message,
status, data, ticket_id, ticket_number, triggered_at, acknowledged_at, acknowledged_by_name, resolved_at`.
`POST /rmm/alerts/{id}/ack`, `/resolve`, `/ticket` (-> `{ticket_id}`; creates or returns the linked ticket).

## Patching

`GET /rmm/patches` filters `client_id, kind (os|software), status (comma list of pending,approved,rejected,installed,failed), severity (comma list, compared with `rated_severity`), q`. The highest `rated_severity` comes first.

- Without `device_id`: one row per update: `kind, update_id, kb, title, severity (critical|important|moderate|low|unspecified), rated_severity, category, optional, new_version, released_at, devices, pending, approved, rejected, installed, failed, waiting, auto_approve_from, auto_approve_until`, and for third-party updates `icon_hash` (the icon of the installed program whose name starts with the update's title, on the devices listed) when a device reported one.
- With `device_id` (or `update_id` to list the devices needing one update): `id, device_id, device_name, device_online, client_id, client_name, update_id, kind, kb, title, severity, rated_severity, category, optional, current_version, new_version, size_bytes, released_at, status, decided_by, reboot_required, error, failure_code, cause, failed_tries, last_failed_at, retry_after, detected_at, installed_at, auto_approve_at`. `failure_code` and `cause` are set on Windows updates that fail (see "Windows updates that fail").

`severity` is Microsoft's rating. `rated_severity` is what the update counts as in approvals, the `patch_failed` alert, and reports:
an unrated security update counts as `important`, an unrated critical update as `critical`; third-party updates are `unspecified`.

`auto_approve_at` is set on a `pending` update that waits out its deferral: the time the deferral ends, when the policy or a rule
approves it. It is null for an update that waits for a technician, and for every other status. On the rows per update, `waiting`
counts the pending devices that have one, and `auto_approve_from` and `auto_approve_until` are the earliest and latest.

`category` is what the agent reported (`security`, `critical`, `definition`, `rollup`, `service_pack`, `feature_pack`, `upgrade`,
`driver`, `tool`, `update`, `other`, or `software`). `optional` is true for an update Windows Update offers only on request, such as a
preview of the next cumulative update; agent 0.1.31 and older do not report it, so their updates are never optional.

`POST /rmm/patches/decide`: `{action: approve|reject|reset, ids: [device patch ids]}` or `{action, update_id, kind, client_id?, rule?: {global, policy_ids, note?}}`
(every device needing that update, at one client when `client_id` is set) -> `{updated, rule_id?, rule_updated?}`. `pending` means "awaiting a technician's approval".
`rule` also saves an approval rule for that exact update (Auto approve for `approve`, Blocked for `reject`; not allowed with `reset`) and applies it
at once; `rule_updated` counts the other device patches it changed. `decided_by` is `policy`, `rule`, or the technician's name.

Third-party updates install in one Chocolatey run per device (`software_upgrade`). When the run fails, only the packages Chocolatey
says failed are marked `failed` with its reason (`Exit code 1603: ...`, or plain words for a download the community repository
turned away and for packages that are out of step), from its Failures list or from what it printed for each package as it went.
For a package that installs a Windows app (MSIX), the reason is the agent's own (`Windows app package: <id>: <reason>` in the
job's output, agent 0.1.46 and later; docs/agent-protocol.md, section 3) when it could not install the app for all users. So it is
for a package whose download changed or whose script names a missing installer (`Package problem: <id>: <reason>`, agent 0.1.47 and
later); for older agents the server says so in plain words from Chocolatey's output.
The others updated, or were never reached and go in the next run. When it names none of the run's packages (a timeout, or output
cut short), every package of the run is marked `failed`. The inventory the agent sends after the run marks the packages that did
update as installed. Failed updates alert through the policy's `patch_failed` condition, not one alert per run.

A failed update, Windows or third-party, keeps trying without a technician approving it again. `failed_tries` counts the installs
that failed in a row and `last_failed_at` is when the last one failed. The scheduled install runs include it in every window for
its first 3 failures; after the 3rd, `retry_after` is set and the runs leave it out until then: 2 days after the failure, then 4,
then 7 for every failure after that, each less 12 hours so a window at the same time of day is not missed. An update that can
never install so tries once a week, and the policy's `patch_failed` condition keeps alerting for it. Reject it to stop the tries;
approve it again to try it in the next window without the wait. Install now and Install approved updates install only what is
approved. A decision, an install, or a newer version of a third-party update sets `failed_tries` back to 0 and clears
`last_failed_at` and `retry_after`.

### Windows updates that fail

A new version of Windows installs during a restart, so it counts as installed only when the device no longer lists it after
that restart. When it does, the update becomes `failed`.

`GET /rmm/devices/{id}/update-failures` -> `{items, total, repair_blocked, active_repair}`. It lists the Windows updates with
status `failed`, and the `pending` and `approved` ones that failed to install, which Windows also tries by itself. An
update leaves the list when it installs. Per item:

- `id` (as in `/rmm/patches`), `update_id, kb, title, status, error`, `code` (`0xC19001E1`, or empty when Windows gave
  none), `failed_at, times, retry_after`.
- `cause`: `{key, title, confidence, detail, next, repairs[]}`. `confidence` is `found` (the device shows it), `likely`
  (Microsoft's explanation of the code), or `unknown`: the code and the device do not say why, and `next` is only what is
  worth trying first. `next` says what to do, `repairs` which repairs can help, best first. The key `service_turned_off`
  names no repair, and a policy starts none: something on the device, such as another management tool, disabled the Windows
  Update service during the installation, at most a minute before the failure, and would do so again. `detail` says how many
  seconds before the failure.
- `evidence`: what the device found (docs/agent-protocol.md, section 3.4).
- `repairs`: the last 30 days, newest first: `{id, update_id, title, repair, source (manual|policy), by, status
  (running|restarting|success|failed), error, job_id, install_job_id, created_at, finished_at}`. `repairs_did_not_help` is
  true when a repair was done and the update failed again afterwards.

`repair_blocked` says why the device takes no repair now (offline, agent too old, or agent in safe mode), or is empty.
`active_repair` is the one that runs, or null.

`POST /rmm/devices/{id}/update-repairs {patch_id, repair, then_install}`: `repair` is `reset_update_files`,
`repair_system_files`, `free_disk_space` (docs/agent-protocol.md, section 3.4), or `restart`, which restarts the device with the
policy's delay and message. With `then_install` the update installs right after the repair, if that worked and the update is
approved. 409 when `repair_blocked` applies, when Windows updates are being installed, or when another repair runs; 404 when the update is not failing. While a repair runs, `patch_install` with
Windows updates answers 409 too. A repair is audited and in the device's activity.

`patching.auto_repair` (default false) lets a policy run repairs by itself, in the install window and before its installs:

- Only for a `failed` update that the window would try again (`retry_after` has passed), whose cause is `found` or whose code
  names it, and only `reset_update_files`, `repair_system_files`, and `restart`. A code that does not say why, such as
  `0xC19001E1`, starts nothing.
- `restart` only when `patching.reboot.mode` is not `none`.
- One repair at a time on a device, never in maintenance mode, and per update in 30 days at most two, each repair once. A repair that a technician ran is not
  run again either.

The window's updates install after the repair, whether it worked or not, unless four hours have passed.

A policy decides each Windows update by its category, in `patching.approvals`:

- Security updates by severity: `security_critical`, `security_important`, `security_moderate`, `security_low`, and
  `security_unspecified` (unrated, which includes most monthly cumulative updates).
- One setting for each other category: `critical_updates` (Critical updates: fixes that are not security fixes), `rollups`,
  `updates`, `service_packs`, `feature_packs`, `upgrades`, `drivers`, `definitions`, `tools`.
- The severity settings `critical`, `important`, `moderate`, `low`, `unspecified` (MSRC severity) decide updates of no known
  category, and every security severity or category set to `severity` (Follow severity) or not set at all. There, when Microsoft
  leaves the severity blank, Critical updates count as `critical` and Security updates as `important`. A policy saved before
  categories had settings sets none of them, so it decides every update as it did. `drivers`, `definitions`, and `feature_packs`
  never follow severity (they had settings of their own before), and `upgrades` not set follows `feature_packs`, which covered
  upgrades before.
- `optional`: `manual` holds optional updates for a technician even where their category approves them, `reject` rejects them, and
  `category` (or not set) lets their category decide. It never approves an update its category rejects.

Each value is `approve` (install in the next install window), `manual` (wait on the Patching page for a technician), or `reject`;
a setting that is not set, and has nothing to follow, waits for a technician. Saving a policy refuses unknown settings and values.
The built-in policies set every category explicitly. Every approval waits out `defer_days` after the update's release, or after the device first listed it when the release
date is not known, whatever approved it, except definition updates: until then the update is `pending` with `auto_approve_at`, and the server approves it at
that time (deciding it again with the device's current policy and rules), so it makes the next install window after it. Approved patches install in the policy's install window, or now via the device action
`patch_install`. A policy with `patching.enabled` false approves nothing itself and neither scans nor installs on a schedule, but
approval rules still decide its devices' updates; what they approve installs when a technician runs `patch_install`.

### Approval rules

Patching > Auto approve and Blocked. A rule has `action` `approve` (Auto approve) or `reject` (Blocked) and `match_type`:

- `update`: `match` is a KB number (a bare number or `kb 1234567` is stored as `KB1234567`), a Windows update ID, or a Chocolatey
  package ID. A KB rule covers every update with that KB.
- `severity` (Auto approve only): `match` is a severity and everything above it: `important+` approves Important and Critical,
  `unspecified+` every severity. Severities run `unspecified`, `low`, `moderate`, `important`, `critical`, and updates are rated
  as a policy's Approval by severity rates them (an unrated security update counts as `important`, an unrated critical update as
  `critical`). `critical+` is saved as `critical`. A severity rule never covers drivers, feature packs, upgrades, or definitions.
- `category` (Auto approve only): `match` is a category key (`security`, `critical_updates`, `rollups`, `updates`, `service_packs`,
  `feature_packs`, `upgrades`, `drivers`, `definitions`, `tools`), alone (every severity) or with a severity and everything above
  it, rated the same way (`security:moderate+`). `rollups:unspecified+` is saved as `rollups`.
- A severity without `+` (`important`, `security:important`) is the form rules had before 0.1.7 and is still accepted: it approves
  that one severity, and in a category rule the severity Microsoft gave the update (`unspecified` for unrated).

Severity and category rules apply on every device in their scope, including where the policy does not manage Windows updates,
and have two options:

- `optional` (default false): also approve optional and preview updates whose policy sets `optional` to `manual` or `reject`.
  Without it they leave those alone; a rule for the update itself approves them either way.
- `defer_days` (0 to 365, default null): days after release before the approval takes effect. Null waits out the policy's
  `defer_days`. Definition updates never wait. When several rules cover an update, the shortest wait applies.

Rules for one update take neither option: they decide the update at once.

Scope: `global: true`, or `global: false` with `policy_ids` (devices those policies apply to, directly or through a policy that inherits from them). There is one
rule per action, match, and options; saving another with the same ones merges the scopes, and an edit that would make two rules alike is refused (409). Saving an update rule also takes the opposite decision for the same `match` out of
its scope: a global rule deletes the opposite rule, a policy rule removes its policies from the opposite policy rule.

Order for each detected update: update rules (by the device's policy stack: its strongest policy, then that policy's parents, then the next
policy and its parents, and so on, then global; at the same place Blocked wins), then severity and category rules, then the policy's approval settings. Creating or changing a rule applies it at once: waiting patches take
its verdict, a block also stops approved and failed patches that have not installed, and an approval lifts an earlier rule's block. A
technician's rejection stands, and deleting a rule changes no decision already made. A rule's own `defer_days` moves the
`auto_approve_at` of the waiting patches it covers. Waiting patches are decided again each time the device reports its updates (a
scan, or its full inventory every `agent.inventory_minutes`), and when their `auto_approve_at` passes, so a deferral runs out
without a scan, on time, even while the device is offline.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/patch-rules?action=approve\|reject` | `id, action, match_type, match, kind (os\|software\|null), kb, title, global, note, optional, defer_days, policies [{id, name}], created_at, updated_at, created_by_name`. `kind`, `kb`, and `title` describe the update from what devices reported, for display. Severity rules first, then category rules. |
| POST | `/rmm/patch-rules` | `{action, match_type (default update), match, global (default true), policy_ids?, note?, optional?, defer_days?, kind?, title?}` -> `{id, updated}` (device patches changed now). For an update rule, `kind` (`os` or `software`) and `title` name the update before any device reports it, such as a package picked from the catalog; a KB number with `kind: software` is refused. |
| PATCH | `/rmm/patch-rules/{id}` | `{global?, policy_ids?, note?, optional?, defer_days?}` -> `{updated}`. What a rule matches cannot change; `defer_days: null` goes back to each policy's deferral. |
| DELETE | `/rmm/patch-rules/{id}` | |

## Antivirus and threats

`GET /rmm/antivirus` (device filters as in the device list): `id, client_id, client_name, device_name, online, role, health, isolation_actual, isolation_desired, product, status (the av.status object), other_products, preferences {cloud_protection, pua_protection, network_protection}, policy_locks [{feature, source: group_policy|mdm, setting}], active_threats, total_threats, defender_managed, status_error, av_reported_at, av_report_overdue, av_report_state, av_last_online_at, av_known_product, av_known_product_at` (the last seven as in the device detail). Devices with active threats come first. Devices whose report is overdue come last when they are offline, and with the states `other_product` and `agent_outdated`.

`GET /rmm/threats` filters `client_id, device_id, status` (`active` = active or failed; or a comma list of `active,quarantined,removed,allowed,failed`), `q`.
Row: `id, device_id, device_name, device_online, isolation_actual, client_id, client_name, threat_key, name, severity (low|moderate|high|severe|unknown), category, status, resources[], process_name, user_name, action, detected_at, resolved_at`.
Act on a threat with the device action `av_threat_action`; scan with `av_scan`; isolate with `/isolate`.

### Turning protections back on

The device action `av_enable` queues the agent job of the same name (docs/agent-protocol.md section 3.1), which turns
Microsoft Defender protections on with `Set-MpPreference`, reads them back, refreshes the `antivirus` inventory, and
reports per protection whether it took and why not (a Group Policy or Intune setting, another antivirus product,
passive mode, tamper protection, the cmdlet's error). The job's `result.features` has one entry per protection:
`{feature, result: turned_on|already_on|still_off|not_supported, cause?, reason?, warning?}`.

- `params`: `features` (any of `realtime_protection`, `behavior_monitoring`, `ioav_protection`, `cloud_protection`,
  `pua_protection`, `network_protection`; duplicates are dropped and the order is the agent's), or `all: true` for
  every one of them that is off on the device. 400 for an unknown name, for neither, and for `tamper_protection`
  (Windows does not let scripts change it: the error says to use the Windows Security app, an Intune antivirus policy,
  or the Microsoft Defender portal) and `network_inspection` (no setting of its own).
- Needs `devices.run`, in bulk as one device at a time (403 otherwise).
- Audited as `run` on the device (bulk: `bulk`), with the job's name ("Turn on real-time protection", "Turn on 3
  Defender protections", "Turn on Defender protections" for `all`) and, for several, the protections.
- Refused by an agent in safe mode. Agents older than this job fail it with `unsupported job kind`.
- `warnings` (in the `/actions` response, and per device in the bulk response): one sentence per requested
  protection that the device's IT-Kajigger policy keeps off while it manages Defender, naming the policy (or "this
  device's overrides of the policy"). The job still runs; the agent sets the protection back the next time it applies
  the policy, at the latest within a day.
- `GET /rmm/devices/{id}/policy` returns the same information ahead of time as `antivirus_turns_off`: protection ->
  the value the policy sets (`off`, `disabled`, `audit`, ...), empty when the policy does not manage Defender.
- The `antivirus` inventory's `policy_locks` names machine policies (Group Policy, MDM) that keep a protection off; the
  UI shows them next to the protection.

## Software inventory

`GET /rmm/software?client_id=&q=`: one row per title: `name, publisher, devices, versions, latest_version, package_id`.
`GET /rmm/software/devices?name=&client_id=`: `device_id, device_name, client_id, client_name, online, version, install_date, source, package_id`.

A device's software (`GET /rmm/devices/{id}/software`) is one row per app. An installed program belongs to a Chocolatey
package by the package list's names, an earlier repository lookup, or a package installed on the device whose ID the
program's name spells or starts ("Google Chrome" is googlechrome, "LibreOffice 26.8.3.1" is libreoffice-fresh).

- A program a package on the device installed is one row: the program's name, version, and details, with
  `managed: true`, `source: "choco"`, `package_id`, and `package_version` (what Chocolatey last installed; a program
  that updates itself can be ahead of it). The package's `.install` or `.portable` variant is in `includes`, as are
  Chocolatey's extensions and the Windows updates it installs for itself, under the `chocolatey` row.
- When a package has several programs, the one at the package's version (else the newest) is the row. Others whose
  names state the same architecture, or none, are `duplicates`: another install of the same app, such as an old
  7-Zip from a different installer left next to the package's. Others for another architecture (both Visual C++
  redistributables) are in `also`.
- `replace` is the plan for Replace with Chocolatey: `{package, remove: [{name, version}], force}`. For a managed row
  with duplicates it removes the duplicates and installs the package again (`force`); for a program that matches a
  package installed some other way it removes the program (and its duplicates) and installs the package. `null` when
  there is nothing to replace.

`POST /rmm/devices/{id}/software/replace` takes `remove` from that row's program and duplicates only (at most 20),
needs agent 0.1.34 or later (the `software_replace` capability), and queues the `software_replace` job
(docs/agent-protocol.md section 3). The agent finds each program in the device's own uninstall registry keys and runs
its uninstaller: `msiexec /x` for a Windows Installer product, else its quiet uninstall command. A program installed
for one user only, or without a silent uninstaller, is left in place and named in the job's error.

`GET /rmm/software/duplicates?client_id=`: apps installed more than once on a device, by package, most devices first:
`{items: [{package, name, icon_hash, devices: [{device_id, name, client_id, client_name, online, keep: {name, version},
managed, replace}]}]}`. `replace` is the device's plan, as above.

`GET /rmm/software/failures?client_id=&device_id=`: failed Chocolatey installs, uninstalls, and replacements. Per
device and package, the last `software_install` or `software_replace` job (the later of the two decides), and
separately the last `software_uninstall` job, of the last 14 days counts when it failed (or timed out), nobody cleared
it, and the package is still missing (or, for an uninstall, still installed). Row: `device_id, device_name,
client_id, client_name, online, action (install|uninstall|replace), package, version, name, reason, failed_at, job_id,
source (policy|manual), removed, fix_package`. For a replace, `name` is the app (the first removed program's name
without its version) and `removed` lists the programs the job removed before the install failed: they are gone from
the device, so the failure is the only trace of the app. `reason` says why in words where the output shows a known
cause, else Chocolatey's line for the package under "Failures", else the job's error. The known causes:
- the community repository refusing downloads with HTTP 429;
- another product's copy of Chocolatey stopping Chocolatey's installer (on a device whose agent is older than 0.1.36,
  which installs its own copy next to the other one, the reason ends by saying to update the agent);
- two of Chocolatey's packages out of step (an installed package requires an exact version of another, and a
  different version is installed), which makes Chocolatey refuse every install on the device. From agent 0.1.39 the
  agent updates both packages itself and installs again (docs/agent-protocol.md, section 3); when that update fails,
  the reason is the agent's error (`Chocolatey is blocked on this device: ...`, naming the pair). For older agents
  `fix_package` names the package whose update puts them back in step (otherwise null);
- a package that installs a Windows app (MSIX), which Windows does not allow for the system account: from agent 0.1.46 the
  agent installs the app for all users, and when it cannot, the reason is the agent's;
- the proxy of the device's policy (see "Chocolatey proxy"): the reason is the agent's error.

A failed install, uninstall, or replace raises no alert: the device's Software tab shows it as a red row (a failed
uninstall marks the app's own row) with Install again (`software_install`; after a replace the old copy is already
removed), Update `fix_package` when there is one (`software_upgrade`), and Clear; Software inventory lists them in a
banner with a review dialog. A policy tries its packages again every 6 hours. Alerts such failures raised before are
resolved when the server starts.

`POST /rmm/devices/{id}/software/failures/clear {job_id}`: needs `devices.run` or `devices.manage`. Takes a failure
off the Software tab and Software inventory (`jobs.failure_cleared_at`, audited). The job stays in the device's job
history, and a later try that fails is listed again. 404 for a job that is not a failed (or timed out) software job
of that device, or was cleared already.

## Chocolatey for Business

One Chocolatey license for every client, and the package sources Chocolatey uses. Nothing changes on devices until
something here is set; from then on every Chocolatey job (`software_install`, `software_uninstall`,
`software_upgrade`, `software_replace`, `patch_scan`) carries the settings, added as the job is sent, so the license
and passwords are never stored with a job. Agents from 0.1.35 put the license in place, install Chocolatey's licensed
extension, and set the sources before they run Chocolatey (docs/agent-protocol.md section 3, `chocolatey`). When the
stored license or a source's password cannot be read, these jobs fail and say so; none runs with the sources the device
happens to have. Windows updates do not wait for it: a `patch_scan` is then sent for Windows updates only (its `note` says
why), `patch_install` runs as always, and the server leaves out what devices list as missing third-party updates, so the
ones listed keep their status until the value is entered again. Two facts about the device itself still count: an update
whose package has the new version, or is gone, is closed, and a device that reports that it has no Chocolatey has none to
install (`patch_summary.scans`). A refused `software_upgrade` is no failed try of its updates: the first install window after
the value is entered again installs them.

A source's user name and password reach every device that runs Chocolatey jobs, and a device's administrators can
read them (and process auditing can record the password while `choco source add` runs). The feed account must be able
to read packages only, never publish them. Sources apply to every client, so one account serves all of them.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/choco/business` | `{license: null or {id, name, type, expires}, license_unreadable, problem, sources: [{name, url, priority, username, has_password}], community}`. `license_unreadable`: a license is stored but cannot be read, so it has to be uploaded again. `problem` (text or null): why Chocolatey jobs fail, naming the license or source password that cannot be read and where to enter it; the Patching pages show it. Never the license file or a password |
| PUT | `/rmm/choco/business` | admin. `{sources: [{name, url, priority, username, password?}], community}` (at most 10 sources). A name is letters, digits, dots, dashes, and underscores (not `chocolatey` or `chocolatey.licensed`); the address is http or https; priority 0 to 100 (1 first, 0 none). `password` left out keeps the saved one, `""` clears it. `community: false` turns Chocolatey's community repository off on devices. Passwords are sealed |
| PUT | `/rmm/choco/business/license` | admin. `{license: "<license ...>"}`: the text of `chocolatey.license.xml` (a signed `<license>` document, at most 64 KiB) -> what it says. Sealed |
| DELETE | `/rmm/choco/business/license` | admin. Devices remove the license they were given with their next Chocolatey job |

## Chocolatey proxy

`third_party.proxy` in a policy is the HTTP proxy Chocolatey uses on its devices: `address` is a host name or an IP address
alone, `port` is 1 to 65535. Anything else in the address (`http://`, a port, a user name, spaces) is a 400, and so is one
value without the other. Unset by default, and devices then use Chocolatey as before.

- It counts for every Chocolatey run on the device, by policy or by a technician, also while `third_party.enabled` is false:
  installs, updates, uninstalls, replacements, the search for updates, and installing Chocolatey itself
  (docs/agent-protocol.md, section 4.5).
- `{"address": "", "port": 0}` is a value of its own: no proxy, also where a weaker policy sets one. Leaving the key out
  leaves the choice to the other policies. A policy sets both values or neither, so a device never gets the address of one
  policy with the port of another.
- A proxy set by hand in Chocolatey on a device stays there. The policy's proxy goes before it; without one, Chocolatey uses
  the device's own again.
- Needs agent 0.1.50 or later. Older agents ignore it until they are updated.
- Proxies that ask for a user name and password are not supported. The job's error then says that the proxy asks for them.

## Chocolatey packages

For the package ID field of the Install package and managed package dialogs.

`GET /rmm/choco/packages?client_id=`: `{items: [{id, name, category, listed, devices, seen_as}]}`. The package list
(`listed: true`, see below) merged with the packages found on devices (of one client with `client_id`); `devices`
counts the devices that have the package, each once. Packages on devices come first, most devices first, then the
rest of the list in its order. The browser filters the list as the technician types.

A package is found on a device when:

- Chocolatey's own inventory (`source: "choco"`) has it. Chocolatey itself, its `.extension` packages, and `KB…`
  update packages are left out: Chocolatey installs those as dependencies. A `.install` or `.portable` package counts
  toward its main package (`7zip.install` toward `7zip`) when that is in the list or on devices.
- An installed program (`source: "registry"`) matches a list entry: its name, one of its `installed_as` names, or its
  package ID without punctuation ("Google Chrome" is `googlechrome`). Names are compared without case, bracketed
  notes, versions, architectures, and languages, so "7-Zip 26.06 (x64)" matches "7-Zip". An `installed_as` name ending
  in `*` matches every name that starts with it at a word boundary ("Java 8 Update*").
- An installed program that matches nothing in the list was looked up in the Chocolatey community repository and a
  moderated package has its name as title (or its name, without punctuation, as ID). The server looks names up in the
  background after this request, at most 40 per run and one per second, most widespread first, and checks them again
  after 30 days (7 when nothing was found). The `choco` setting `{"lookup_installed": false}` turns lookups off
  (`GET`/`PUT /settings/choco`).

`seen_as` is the installed program name most of those devices list, when the package was recognized from one. A list
entry that is hidden is left out, and so is the same package found on devices.

### Package list

Administrators only (Administration > Chocolatey packages). The packages technicians pick from, filled once with a built-in
list of packages managed service providers commonly install. A crud resource (list, get, create, `PATCH`, `DELETE`)
at `/rmm/choco/catalog`: `id, package_id*, name*, category, installed_as, hidden, created_at, updated_at`, in the order
they were added. `package_id` is stored in lower case
and is unique; `installed_as` holds at most 20 names of up to 200 characters. Setting `hidden` removes a package from
the suggestions, including when it is found on devices; deleting the row forgets it, so a package found on devices is
suggested again.

`POST /rmm/choco/catalog/bulk {ids: [1-1000 row ids], hidden: true|false}` removes several packages from the list at
once, or adds them back -> `{changed}` (the rows whose state changed; one audit entry names them).

`GET /rmm/choco/search?q=`: `{items: [{id, name, version, downloads, approved, summary}]}`. The latest packages in the
Chocolatey community repository that match `q`, most downloaded first, at most 20. `approved` is false for packages
the repository's moderators have not approved. Characters other than letters, digits, spaces, and `.-_+#` are turned
into spaces (the repository refuses some, such as `&`); `q` needs two letters or digits and at most 100 characters.
Every word must match. Results are kept for ten minutes. `502` with `code: "choco_unreachable"` when the repository
cannot be reached; the ID can still be typed by hand.

## Enrollment and agent builds

Enrollment tokens are retiring: install commands use deployment IDs (above, under device folders). Tokens keep working until they
are revoked, and agents that hold one switch to their client's deployment ID when they connect. The web app only lists and
revokes them, from the client's settings.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/enrollment-tokens?client_id=` | `id, name, token_prefix, client_id, client_name, device_role (auto|workstation|server), folder_id, folder_name, expires_at, max_uses, uses, revoked_at, active, created_at, created_by_name` |
| POST | `/rmm/enrollment-tokens` | `{name, client_id*, device_role?, folder_id? (a folder of that client; new devices enroll into it), netbox_site_id?, expires_in_days?, max_uses?}` -> `{id, token, install_command, reinstall_command, manual_command, download_url, agent_published, plain_http}`. The token and commands are shown once. `plain_http` is true when the server's address is `http://`: the agent then refuses to install unless `-AllowHttp` (script) or `--allow-http` (manual) is added, which the commands leave to the person installing |
| DELETE | `/rmm/enrollment-tokens/{id}` | revoke |
| GET | `/rmm/agent-releases` | `id, version, os, arch, component (agent|tray|remote|viewer|support|jit_broker|jit_ui|jit_credprov|jit_elevprov), sha256, size, active, created_at, signature` (see Code signing) |
| POST | `/rmm/agent-releases` | admin, multipart: `file`, `version` (e.g. 0.1.0), `component`, `os`, `arch`. For the agent component, `rollout` = `pilot` or `all` also starts a rollout (with `pilot_group_id`, `pilot_percent`, `max_failures`, `auto_promote_hours` as for `POST /rmm/agent-rollouts`; `1` is accepted for `all`). -> `{id, sha256, size, signature, signing_note?, rollout?}`. A Windows build is signed when it is published (see Code signing). Publish the tray build of a version before its agent build, so agents can take both together. The JIT admin module's programs (`jit_broker`, `jit_ui`, `jit_credprov`; Windows only; `jit_credprov` must be a DLL and the others programs, built for `arch`, with a `ProductVersion` equal to `version`) are offered to devices whose policy turns on `jit.enabled` once all three of one version are published (docs/agent-protocol.md section 14.1). Agent 0.1.26 adds a fourth program, `jit_elevprov` (the elevation provider, a DLL checked like `jit_credprov`): from the module version that first ships it, a build is complete only with all four, and it is offered only to agents at 0.1.26 or later (docs/agent-protocol.md section 14.5). |
| DELETE | `/rmm/agent-releases/{id}` | admin. Its rollout goes with it. |
| GET | `/rmm/build-bundle` | `{uploads_allowed, builds[] ({component, version, os, arch})}`: the builds that came with this server, and whether it takes others |

## Agent updates

The server decides which agent version each device should run and tells the agent with an `update` message: when
the agent connects, about every five minutes while it stays connected, and whenever a release, a rollout, or a policy
changes. A device that was offline when a release was published is therefore offered it when it reconnects. In order:

1. A version a technician asked for with "update now" (ignores the policy, the window, and rollouts; may be older).
2. Nothing, when the policy's `agent_update.auto` is false.
3. The policy's `agent_update.pin_version` (may be older than what the device runs).
4. The newest release above the device's version whose rollout is active and includes the device.

Cases 3 and 4 wait for the policy's update window. After a failure the same version is offered again after 15
minutes, then 1, 4, 12, and 24 hours; after five failures the server stops until someone uses "update now". A build
without a rollout is only used for new installs, pinned policies, and "update now". Agents in safe mode are never
offered updates. While an agent is replacing itself (up to five minutes after it reports `started`) new jobs wait.

A device that was offered an update is offered nothing else for an hour, unless it reports a failure or connects again:
it is downloading the build or waiting for running jobs. The same goes for every device while the server registers the
builds that came with its own update, usually a few seconds. In both cases `agent_update.state` is `waiting` with the
reason, and "update now" answers `offered: false` with it; the request is kept and acted on afterward.

For two minutes after an update succeeded or was rolled back, nothing further is offered to that device, in any of
the four cases; its `agent_update.state` is `waiting` with the reason, and "update now" answers `offered: false`
with it. The server looks at the device again when the two minutes are over. The reason: the restart helper of
the last update is still watching the service, and a second update in that time made it put the wrong files back.

**Rollouts** offer one agent release (`version`, `os`, `arch`) automatically. `stage` is `pilot` (only the pilot ring:
the devices matched by the device group `pilot_group_id`, a stable `pilot_percent` of all devices, or both) or `all`.
A halted build is also no longer "the newest build": new installs and "update now" without a version skip it
until its rollout is resumed or removed. `state` is `active`, `paused` (by a person), or `halted` (by itself: see
Pausing after failures). With `auto_promote_hours` a pilot becomes `all` by itself once that many hours have passed
with at least one success and no failed device that counts (see below; when failures do not pause rollouts: with at
least one success).

**Pausing after failures** protects the other devices from a bad agent build. The `agent_updates` setting says whether a
rollout pauses itself (`pause_on_failures`, true unless changed) and after how many failed devices (`max_failures`, 2
unless changed, 1 to 1000). A rollout's own `max_failures` goes before the setting's number; null, the default, follows
the setting. When `pause_on_failures` is false, no rollout pauses itself, whatever its own number says.

- A device counts while its last attempt from the rollout failed or was rolled back. It stops counting when the version
  is offered to it again, and counts again if that attempt fails too.
- A device that could not download the build does not count: nothing was installed on it. That is a download that could
  not start (the device could not look up or reach the server), was interrupted, or was answered with an HTTP error,
  for the agent or its tray helper. The attempt is `failed` with `never_downloaded` true, and has its retries and alert
  like any other. It does not hold back a pilot's promotion either. When no device can download the build, the rollout
  stays active and every device is listed as failed.
- Every other failure counts: a new agent that was rolled back or did not come back, a file that arrived but was refused
  (hash, signature, version) or could not be saved, and any reason the server does not recognize. A device that
  downloaded the build and failed once still counts when a later try cannot download it, until the version is installed
  or the rollout is resumed.
- The failed devices must belong to at least two clients, unless the rollout was offered to devices of one client only.
  Devices enrolled after the rollout started do not count, nor do failures from before it was last resumed.
- The rollout becomes `halted`, `halted_reason` says why, and an alert is raised. Nobody is offered the version any
  more, also not the devices that would have tried again. Devices that already updated stay on the new version.
- A change of the setting counts for running rollouts from the next failed update on, together with the failures they
  already have. A halted rollout stays halted, also when the number is raised or pausing is turned off, until someone
  resumes it; it then counts from zero.
- With pausing off, failed updates are recorded and listed as before, each device keeps its own tries and alert, and
  the rollout goes on.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/agent-updates/overview` | `{releases, versions, attention, devices, requested}`, see below |
| GET | `/rmm/agent-updates` | Attempts: filters `version`, `status` (comma list), `device_id`, `client_id`, `limit`, `offset` |
| GET | `/rmm/agent-updates/devices` | The approved devices that run a version: `version` (`unknown` = never reported one), or `behind=true` for the devices on any version older than the newest build of their platform (a build whose rollout has halted does not count); one of the two is required. Also `os`, `arch`, `client_id`, `limit` (default 25, at most 100), `offset`. Online devices first. Rows: `id, name, client_id, client_name, online, last_seen_at, agent_version, agent_update` (as on `GET /rmm/devices/{id}`). |
| POST | `/rmm/devices/{id}/update-agent` | "Update now": `{version?}` (left out = the newest published build, not counting a build whose rollout has halted) -> `{requested, target_version, offered, reason?}`. `offered` is false when the device is not connected (it is offered at the next connect) or already runs that version. 409 when that version is not published for the device's platform. Also the bulk action `update_agent` with `params.version`. |
| POST | `/rmm/agent-rollouts` | admin. `{version*, os?, arch?, stage: pilot|all, pilot_group_id?, pilot_percent?, max_failures?, auto_promote_hours?}` -> the rollout. Creates it, or restarts an existing one for that release with the new settings. 400 when the build is not published, or a pilot has neither a group nor a percentage. |
| POST | `/rmm/agent-rollouts/{id}/pause` | admin. active -> paused |
| POST | `/rmm/agent-rollouts/{id}/resume` | admin. paused or halted -> active; devices that failed are offered the version again without waiting out their backoff |
| POST | `/rmm/agent-rollouts/{id}/promote` | admin. pilot -> all |
| DELETE | `/rmm/agent-rollouts/{id}` | admin. Stop offering the version |
| GET | `/rmm/agent-updates/settings` | `{auto_rollout: off|pilot|all, keep_builds, pause_on_failures, max_failures}` |
| PUT | `/rmm/agent-updates/settings` | admin. `{auto_rollout?, keep_builds?, pause_on_failures?, max_failures?}` (at least one; the rest stays as it is) -> the settings, with `started: ["version"], deleted: ["version"]`. See Pausing after failures, Updating agents automatically, and Old builds |

**Updating agents automatically** (the `agent_updates` setting, off by default): with `auto_rollout` `pilot` or `all`,
each platform's newest active agent build that has no rollout gets one, started by the server: when a server update
registers its bundled builds, when an agent build is uploaded without a rollout (the upload's answer then lists it
under `auto_rollout`), and when the setting is turned on (`started` lists it). `pilot` is 10% of devices with
`auto_promote_hours` 24, `all` every device at once; failures pause it as the setting says. A build is started this way
once, so a rollout someone stopped stays stopped. The audit log and activity feed say it was started automatically.
While the setting is off, administrators see a banner when devices run an older agent than a build no rollout offers.

**Superseded builds**: once a newer build of a platform has an active rollout at stage `all`, older builds of that
platform are superseded. Their rollouts stay but offer nothing, because a device always gets the newest rollout that
includes it. The overview names the newer version in `superseded_by`.

**Old builds** (the `agent_updates` setting's `keep_builds`, 3 unless changed, 0 = keep every build, at most 100): the
server keeps the newest `keep_builds` agent builds of each platform, by version. It deletes older agent builds, their
tray builds of the same version, their files, and their rollouts, unless something still needs one:
- a policy or a device's own settings pin its version;
- an "update now" request asks for it;
- a device is offered it or is installing it (attempt `offered` or `started`);
- its rollout is not superseded.

Devices that run a deleted build keep running it, and a deleted bundled build is not published again. This runs when
the server starts (after it publishes its bundled builds), every hour, and when the setting is saved (`deleted` lists
the versions). The audit log and the activity feed (`agent.builds_pruned`) name the deleted versions.

Overview:

- `releases` (agent builds, newest version first): `id, version, os, arch, sha256, size, active, created_at, has_tray,
  devices_on` (approved devices running it), `offered, started, succeeded, failed, rolled_back` (attempt counts),
  `never_downloaded` (how many of `failed` could not download the build), and
  `rollout` (null or `{id, version, os, arch, stage, state, pilot_group_id, pilot_group_name, pilot_percent,
  max_failures (null: as the setting says), auto_promote_hours, halted_reason, started_at, promoted_at, created_by_name}`), and `superseded_by`
  (null, or the newer version every device is offered instead; see Superseded builds).
- `versions`: the version spread, `[{version, os, devices, online}]` (`unknown` when a device never reported one).
- `attention`: the latest failed or rolled-back attempts (attempt rows, at most 50), without those the device has moved
  on from (`moved_on`).
- `devices`: approved devices in total; `requested`: devices with an "update now" request still open.

Attempt row: `id, device_id, device_name, client_id, client_name, online, agent_version` (what the device runs now),
`version` (the target), `from_version, source (rollout|pin|manual), status (offered|started|succeeded|failed|rolled_back),
reason, offers, failures, offered_at, started_at, finished_at, next_offer_at, never_downloaded` (it failed because the
device could not download the build; see Pausing after failures), `moved_on` (it failed or was rolled back, and the
device has since got that version or a newer one, however it was installed). There is one row per device and target version; offering
the same version again reuses it.

`GET /rmm/devices/{id}` adds `agent_update`: `{current_version, newest_version, target_version, source, state, reason,
requested, policy: {auto, pin_version, window}, last_attempt}`. `state` is `current` (nothing to do; `reason` may say
why a newer build is not for this device yet), `pending` (will be offered at the next check or connect), `waiting`
(for the window, a retry time, an answer to the last offer, or an update in progress), `off` (automatic updates are off by policy), or `blocked`
(needs a person: the pinned or requested version is not published, or the update failed five times).

Activity kinds: `agent.update_offered`, `agent.update_requested`, `agent.update_succeeded`, `agent.update_failed`,
`agent.update_rolled_back`, `agent.rollout_halted`, `agent.rollout_promoted`, `agent.rollout_pause|resume|promote`,
`agent.builds_pruned`.
Alerts use kind `agent_update`: one per device when an update is rolled back or has failed three times (severity
`moderate`; its message and failure count follow later failures, and it rises to `major` with a second notification
at the fifth failure, when the server stops trying by itself; resolved when an update of that device next
succeeds, when the device connects with that version or a newer one installed some other way, or by hand), and one (`major`) when a rollout halts (resolved when the rollout is resumed or removed).

## Notification channels (admin)

`GET /rmm/notification-channels`: `id, name, type (email|webhook|teams|slack), config, min_severity, enabled, has_secret`.
`POST` / `PATCH /{id}`: `{name, type, config, secret, min_severity, enabled}`. For `webhook`, `teams`, and `slack` the `secret` is the
incoming-webhook URL. For `email`, `config` is `{send_via: outgoing, to (comma separated)}` to send through the
outgoing email settings (no secret), or `{send_via: smtp, host, port, username, from, to, tls: starttls|tls|none}`
with the SMTP password as `secret`. A channel saved without `send_via` uses its own SMTP server when it has a `host`,
and the outgoing email settings otherwise.
`DELETE /{id}`. `POST /{id}/test` -> `{ok, error?}`.

Webhook, Teams, and Slack posts never connect to loopback, link-local (169.254.0.0/16, fe80::/10, where cloud hosts
answer metadata requests), unspecified, or multicast addresses, checked on the address the host name resolves to;
the post fails with an error that says so. Private addresses are allowed, for chat servers on the MSP's own network.
Redirects are not followed.

## Ghost Shell: workspaces and terminals

A workspace is one technician's Ghost Shell on one device, for as long as the device's policy says
([docs/ghost-shell.md](../ghost-shell.md)). Opening one needs the "Use Ghost Shell" permission and a signed-in browser
session: API keys get `403`. Only the technician who opened a workspace can use it.

| Method | Path | Body / notes |
|---|---|---|
| GET | `/rmm/devices/{id}/ghost` | Whether it can open here ("View devices" is enough). -> `{available, code, reason, totp_enabled, policy_name, policy_id, policy ({enabled, read[], write[], terminal, require_code, notice, hours}), switches, open (the caller's open workspace, or null), tickets[] (open ones of the client, to choose from), device}` |
| POST | `/rmm/devices/{id}/ghost` | `{code?, ticket_id?, purpose?}`. `code` is an authenticator code, needed when the policy asks for one; `purpose` is at most 500 characters. Replaces the technician's older workspace on the device. -> the workspace, once the device says it is ready. 409 `PolicyDenied` when the policy or the device refuses, 409 or 504 `SessionUnavailable` when the device is offline or does not answer within 20 seconds |
| GET | `/rmm/ghost?state=&client_id=&limit=` | Open workspaces, or with `state=recent` the latest ones, newest first. -> `{items, total}` |
| GET | `/rmm/ghost/{wid}` | One workspace |
| POST | `/rmm/ghost/{wid}/renew` | Start its time over, by the policy as it is now. -> the workspace. 409 `ControlExpired` when it is closed |
| POST | `/rmm/ghost/{wid}/close` | End it; administrators can end anyone's. -> the workspace |
| POST | `/rmm/ghost/{wid}/revoke` | `{reason?}`. End anyone's (administrators) |
| POST | `/rmm/ghost/{wid}/call` | `{operation, params?, expect?}`, at most 64 KiB each: one operation of a panel, with the parameters and results of protocol section 11.2. -> `{status, error, result, op_id}`. A read waits 30 seconds, then 504 `ghost_timeout`. A change is recorded before it is sent, and answers `running` after 75 seconds; its outcome then appears in `operations`. 403 `PolicyDenied` for a panel the workspace does not include |
| GET | `/rmm/ghost/{wid}/operations` | The changes made in it, newest first, at most 200. -> `{items[] ({op_id, operation, summary, status, error, result, can_undo, expect, created_at, finished_at, technician}), total}` |
| POST | `/rmm/ghost/{wid}/operations/{op}/check` | Ask the device what became of a change. Nothing runs again. -> `{status, error, result, op_id}` |
| GET / PUT | `/rmm/ghost/settings` | `{host_tools, terminal}`: the switches that turn Ghost Shell, or only its terminal, off for every device. Turning one off ends what is open. Only administrators change them |

A workspace is `{id, device_id, device_name, client_id, client_name, os, last_user, role, user_id, technician,
ticket_id, ticket_number, ticket_subject, purpose, read[], write[], terminal, notice, state, error, generation,
expires_at, seconds_left, created_at, ready_at, closed_at, close_reason, closed_by_name, online, is_mine}`, with
`user_context`, `files_supported`, `files_tree_supported`, `files_scan_supported`, and `files_create_supported` for
what the device's agent can do.

**Terminals.** A shell always runs as SYSTEM, at most two at a time in a workspace. The output is fetched by asking
for it again and again. The browser has to renew the lease every few seconds, or the device stops taking input.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/rmm/ghost/{wid}/terminals` | `{shell (powershell or cmd), context (system or user), cols, rows}`. `user` adds the signed-in user's registry as `HKCU:` and names their profile folder. -> `{term_id, shell, context}`. 403 `PolicyDenied` when the workspace has no terminal, 409 `UnsupportedAgent` for `user` before agent 0.1.17 |
| GET | `/rmm/ghost/{wid}/terminals/{tid}/output?after=` | Output from the cursor `after`, waiting up to 20 seconds for some. -> `{chunks[] ({cursor, data (base64)}), cursor (ask from here next), state, exit_code, error, lost (some output was already dropped), context, context_user}` |
| POST | `/rmm/ghost/{wid}/terminals/{tid}/input` | `{data}`, base64 of at most 64 KiB. Also renews the lease |
| POST | `/rmm/ghost/{wid}/terminals/{tid}/lease` | Renew the lease. -> `{lease_ms}` |
| POST | `/rmm/ghost/{wid}/terminals/{tid}/resize` | `{cols (20-500), rows (5-200)}` |
| POST | `/rmm/ghost/{wid}/terminals/{tid}/close` | End the terminal |

## Ghost Shell: Files

The Files panel of a Ghost Shell workspace (`docs/ghost-shell.md`; the agent side is section 11.4 of
`docs/agent-protocol.md`). Only the technician who opened the workspace can use these routes, and only while it is
open. Every route answers 409 `AgentTooOld` when the device's agent is older than 0.1.32 (the workspace's
`files_supported` is then false), and 403 `PolicyDenied` when the workspace does not include the `files` panel, or
holds it read-only and the route changes something. The policy section `ghost` lists `files` in `read` and `write`
by default, and a policy that names its panels gained it when its server first started on 0.1.6 (see "New panels"
in `docs/ghost-shell.md`).

Browsing and changes go through `POST /rmm/ghost/{wid}/call` like every panel: `files.drives`, `files.list`,
`files.properties`, `files.hash`, `files.summary`, `files.create_folder`, `files.rename`, `files.delete` (with `recursive` for a folder and
everything in it), `files.copy`, `files.move`, and, for copies, moves, and whole-folder deletes that are still
running, `files.jobs` and `files.cancel`, with the parameters and results of protocol section 11.2. The server refuses
a `path` or `to` that is not on a drive letter (`\\server\share`, `\\?\`, a relative path) with 400
`PathRefused` or 400 before anything reaches the device, as well as a `name` or `new_name` with `\`, `/`, or `:`, and
a `files.cancel` without a valid `op_id`. It waits up to five minutes for `files.hash`, `files.properties`, and
`files.summary`. A copy, move, or whole-folder delete runs as long as it needs: after about a minute `/call` answers
`running`, and the outcome appears in `GET /rmm/ghost/{wid}/operations` when the device sends it. A recursive delete is
recorded with the counts it was confirmed with (`Delete folder C:\Old and everything in it (3 files, 1 folders, 0
links, 12 bytes)`). `files.download` and `files.upload` are refused there: they use the routes below.
`files.create_folder` needs an agent with the capability `ghost_files_create` (the workspace's
`files_create_supported`) and answers 409 `AgentTooOld` on an older one.

What takes up the space on a drive goes through `/call` too: `files.scan`, `files.scan_status`, `files.scan_list`,
`files.scan_largest`, `files.scan_places`, `files.scan_cancel`, and the changes `files.empty` and
`files.remove_profile` (protocol section 11.4, "Disk space" to "User profiles"). They need an agent with the
capability `ghost_files_scan`: the workspace's `files_scan_supported` says whether the device has it, and the calls
answer 409 `AgentTooOld` when it does not. A scan runs on the device and is polled with `files.scan_status`; the server
keeps none of it. When the device no longer has the scan, the answer is `failed` with `result.gone` true.
`files.empty` is recorded with the folder and the age it was given, `files.remove_profile` with the folder and the
user's SID.

Devices keep their finished scans: `files.scan_status` lists them in `saved`, and `files.scan_open` with `{path}`
opens the latest one that has the path in it. This needs the capability `ghost_files_saved` (agent 0.1.49); on an
older agent `saved` is missing and `files.scan_open` answers 409 `AgentTooOld`. In a policy's `ghost` section,
`nightly_scan` (true when left out) has devices scan their drives every night, and `nightly_scan_time` (`"HH:MM"`,
03:00 when left out) says when, on the device's clock. A time in another form is a 400.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/rmm/ghost/{wid}/files/downloads` | `{path, purpose?}`. `purpose: "view"` opens the file for the text editor: the same transfer, audited as `Opened <path> in the text editor (...)` rather than `Downloaded`. The agent opens the file, with every check of a content read, and holds it for a minute. -> `{status: "ok", transfer_id, path, name, size, modified, href, expires_in}`, or the agent's answer `{status: "refused" \| "failed", error}`. |
| GET | `/rmm/ghost/{wid}/files/downloads/{tid}` | The `href` above, once, within a minute, by the same technician: the file as an attachment (`Content-Length`, `Cache-Control: no-store`). 410 `TransferGone` for a link that was used, expired, or is someone else's. An agent that cannot send the file answers 409 `TransferFailed` before any byte; a failure after the first byte cuts the connection, so the browser marks the file failed. Audited as `ghost_download` with the full SHA-256, or with how far it got. |
| POST | `/rmm/ghost/{wid}/files/uploads` | `{path, size, expect, purpose?}`. `expect` is required: `{"exists": false}` for a new file, or `{kind, size, modified, sha256?}` of the file it replaces (protocol 11.4). `purpose: "edit"` saves the text editor's content over the file it opened: `expect.sha256` (the content it replaces) is then required (400 without it), and the change is recorded as `Save edits to <path> (<size> bytes, SHA-256 <new>; was <old>)`, so a file that changed on the device meanwhile is never overwritten (`stale`). `purpose: "create"` makes a new, empty file: `size` must be 0 and `expect` `{"exists": false}` (400 otherwise), and the change is recorded as `Create empty file <path>`. 413 `TooLarge` over 256 MiB. The agent creates the staging file -> `{status: "ok", transfer_id, href, chunk_bytes}`, or `{status: "failed", error}`. |
| PUT | `/rmm/ghost/{wid}/files/uploads/{tid}` | The file's bytes as the body, exactly `size` of them, within a minute of the POST. Streamed to the agent; the server and the agent each hash it, and the file moves into place only when both agree and the target is still as `expect` says. -> the change's answer as `/call` gives it: `{status, error, result, op_id}`, with `result` `{path, size, sha256, replaced, kept_old}`. Recorded in the workspace's changes and audited as `ghost_change` with the SHA-256 before it is sent. A body shorter or longer than `size`, or a stage that does not match, answers 409 `TransferFailed` and is audited as `ghost_upload`. |

A technician has at most eight transfers open at once (409 `TooManyTransfers`). Closing, revoking, or the expiry
of the workspace ends its transfers. Nothing is stored on the server: the bytes pass through it to the browser or the
agent. The PUT body is not read by the client check that inspects JSON bodies (see "Access control"); the workspace
in the path is checked like every record.

## Ghost Shell: Registry

The Registry panel of a Ghost Shell workspace (`docs/ghost-shell.md`; the agent side is section 11.5 of
`docs/agent-protocol.md`). The routes below, like `/call`, are for the technician who opened the workspace while it is
open, and answer 403 `PolicyDenied` when the workspace does not include the `registry` panel, or holds it read-only and
the route changes something. The policy section `ghost` lists `registry` in `read` and `write` by default, and a policy
that names its panels gained it when its server first started on 0.1.6 (see "New panels" in `docs/ghost-shell.md`).

Browsing and changes go through `POST /rmm/ghost/{wid}/call` like every panel: `registry.list`, `registry.value`,
`registry.search`, `registry.search_cancel`, `registry.create_key`, `registry.set_value`, `registry.rename_value`,
`registry.delete_value`, and `registry.delete_key`, with the parameters and results of protocol section 11.2. Before
anything is recorded or sent, the server refuses with 403:

- a `set_value` whose name marks it as holding a secret (`password`, `passwd`, `pwd`, `passphrase`, or `secret` in the
  value's name, or the key's for the default value, on a string or binary type): Ghost Shell never writes one;
- `registry.restore_key`: a deleted key is put back only with Undo, below.

Each change is audited twice: `ghost_change` when it is recorded, with `meta` holding the key, the value's name, its
type, and the data it writes (`data` or `hex` up to 4 KiB, otherwise a summary), and `ghost_change_outcome` when the
device answers, with `meta` holding the result's `before` and `after`, `can_undo`, and, for a stale answer, what the
device found (`found`). The change's export and undo stay in its record, not in the audit log. In the workspace's list of
operations (`GET /rmm/ghost/{wid}/operations`) a registry change's `result` leaves out `reg` and `undo`, and `can_undo`
says whether it can be undone.

| Method | Path | Body / notes |
|---|---|---|
| GET | `/rmm/ghost/{wid}/registry/changes` | The registry changes made on the workspace's device, from any workspace, newest first, at most 100. -> `{items: [{op_id, workspace_id, operation, summary, status, error, result, can_undo, has_export, created_at, finished_at, technician}], total}`; `result` without `reg` and `undo`. |
| GET | `/rmm/ghost/{wid}/registry/changes/{op}` | What a successful registry change on the device replaced. -> `{op_id, summary, key, reg}`, where `reg` is the text of a registration file (the panel saves it in UTF-16 with a byte order mark, as Windows writes them). 404 for a change that is not the device's, did not succeed, or has no export. |
| POST | `/rmm/ghost/{wid}/registry/undo` | `{op_id}` of a registry change on the device. Sends the change's `undo` (protocol 11.5) as a new change: recorded, audited (`meta.undo_of` names the change it undoes), and made only if the key or value is still as the change left it, so a later change is never overwritten (the answer is then `stale`, with what the device found). -> the change's answer as `/call` gives it: `{status, error, result, op_id}`. 404 for a change that is not the device's; 400 for one that is not a registry change; 409 for one the device did not make (`status` other than `ok`) or that cannot be undone (the deletion of a value that held a secret, never exported). |

## Remote access (ITKJ Remote)

Background and decisions are in `docs/remote-access.md`; the agent side is section 9 of `docs/agent-protocol.md`.
A session is brokered: IT-Kajigger checks the technician, tells the agent to arm the module for one session,
hands the technician's viewer a one-time launch link, and records what happened. No device has a standing password.

### Settings (`remote` setting)

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/remote/settings` | Any technician. |
| PUT | `/rmm/remote/settings` | Admin. Send the fields to change. |

Fields: `enabled`; `rendezvous_address` and `relay_address` (`host[:port]`, defaults ports 21116 and 21117; empty =
the host of the server's public URL); `server_key` (the rendezvous server's public key, base64; empty = read from the
file named by `KAJIGGER_REMOTE_KEY_FILE` when that is set, which is how a rendezvous server on the same host is picked
up without typing anything); `session_ttl_seconds` (how long a device stays armed waiting for the viewer, 30 to 600,
default 120); `device_token_check` (default false: whether devices check session tokens themselves; turn it on only once
the rendezvous server forwards each verified token to the device, and off again before rolling that server back, because a
device with the key refuses every request without a valid token; see "Session tokens"). Read-only: `effective_rendezvous`, `effective_relay`, `effective_key`, `key_source`
(`setting` | `file` | `none`), `api_url` (what devices are told to report to), `token_public_key` (base64 Ed25519 key the
rendezvous server, and devices while `device_token_check` is on, use to check session tokens; created on first use), `ready` (enabled, key known, and a `remote`
package published), `not_ready_reason`, `packages` (`{remote: {version, sha256, size, created_at} | null, viewer: ... | null, support: ... | null}`),
`config_changed_at` (when a setting devices write into the module last changed: anything but `session_ttl_seconds`;
null before the first such change), `devices_pending` and `devices_pending_offline` (approved devices with ITKJ Remote
installed whose last report says the module is not configured, or is older than `config_changed_at`, and how many of
those are offline). An online device confirms a change within seconds; wait for `devices_pending` to equal
`devices_pending_offline` after turning `device_token_check` off and before rolling the rendezvous server back.

Guest access (see "Guest links"): `guest_enabled` (default false; needs `device_token_check`, and `device_token_check`
cannot be turned off while it is on; turning it off ends every guest session), `guest_url` (the address links point
to, https, no path; empty = the server's address), `guest_max_link_days` (the longest a link may last, 1 to 30, default
7), `guest_notify_channels` (default true: tell the alert channels when a guest connects). None of them change the
module's configuration. Read-only: `guest` = `{enabled, url, effective_url, max_link_days, notify_channels, ready,
not_ready_reason, warnings, default_session_minutes, max_session_minutes, warn_minutes}`; `warnings` lists what keeps
guests outside the network from connecting (an http address, a private host name, a private rendezvous address, a
viewer signed with the server's own certificate).

Remote support (see "Remote support"): `support_enabled` (default false; needs `device_token_check`, and
`device_token_check` cannot be turned off while it is on; turning it off ends every code and support session),
`support_url` (the address of the support page and of the app's calls, https, no path; empty = `guest_url`, else the
server's address), `support_code_minutes` (how long a new code works, 15 minutes up to the maximum, default 1440),
`support_max_code_days` (1 to 7, default 3), `support_wait_minutes` (how long a request waits for a technician, 10 to
120, default 30), `support_session_minutes` (60 to 720, default 240), `support_clipboard` and `support_file_transfer`
(default true), `support_audio` (default false), `support_notify_channels` (default false: tell the alert channels when
someone is waiting). None of them change the module's configuration. Read-only: `support` = `{enabled, url,
effective_url, page_url, code_minutes, max_code_days, wait_minutes, session_minutes, clipboard, file_transfer, audio,
notify_channels, ready, not_ready_reason, warnings, short_code_minutes, six_digit_paused_until}`, and
`packages.support`.

Packages are published like agent builds: `POST /rmm/agent-releases` with `component` = `remote` (the installer the
agent runs on devices) or `viewer` (what technicians install), and are downloaded from
`/agent/v1/download/{component}`.

### Policy

Policy section `remote`: `{ enabled, access: "unattended" | "prompt" | "prompt_if_signed_in", clipboard, file_transfer,
audio }`. The server adds `server` and `package` when it sends the policy to an agent, and sends `enabled: false`
while the instance is not `ready`. `server.token_key` is `token_public_key` while `device_token_check` is on and `""`
otherwise (protocol section 9.1).

`guest.links` (default true) allows guest links on the policy's devices. The server reads it and never sends it to
the agent. While it is false, the devices' links read `paused` and their guest sessions end.

### Devices

Device rows and details gain `remote`: `{ policy_enabled, access, installed, version, id, service, configured, error,
reported_at }` (null until the agent has reported) and `remote_ready` (the instance is ready, the policy enables it,
the module is installed and running, and the device is online).

### Sessions

| Method | Path | Body / notes |
|---|---|---|
| POST | `/rmm/devices/{id}/remote` | `{mode?: "unattended" | "prompt", reason?}` -> 201 the session. Starts arming. 409 when the device is offline, remote access is not ready for it, or the requested mode is not allowed by its policy (`prompt` policies never allow `unattended`); 400 for `prompt` when nobody is signed in. Read-only users cannot call it. |
| GET | `/rmm/remote/sessions/{id}` | The session. Poll while `status` is `arming`. |
| POST | `/rmm/remote/sessions/{id}/launch` | Only the technician who started it, only while `armed`, only once -> `{launch_url, viewer: {published, version, download_url}}`. The browser navigates to `launch_url`, which opens the viewer. The link carries the one-session password and a signed token for the rendezvous server, and is never stored or logged; a second call returns 409. |
| POST | `/rmm/remote/sessions/{id}/transfer` | File transfer for a connected session. Only the technician who started it, only while it is `connected`, only when the device's policy allows file transfer, and only while the device is online. Arms the device again for the same session with a new one-session password, waits for the agent's answer (up to 30 seconds; usually about one), then -> `{launch_url, mode, viewer: {published, version, download_url}}`. `launch_url` is a `file-transfer` link (see "Session tokens") with a fresh token for the session; `mode` is the mode the device was armed in. Call it again whenever file transfer is needed again. Needs ITKJ Remote Viewer 1.5.3-itkj.10 or later. |
| POST | `/rmm/remote/sessions/{id}/end` | Disarms the device and marks the session ended. |
| GET | `/rmm/remote/sessions` | Filters `device_id`, `client_id`, `user_id`, `status`, `guest` (`true` or `false`), `limit`, `offset`; newest first. |
| GET | `/rmm/remote/sessions/{id}/chat` | The session's chat, oldest first: `{items: [{id, sender, sender_name, body, sent_at, received_at}], total}`. `sender` is `technician` (sent from the viewer) or `user` (typed at the device); `sender_name` is the session's technician for a technician's message and the signed-in Windows user for a reply; `sent_at` is when the device saw the message (its clock, when that is within minutes of the server's). |
| GET | `/rmm/remote/viewer` | `{published, version, size, download_url, scheme}` for the "Install the viewer" prompt. |

A technician limited to selected clients gets 403 on every `/rmm/remote/sessions/{id}` route for a session of a
device that belongs to another client, and sees only their clients' sessions in the list. The check is made both
before the request reaches the handler and in the handler, for every spelling of the ID the handler accepts. A support
session (one with `support_request_id`) needs `remote.support` as well: without it, its `/rmm/remote/sessions/{id}`
routes answer 403 and the list leaves it out.

Session: `id` (UUID), `device_id`, `device_name`, `client_id`, `client_name`, `user_id`, `user_name`, `mode`, `reason`,
`status`, `error`, `created_at`, `armed_at`, `launched_at`, `connected_at`, `ended_at`, `peer_ip`, `peer_name`,
`chat_count` (messages in its chat), `no_answer`, `reconnecting`.

`reconnecting` is true while a session whose connection dropped may still take its viewer back (see "Reconnecting"
below). Its `status` is then `ended`; `end` closes it at once.

`no_answer` is true while a session is `launched`, no connection has reached the device, and the link was handed out
more than 30 seconds ago. The module reports a connection as soon as one arrives (before sign-in and before the Accept
prompt), so this means the viewer never asked (it is not installed, or the browser's prompt was dismissed) or the
device dropped the request: its session token failed the device token check (a rendezvous server that does not
forward tokens while `device_token_check` is on, a device that has not taken the current settings yet, or a device
clock that is minutes off), or the device has lost its connection to the rendezvous server. The viewer then shows only
"Please try later"; the device cannot tell it why.

Statuses: `arming` -> `armed` -> `launched` -> `connected` -> `ended`; or `failed` (the agent could not arm, or did
not answer within 30 seconds, with `error`), `expired` (armed or launched but not connected within
`session_ttl_seconds` plus 60 seconds). `connected` comes from the module's own connection reports (below): the
session becomes connected when the module reports that the viewer signed in or was accepted, so while a device's
user is still looking at the Accept prompt the session is `launched` with `peer_ip` already set. A prompt that is
declined cannot be told from other closes and ends as `expired`. `ended`
comes from the module's close report, from the module no longer listing the connection, from a technician ending
the session, or after 12 hours without a close report. A session whose connection closed or was lost stays open to its
viewer for 3 minutes (`reconnecting`), and is `connected` again if the viewer gets back in. `error` is a complete
sentence the UI can show as it is.

Rules worth knowing:

- Mode: an `unattended` policy gives unattended, or prompt when asked for. A `prompt` policy gives prompt only. A
  `prompt_if_signed_in` policy gives prompt while someone is signed in (asking for unattended is then refused) and
  unattended otherwise.
- A new request for a device ends its sessions that are still `arming`, `armed`, or `launched` ("Replaced by a newer
  request."); a connected session is left alone.
- A session can hold several connections (the viewer opens more for file transfer); it ends when the last one
  closes, and ending it closes all of them.
- Reconnecting: when the device's user signs out or switches users, ITKJ Remote starts again in the new Windows
  session and the connection drops (the module never sends a close report for it; the session is `ended` once its
  heartbeat no longer lists the connection). The viewer tries again with its launch link (viewer 1.5.3-itkj.11 and
  later keep trying for about 3 minutes). For that to work, the device stays armed with the session's password while
  the session is `connected`: the server arms it again for the same session as soon as it connects, with
  `ttl_seconds` 3600, and again every 40 minutes (agent protocol 9.3), and the session's sealed password is kept until
  the session is over. A session whose connection closed or was lost takes a new connection for 3 minutes; a
  reconnect makes it `connected` again ("Remote control reconnected" in the activity feed). When the 3 minutes pass,
  the server sends `disarm` and forgets the password, and a later connection naming the session is told to close.
  A newer request for the device takes the device's arming over: the older session is never armed again over it,
  and its reconnect window closes at once. `end` on a reconnecting session closes it and disarms the device.
- File transfer later in a session: the viewer opens file transfer as a new connection, which needs the device
  armed with the session's password and an unexpired token. While the session is `connected` the device is kept
  armed and the launch link's token lasts as long as a session may (12 hours), so the viewer's own "Transfer file" in
  the remote desktop window works for the whole session (viewer 1.5.3-itkj.10 says to use `transfer` once that token
  is more than 30 seconds past its `exp` by the viewer's clock). `transfer` arms the device again for the same
  session ID (agent protocol 9.3) and signs a token with the same `sid` and a new `exp`, so the new connection's
  reports are filed under the session, which stays `connected` throughout. The token's `perm` is read from the
  device's policy at that moment, as for a launch. The device is armed in the session's mode, or in `prompt` when its
  policy now asks the signed-in user (someone signed in during an unattended session under `prompt_if_signed_in`,
  say). In `prompt` mode the device's user has to accept the file transfer connection like any other, and with
  nobody signed in the request is refused.
- `transfer` and other requests for the same device: it is refused while another session of the device is
  `arming`, `armed`, or `launched` (arming would replace that request's password), and while another `transfer` for
  the device waits for the agent. A new request for the device ends a `transfer` that is still waiting for the agent;
  one started after the file transfer link was handed out, before the viewer connected, makes that link stop working
  (the device takes the newest password).
- Error codes: 409 `device_not_approved`, `device_offline`, `remote_not_ready`, `mode_not_allowed`; 400
  `nobody_signed_in`; launch 409 `not_armed`, `already_launched`, `session_over`, 403 for another technician; 404 for
  an unknown session. `end` may be called by any technician who can write and is harmless on a finished session; on a
  `reconnecting` session it closes the reconnect window and disarms the device.
- `transfer` error codes: 403 for another technician; 409 `not_connected` (the session has not connected yet),
  `session_over` (it is over, or ended while the device was being armed), `file_transfer_off` (the device's policy
  does not allow file transfer), `device_offline`, `device_not_approved`, `remote_not_ready` (remote access is off on
  the server or in the device's policy, or ITKJ Remote is not running on the device), `remote_busy` (see above),
  `transfer_failed` (the device could not be armed, with its reason, or did not answer within 30 seconds); 400
  `nobody_signed_in`. `transfer_failed` also tells the device to disarm, in case it armed late.
- The list accepts `q` (device, technician, reason, peer), a comma list in `status`, and `limit` up to 500.
- `GET /rmm/remote/viewer`, `launch`, and `transfer` accept `os` and `arch` (default `windows`, `x86_64`);
  `download_url` is a path on this server.
- `remote` on a device is null until its agent has reported, and devices cannot override the `remote` policy
  section individually.

Every request, launch, file transfer link, connection, and end is written to the audit log and the device's activity
feed (kinds `remote.requested`, `remote.launched`, `remote.transfer`, `remote.connected`, `remote.file`,
`remote.ended`, `remote.failed`; audit actions `remote_request`, `remote_launch`, `remote_transfer`, `remote_connect`,
`remote_disconnect`, `remote_end` on entity type `remote_session`). A `transfer` the device could not be armed for is
a `remote.failed` entry with `data.file_transfer = true`; the session itself is not changed. The password, the token,
and the launch link never appear in either.

### Guest links

A guest link lets someone outside the company, such as a software vendor's support, see or control one device
through ITKJ Remote until the link expires. The guest opens the link in a browser, downloads ITKJ Remote Viewer from
the page, and starts sessions: each is an ordinary session (above), armed with its own one-session password, whose
token names the guest, allows only what the link and the device's policy allow, and expires when the session reaches
its time limit. Needs `guest_enabled` (settings) and the policy's `guest.links`; making, withdrawing, and extending
links needs the permission `remote.guest`.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/rmm/devices/{id}/guest-links` | `{guest_name, guest_org?, guest_email?, reason, message?, device_label?, access?: "prompt" \| "unattended", control? (default true), clipboard?, file_transfer?, audio?, session_minutes? (15-720, default 180), expires_in_minutes? (15 up to guest_max_link_days, default 1440), single_use?, send_email?}` -> 201 the link with `url`, which is shown this once and cannot be read again. `single_use` defaults to true for `unattended` links. 409 `guest_not_ready`, `guest_not_allowed` (policy), `mode_not_allowed` (`unattended` under a `prompt` policy), `not_allowed_by_policy` (clipboard, file transfer, or audio the policy denies). With `send_email` the link is emailed to `guest_email` (template `remote_guest_invite`); the answer carries `email_sent`, or `email_error`. |
| GET | `/rmm/remote/guest-links` | Filters `device_id`, `client_id`, `state` (`active`, `paused`, `withdrawn`, `expired`, `used`, or `live` for links with a session going), `q`, `limit`, `offset`; newest first. |
| GET | `/rmm/remote/guest-links/{id}` | The link. |
| POST | `/rmm/remote/guest-links/{id}/withdraw` | `{reason?}`. The link stops working, and its session ends at once. |
| POST | `/rmm/remote/guest-links/{id}/extend` | `{expires_in_minutes}`: the link works that long from now. Also for an expired link; 409 for a withdrawn one. |

A link: `id`, `device_id`, `device_name`, `client_id`, `client_name`, `created_by`, `created_by_name`, `guest_name`,
`guest_org`, `guest_email`, `reason`, `message`, `device_label` (the computer's name on the guest's page), `access`,
`control`, `clipboard`, `file_transfer`, `audio`, `session_minutes`, `max_sessions` (1 or null for any number),
`sessions_used` (sessions that connected), `expires_at`, `withdrawn_at`, `withdrawn_by_name`, `withdrawn_reason`,
`opened_count`, `first_opened_at`, `last_opened_at`, `last_opened_ip`, `created_at`, `state`, and `live_session`
(`{id, status, mode, connected_at, ends_at, peer_ip, reconnecting}` or null). `state` is `withdrawn`, `expired`,
`used` (its one session has connected), `paused` (guest access is off for the server or the policy, or the device is
not approved), or `active`.

Only the SHA-256 of the link's secret is stored. The secret is 32 random bytes in the URL's fragment
(`https://<guest_url>/guest/#<secret>`), which browsers never send to a server, so it reaches no log, proxy, or
Referer.

Guest sessions appear in `/rmm/remote/sessions` with `guest_link_id`, `guest` (`{name, org, invited_by}`), and
`ends_at`; the list takes `guest=true` or `guest=false`. `/rmm/remote/sessions/{id}/end` ends one. A guest session is
armed only while the device has no other session going or reconnecting; it never replaces one. It is `prompt` when the
link asks, or when the policy asks while someone is signed in; with nobody signed in to accept, it is refused. The
server ends it at its time limit (`ends_at`, the session length or the link's expiry, whichever is first), and when
the link is withdrawn or expires, guest access is turned off, the policy stops allowing guest links, or the device is
isolated. A connection from a second address while the guest's viewer is connected is closed through the heartbeat
answer (`disconnect`). The first connection of each session counts against the link, emails the link's maker, and
notifies the alert channels when `guest_notify_channels` is on.

**The guest page and its API** (no sign-in) are under `/guest/`: the page at `/guest/`, its files under
`/guest/assets/`, and its API under `/guest/v1/`, so a reverse proxy can publish them alone. Every response there
carries a Content-Security-Policy that allows only this server's own scripts, styles, and requests, and frames of
`itkj-remote-viewer:` links. Every API call but the last two is a POST with a JSON body `{token}` (the secret), at
most 4 KiB.

| Method | Path | Notes |
|---|---|---|
| POST | `/guest/v1/link` | What the page shows: `{state, expires_at, company: {name, phone, email, website, logo_url}, source_url}`, and while the link works (or its one session is still going) also `link` (`{guest_name, guest_org, invited_by, message, computer, computer_online, asks: "always" \| "never" \| "when_signed_in", control, clipboard, file_transfer, audio, session_minutes, sessions_left, warn_minutes}`), `viewer`, `server_host`, `live_session`. Records the page being opened. |
| POST | `/guest/v1/sessions` | Starts a session -> 201 `{id, status, mode, error, created_at, launched_at, connected_at, ended_at, ends_at, no_answer, reconnecting, seconds_left}`. 409 `busy`, `device_offline`, `not_ready`, `nobody_signed_in`, `isolated`, `paused`; 410 `withdrawn`, `expired`, `used`; 429 `too_many_starts` (5 an hour per link). |
| POST | `/guest/v1/sessions/{sid}` | The session, for polling. |
| POST | `/guest/v1/sessions/{sid}/launch` | Once, while `armed` -> `{launch_url}` (as for technicians; never stored or logged). |
| POST | `/guest/v1/sessions/{sid}/end` | The guest ends the session. |
| GET | `/guest/v1/viewer?os=windows&arch=x86_64` | The published viewer (10 downloads an hour per address). |
| GET | `/guest/v1/logo` | The company logo. |

An unknown secret answers 404 `invalid_link`. Ten unknown secrets from one address in 10 minutes block it for 30
minutes (429 `rate_limited`), every address is held to 60 calls a minute, and more than 200 unknown secrets from all
addresses in 10 minutes alert the alert channels, at most once an hour. The limits are kept in memory.

### Remote support

Remote support with a code lets someone whose computer IT-Kajigger does not manage get help: a technician makes a
code, the person runs ITKJ Remote Support (a portable flavor of the client) and enters it, and a technician connects
to the waiting request. Each connection is an ordinary session (above) with `device_id` null and
`support_request_id` set, armed with the password the app holds for the request. Needs `support_enabled` and
`device_token_check` (settings); everything below needs the permission `remote.support`, and access to the request's
client.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/rmm/remote/support` | `{client_id?, ticket_id?, note?, for_name?, email?, send_email?, code_minutes? (15 up to support_max_code_days, default support_code_minutes)}` -> 201 the request with `code` and `code_display`, shown this once, and `page_url`. A code valid 60 minutes or less has 6 digits, a longer one 9 (also while six-digit codes are paused; `code_note` says so). A ticket names the client when none is given; a technician limited to some clients must give one. 409 `support_not_ready`, `too_many_codes` (5 live six-digit codes per technician, 30 per server; 50 nine-digit per technician). With `send_email` the code is emailed (template `remote_support_code`); the answer carries `email_sent`, or `email_error`. |
| GET | `/rmm/remote/support` | Filters `state` (`live` = code, waiting, or connected; `entered` = waiting or connected; or one state), `client_id`, `ticket_id`, `mine=true`, `q`, `limit`, `offset`; entered requests first, then newest. |
| GET | `/rmm/remote/support/{id}` | The request. |
| POST | `/rmm/remote/support/{id}/cancel` | `{reason?}`. A code stops working; a request ends with its session. |
| POST | `/rmm/remote/support/{id}/connect` | `{view_only?, reason?, client_id?}` -> 201 the new session, `armed`. Replaces a session of the request that is still opening. 409 `not_entered`, `support_over`, `busy` (someone is connected), `not_ready` (the app has not registered yet), `app_gone`. |
| POST | `/rmm/remote/support/{id}/launch` | The launch link of the request's newest session, for the technician who clicked Connect, once -> `{launch_url, session_id, viewer}`. `/rmm/remote/sessions/{sid}/launch` does the same. |

A request: `id`, `state` (`code`, `waiting`, `connected`, `ended`, `expired`, `canceled`), `code_digits`,
`code_expires_at`, `created_by`, `created_by_name`, `created_at`, `client_id`, `client_name`, `ticket_id`,
`ticket_number`, `ticket_subject`, `note`, `for_name`, and once entered `person_name`, `computer_name`,
`windows_user`, `os`, `app_version`, `entered_at`, `entered_ip`, `entered_count`, `app_ready`, `last_seen_at`,
`wait_until`, `connected_at`; then `ended_at`, `ended_by_name`, `end_reason`; `reused_at`, `reused_ip`, `reused_name`
(someone entered the code after it was used); `name_differs` (the typed name is not the one the code was for);
`code_expired`; and `live_session` (`{id, status, user_id, user_name, connected_at, ends_at, peer_ip, no_answer,
reconnecting}` or null).

A support session's token expires with the request's time limit (`support_session_minutes` from the first Connect),
names the technician and the company ("Alex Kim at Example IT", which ITKJ Remote Support's Accept prompt shows), and
carries `perm` from the settings (`keyboard` false for View only). End on the session
(`/rmm/remote/sessions/{sid}/end`) ends the request. Support sessions appear in `/rmm/remote/sessions` with
`support_request_id` and `support` (`{person_name, computer_name, os, entered_ip, code_by, state, ticket_id}`); the list
takes `support=true` or `support=false`. Only technicians with `remote.support` see them there or reach them through
`/rmm/remote/sessions/{sid}` and its routes.

The server sweeps requests: a code past its expiry expires; a request whose app has not polled for 60 seconds, or that
nobody connected to within `support_wait_minutes`, ends and gives its code back while it has not expired; a request
past its time limit ends; a connected request whose session dropped and did not reconnect waits again. A request on a
ticket that a technician connected to adds a system note to the ticket when it ends.

**The support page and the app's API** (no sign-in) are under `/support/`: the page at `/support/`, its files under
`/support/assets/`, and the API under `/support/v1/`, so a reverse proxy can publish them alone. Every response carries
a Content-Security-Policy that allows only this server's own scripts, styles, and requests, and `no-store`.

| Method | Path | Notes |
|---|---|---|
| GET | `/support/v1/page` | `{company: {name, phone, email, website, logo_url}, enabled, source_url, app: {published, preparing?, version, size, sha256, signed, download_url}}`. `preparing` while the app is being signed again for a new support address. |
| GET | `/support/v1/download?os=windows&arch=x86_64` | The published ITKJ Remote Support (10 downloads an hour per address); 503 `preparing` while it is being signed again. |
| GET | `/support/v1/logo` | The company logo. |
| POST | `/support/v1/app/hello` | `{}` -> `{company, enabled}`. |
| POST | `/support/v1/app/redeem` | `{code, name, computer, windows_user, os, app_version}` -> 201 `{request_id, secret, password, rendezvous, relay, server_key, token_key, report_url, poll_seconds, technician, company, wait_minutes, permissions}`. The code may contain spaces or dashes. 400 `name_required`, `bad_code`; 404 `wrong_code` (also a canceled code); 409 `used` (the request is flagged); 410 `expired`, `used`; 429 `rate_limited`, `busy`; 503 `unavailable`, `paused` (six-digit codes). The same computer from the same address may enter its code again while nobody is connected; it gets a new secret and password. |
| POST | `/support/v1/app/ready` | `{secret, module_id}`: the app registered with the rendezvous server. The request now accepts Connect, and the code's maker is emailed. 409 `id_taken` when `module_id` is a managed device's remote ID or another live request's (the app tries again at its polling pace). |
| POST | `/support/v1/app/poll` | `{secret}` every `poll_seconds` -> `{state: "waiting" \| "connecting" \| "connected" \| "ended", technician?, ends_at?, wait_until, message?}`. |
| POST | `/support/v1/app/end` | `{secret, reason?: "ended" \| "canceled" \| "closed"}`: the person ended the request. |
| POST | `/support/v1/app/r/{credential}/api/heartbeat`, `.../sysinfo`, `.../audit/conn`, `.../audit/file`, `.../audit/chat` | The module's reports, as for devices; `{credential}` is `<request id>.<MAC>` (HMAC-SHA256 under the server's report key with its own prefix), `report_url` from redeem. A report acts only on the request's sessions, and only when it names the module ID the app registered. After the request ends, heartbeats are still answered for an hour (so the app closes every connection it still has) and the other reports for 5 minutes. |

**The app's build** is component `support` of `/rmm/agent-releases` (file `itkj-remote-support.exe`, Windows only),
bundled with the server like the module and the viewer. The server always signs it itself: before signing, it writes
`support.json` (`{"v": 1, "server": "<support address>"}`) into the setup file's payload, so the signature covers it,
and records the address in the build's signature record (`sealed.support_url`). An upload that arrives signed, or that
has no payload, is refused, and a server in `presigned` signing mode cannot offer it. When the support address
changes (`support_url`, else `guest_url`, else the server's address), every published build is signed again in the
background with the new one (as with Sign again, in the System's name; the activity feed says when it is done or why
it failed), and the page and the download do not offer it until then.

Calls with an unknown or old `secret` answer 404 `request_over`. Calls with a known request's `secret` are held to 60 a
minute per request; every other call to 60 a minute per address (429 `rate_limited`). An IPv6 address counts as its
/64 network in every limit here. Five wrong codes from one address in 15 minutes block it from entering codes for an
hour (429 `rate_limited`, even with a right code); its other calls go on, so a request already running behind the
same address is not cut off. Once 30 wrong codes from all addresses came within a minute, every redeem waits (429
`busy`, whatever the code's length) until the minute's count drops. More than 10 wrong codes from all addresses in an
hour pause six-digit codes for an hour and alert the alert channels, at most once an hour, when they came from at least
3 addresses; when fewer sent them all, those addresses are blocked instead. The limits are kept in memory. Only an HMAC of the code (under the server's report key), the
SHA-256 of the secret, and the sealed password are stored; none is logged or audited, and the password is dropped
when the request ends.

### Session tokens

`launch_url` includes a token for the rendezvous server: `base64url(payload) + "." + base64url(signature)`, where
payload is the JSON `{"v":1,"sid":"<session id>","id":"<module id>","exp":<unix seconds>,"perm":{...},"name":"..."}`
and the signature is Ed25519 over the first part's ASCII bytes with the instance's token key. The rendezvous server refuses a
connection request whose token is missing, expired, signed by another key, or issued for a different ID. Tokens live
12 hours, the longest a session may stay connected, so the viewer can reconnect with its link (see "Reconnecting"
above); `transfer` signs another one for the same session, with the same `sid` and `id`. A token is not single-use:
the viewer repeats its request several times while it connects, and again when it reconnects. What limits a token is
the binding to one ID, and that the device takes its connection only while it is armed with the session's password:
from the launch until the session is over (connected, or within 3 minutes of losing its connection), or until
`session_ttl_seconds` pass without a connection. A token's holder can still make the rendezvous server forward
requests to the device for the token's life, within the session's share of the forward limit (server patch 0027).

While `device_token_check` is on, the device checks the token too: the rendezvous server forwards the token it verified
with every request it sends the device, and the module refuses a request whose token is missing, not signed with
`token_public_key`, issued for another ID, or expired (it allows its own clock 60 seconds of drift). That closes the
way around the rendezvous server's check: a datagram sent straight to the device. The module ID the agent's arm answer
names becomes the token's `id`; an answer that names another device's ID fails the session (protocol section 9.3).

`perm` carries every permission of the session, each one allowed or denied: `{"keyboard": true, "clipboard": bool,
"file_transfer": bool, "audio": bool, "terminal": false, "tunnel": false, "camera": false, "remote_printer": false,
"restart": false, "recording": false, "block_input": false, "privacy_mode": false, "remote_modify": false}`. Clipboard, file transfer, and audio come from the device's policy (all three false when the policy
cannot be read); keyboard and mouse control is always allowed; nothing in a policy turns on the others. The
rendezvous server turns each key into a per-connection permission that the module enforces for that connection,
discards any permission the viewer tried to set itself, and stamps the session ID on the connection so the module's
reports can be matched to the session exactly. IT-Kajigger puts `perm` with every key into every token. For a token
without `perm`, or a key it does not list, the rendezvous server leaves keyboard, clipboard, file transfer, and audio to
the module's own setting and denies everything else, while the viewer (client pass 2) fails closed: it exchanges the
clipboard and the file clipboard, and takes print jobs, only when the key is `true`.
A token can only narrow what the device allows: a permission is on for a connection only when the token allows it and
the device's own option, which the agent writes from the policy, allows it too. Allowing something for one session
that the policy does not (the terminal, say) would also need the agent to write that option when it arms.

`name` is optional: the display name of the technician who opened the session, reduced to one line of at most 64
characters, without control characters, line or paragraph separators, or characters that change the direction of
text (so a name cannot make the Accept prompt read as someone else's). The payload is JSON without HTML escaping, so
`&`, `<`, and `>` take one byte each; the longest token stays under 1024 characters. The rendezvous server passes it to the module together with the session ID (as
`<session ID>|<name>`), and the module shows it to the device's user in its connection window and in the Accept
prompt as "`<name>` (IT-Kajigger)". The viewer cannot set or change it. In a report from a module that does not
know about the name, `conn_audit_ref` holds that whole value; the server reads the part before the first `|`.

The viewer is a separate program from the device module (`ITKJ-Remote-Viewer`, link scheme `itkj-remote-viewer`), so a
technician's computer that is itself a managed device can have both. The launch link has the form
`itkj-remote-viewer://connect/<module id>@<rendezvous address>?key=<server key>&password=<one-session password>&token=<token>&name=<device name>`,
so the viewer needs no configuration of its own. `name` is the device's name in IT-Kajigger (without control or
direction-changing characters, at most 64 characters), which viewer 1.5.3-itkj.11 and later show as the session's tab
and window title instead of the module ID; it decides nothing about the connection, and older viewers ignore it. Both modes carry a password: in prompt mode the device asks the
viewer for it before it shows the Accept prompt. `transfer` hands out the same link with `file-transfer` in place of
`connect`, with the same parameters and escaping:
`itkj-remote-viewer://file-transfer/<module id>@<rendezvous address>?key=<server key>&password=<one-session password>&token=<token>&name=<device name>`.
The viewer (1.5.3-itkj.10 and later) opens the file transfer window for that device beside the session's remote
desktop window, never in its place, and checks the link exactly like a `connect` link; when a file transfer window
for that device is already open, it asks whether to keep that one or open the new one (keeping it leaves the link
unused, and the device's new arming ends at its time limit). A file transfer opened from a link is never checked
against the viewer's clock; the rendezvous server refuses one whose token has expired. A viewer before 1.5.3-itkj.10
ignores a `file-transfer` link (its link handler takes only `connect` links, client patch 0022): it starts no session
and sends nothing to the rendezvous server or the device, so no file transfer window opens; a viewer that was not
running shows its empty main window. The session is not affected, and the device stays armed until its time limit.
The viewer opens only `connect` and `file-transfer` links to device IDs (digits), and only
through the rendezvous server and key it was built for or that its first session used; a link naming another server
or key, an IP address, or `host:port` is refused (`ITKJ-Remote-Viewer.exe --forget-server` clears a server that was
set by a first session).

### Endpoints used by the module and the rendezvous server (no sign-in)

| Method | Path | Notes |
|---|---|---|
| GET | `/remote/v1/token-key` | `{public_key, algorithm: "ed25519"}`: the rendezvous server fetches this at startup and every few minutes. Over plain http while the server address is https, also `server_url` (that address) and `https_ports` (the https port Docker publishes, then the listener's own), and the rendezvous server moves there. HTTPS only refuses it over plain http with `403` `{code: "https_only", server_url, https_ports}`. |
| POST | `/remote/v1/d/{credential}/api/heartbeat` | Sent by the module every few seconds while a connection is open. The reply `{"disconnect": [conn ids]}` makes the module close those connections, which is how "End session" ends a session that is already connected. The request lists the module's open connections (`conns`; absent when there are none, and then it is sent every 15 seconds or more). The reply names, at once and for a minute, the connections of a session the server ended and those a session that goes on does not take (a second viewer of a guest or support session, or one more than the 32 a session holds); and, for as long as the module lists it, every listed connection that has belonged to no live session for 60 seconds (one no report tied to a session, or one left over after a session ended). A connection of a live session is never named. A session that has been connected for 20 seconds and has none of its connections in that list is ended with the error "The device no longer has this connection (its user signed out or switched users, ITKJ Remote restarted, or the connection dropped).", and may take its viewer back for 3 minutes: a module that restarts never sends the closing report. |
| POST | `/remote/v1/d/{credential}/api/sysinfo` | Acknowledged with the text `SYSINFO_UPDATED` and otherwise ignored. |
| POST | `/remote/v1/d/{credential}/api/audit/conn` | The module reports a connection opening (`action: "new"`, with `conn_audit_ref` = the session ID when the rendezvous server stamped it), the peer after login (`peer: [id, name]`), and closing (`action: "close"`); every report carries `id`, `uuid`, and `conn_id`. Matched by `conn_audit_ref`, then by the `conn_id` remembered from the opening report, then by the device's most recent open session; always among the sessions of the device the credential names. Unknown IDs are ignored. |
| POST | `/remote/v1/d/{credential}/api/audit/file` | File transfers during a session; recorded in the device's activity feed (`remote.file`). |
| POST | `/remote/v1/d/{credential}/api/audit/chat` | One chat message (client patch 0027): `{id, uuid, conn_id, session_id, nonce, from: "technician" \| "user", name, text, time}`, `time` in milliseconds. Stored with the session that remembered `conn_id`, else the device's connected session; dropped when it matches none. A retried report (same `nonce`) is stored once, text is kept up to 16 KiB, and a session keeps at most 5,000 messages. |
| POST | `/remote/v1/api/heartbeat`, `.../audit/conn`, `.../audit/file`, `.../audit/chat` | The address without a credential (modules configured before report addresses existed): `401`, nothing is recorded. |

`{credential}` is `<device id>.<MAC>`, where MAC is an HMAC-SHA256 of the device ID under a key only the server holds
(24 base64url characters). The server puts the whole address into the device's policy (`remote.server.api`), which
reaches the agent over its own authenticated connection; the agent hands it to the module. A report is acted on only
when the MAC checks out and the module ID in its body is the one that device's agent reported or armed a session
with. A report for another module ID is answered as handled (so the module does not resend it) and ignored. A report
only ever touches sessions of the device its credential names, whatever module ID it carries: an agent can report any
module ID, so a device that claims another's ID still reaches only its own sessions. Each
device may post 120 connection reports a minute, 120 file transfer and chat reports, and 40 heartbeats, each counted
on its own so that no kind can crowd out another (`429` beyond that), and requests with a missing or wrong credential are answered
`401`, at most 30 a minute per source address (`429` beyond). Even then the reports are hints for the audit trail,
never authorization: someone who can read the module's settings on the device itself can send reports for that one
device.

## Code signing

Each instance signs the Windows programs it hands out: the agent, the tray helper, the admin access module, the ITKJ
Remote module and viewer, and ITKJ Remote Support. `docs/remote-access.md` ("Code signing") explains the choices and
what each does and does not achieve; the agent side is section 10 of `docs/agent-protocol.md`.

| Method | Path | Notes |
|---|---|---|
| GET | `/rmm/signing` | Any technician. The current signing identity and options. |
| PUT | `/rmm/signing` | Admin. `{mode?, timestamp?, timestamp_urls?, trust_on_devices?, azure?}`. `azure` is `{endpoint?, account?, profile?, tenant_id?, client_id?, client_secret?}`; it is applied before `mode`, so an Artifact Signing account can be entered and switched to in one request. `client_secret` is write only; an empty or missing value keeps the stored one. |
| POST | `/rmm/signing/azure/test` | Admin. Same body as `azure` above; fields left out (and an empty secret) come from the saved settings. Signs a random digest with Artifact Signing and answers `{ok: true, subject, issuer, not_before, not_after, sha256, chain, seconds}` or `{ok: false, problem}` (Azure's refusal in plain words). Changes nothing, except that a test of the saved settings records the certificate it returned. 400 for invalid fields. |
| POST | `/rmm/signing/generate` | Admin. Creates a new self-signed certificate (`{common_name?, organization?, years? (1-10, default 5)}`) and makes it current. The previous one stays accepted by agents while any published build is signed with it. |
| POST | `/rmm/signing/upload` | Admin. Multipart: `file` (PFX/P12, or PEM holding certificate and private key), `password?`. For certificates from a private or enterprise certificate authority. Rejects a file without a private key, a certificate without the code signing purpose, an expired certificate, and ECDSA keys (Windows code signing policy needs RSA). |
| GET | `/rmm/signing/certificate` | The current certificate as a `.cer` download (public). |
| POST | `/rmm/signing/list-key/replace` | Admin. `{confirm: true}`. Makes a new publisher list key, for when the old one cannot be opened anymore (a lost vault master key). Every agent that pinned the old key refuses new lists until it is installed again with an enrollment token (section 10.1 of `docs/agent-protocol.md`). |
| POST | `/rmm/agent-releases/{id}/sign` | Admin. Signs (or re-signs) one published build with the current identity. 409 for a build that arrived already signed. |

`GET /rmm/signing` returns: `mode` (`self_signed` | `uploaded` | `presigned` | `azure`), `certificate` (`{subject,
issuer, sha256, sha1, not_before, not_after, self_issued, key}` or null; the stored certificate, unused in `presigned`
and `azure` mode), `timestamp` (bool; always true in `azure` mode) and `timestamp_urls` (RFC 3161 services tried in
order; a request never connects to a loopback, link-local, unspecified, or multicast address, checked on the address
the host name resolves to, and follows a redirect only to the same host; private addresses are allowed), `trust_on_devices` (the default for the policy key `agent.trust_signing_certificate`), `publishers` (what
agents are told to accept: the server's own publisher plus the signer of every active published build), `list`
(`{signed: true, seq, key_sha256}` when the list agents receive is signed, or `{signed: false, problem}`), `azure`
(`{endpoint, account, profile, tenant_id, client_id, has_client_secret, certificate}`, where `certificate` is
`{subject, issuer, sha256, not_before, not_after, key, seen_at}` of the certificate Artifact Signing signed with last,
or null), and `ready` with `not_ready_reason`. Technicians who are not administrators get neither `timestamp_urls`
nor the `azure` account fields, only `azure.certificate`.

Modes:

- `self_signed` (default): the server creates an RSA code-signing certificate on first use and signs every build
  when it is published.
- `uploaded`: the same, with the operator's certificate and key. The private key is sealed in the vault and never
  returned.
- `presigned`: the server does not sign. The operator signs builds on their own computer (for example with a
  hardware token and SignTool) and uploads the signed files; the server reads each file's signature, refuses an
  unsigned upload, and tells agents to accept that publisher by subject.
- `azure`: the server signs every build through an Azure Artifact Signing account. It sends the Authenticode digest
  (never the file) to `{endpoint}/codesigningaccounts/{account}/certificateprofiles/{profile}/sign` with a Microsoft
  Entra ID token (client credentials for the app registration, which needs the Artifact Signing Certificate Profile
  Signer role) and gets back the signature and the certificate. `endpoint` must be an
  `https://<region>.codesigning.azure.net` address. The certificate is renewed daily and valid for 72 hours, so
  every signature carries a timestamp: when no timestamp service answers, the build is refused (409) instead of
  signed without one, and `timestamp: false` is refused in this mode. While the timestamp list is the standard one,
  Microsoft's service (`http://timestamp.acs.microsoft.com`) is asked first. Agents accept this publisher by subject,
  never by one day's certificate. The client secret is sealed in the vault (setting `signing.azure_client_secret`)
  and never returned or logged; the account fields are kept in the `signing` setting, and the certificate used
  last in `signing.azure_certificate` (forgotten when the account or profile changes).

Switching modes never changes a published build: the certificate the server held before stays a pinned publisher
while a build carries its signature, and builds signed through Artifact Signing stay accepted by subject.

In every mode, a build that is uploaded already signed is kept as it is. Rows of `/rmm/agent-releases` gain
`signature`: `{signed, source: "server" | "upload", subject, sha256, timestamped, signed_at}` (or `{signed: false}`),
and their `sha256` and `size` describe the file as served, after signing.
