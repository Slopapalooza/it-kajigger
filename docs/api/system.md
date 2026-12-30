# System API reference

The server itself: backups, updates, maintenance mode, HTTPS, health, how long data is kept, and the look of its
email. Everything here is for administrators only, except where it says otherwise.

## Backups

Server backups and restores (Administration > Server backups). The updater service takes the backups on the Docker
host; the server hands it requests and shows its reports, so each request answers `202` with the job's `id`, and the
job's progress and outcome appear in `GET /system/backups` (`status.jobs`). How backups work:
[docs/self-update.md](../self-update.md#6-backups).

`GET /system/backups` returns:

- `settings`: `{enabled, time, keep_daily, keep_weekly, keep_monthly}`; `keep_update` (update backups to keep, the
  same setting as on Server updates); `time_zone` (the server's, which the schedule uses).
- `backups[]`, newest first: `name, path (on the Docker host), created_at, kind (scheduled | manual | update), from
  (the version that ran), to (the version an update backup was taken for), size, note, pinned, verified_at, warnings
  (data folder files that changed while it was copied), test_restore ({at, ok, seconds, tables, error}), image`.
- `status`: the updater's report, or `null` before it has made one: `next_at, waiting (why a due backup has not
  started), last_scheduled ({due, at, ok, error, name, tries}), last_success, last_test, last_test_of, since, jobs[]`.
  A job is `{id, action (backup | scheduled | test_restore | pin | unpin | delete | copy | download), state (waiting |
  running | done | failed), name, note, requested_by, started_at, finished_at, error, log[] ({at, text}), file (a
  prepared download), size (of a copy or a download)}`; the last 10 are kept. `status.offsite` is the off-host report,
  absent when copies are off: `{target, checked_at, error (the target could not be listed), last_copy ({name, at, ok,
  error, size, seconds, scheduled}), last_success, archives[] ({backup, size, modified})}`.
- `updater`: `{ok, problem, version, updated_at, host_dir, busy (the backup job running, if any), backups_free
  (bytes)}`.
- `problem`: `{kind (failed | missed | test_failed | offsite_failed), title, message}` or `null`; `next_at`;
  `request_waiting` (the updater has not taken the last request yet); `updating` (an update is in progress).
- Restores: `restore_blocked` (why a restore cannot start now, `""` when it can), `confirm_name` (the server's host
  name, typed to confirm), `current_version`, and `restore_run` (the restore or roll back in progress, as in
  `GET /system/update/runs/{id}`).
- `offsite`: the off-host settings, never their credentials: `settings` (`null` when off, else `{kind (s3 | sftp),
  endpoint, region, bucket, path_style, host, port, user, auth (key | password), host_key, folder, keep_daily,
  keep_weekly, keep_monthly, saved_at, saved_by}`), `label` (where copies go, in words), `has_secret`,
  `access_key_hint` (the access key's last 4 characters), `host_key_fingerprint` and `host_key_type` (ED25519,
  ECDSA, or RSA), `public_key` (the key this server
  made for SFTP, once made), and `updater_has_settings` (the updater has taken them).

| Method | Path | Body | |
|---|---|---|---|
| GET | `/system/backups/problem` | | `{problem}`, as above, for the banner |
| PUT | `/system/backups/config` | `{enabled, time ("HH:MM"), keep_daily (1-60), keep_weekly (1-52), keep_monthly (1-36), keep_update (1-50)}`, any subset | Answers like `GET /system/backups` |
| POST | `/system/backups` | `{note}` (optional, up to 200 characters) | Back up now |
| POST | `/system/backups/test-restore` | `{name}` (optional; the newest backup when empty) | Restore the database into a scratch database and check it |
| POST | `/system/backups/{name}/pin` | `{pinned: true \| false}` | Keep it past retention, or let retention have it again |
| DELETE | `/system/backups/{name}` | | Refused for a pinned backup and for the newest one |
| GET | `/system/backups/{name}/restore` | | What a restore would do: `{backup, running, confirm, blocked, older, lost[] ({label, count}: rows created since the backup)}` |
| POST | `/system/backups/{name}/restore` | `{confirm}` (the server's host name) | Restore the backup; `201` with the run |
| POST | `/system/update/runs/{id}/rollback` | `{confirm}` | Roll a succeeded update back with its backup, while the server still runs its version; `201` with the run |
| POST | `/system/backups/offsite/test` | the settings, as for `PUT` | Connect, write, read back, list, and delete a test file: `{ok: true, label, probe: {archives, host_key, fingerprint, key_type, warning}}` or `{ok: false, failure: {error, host_key_changed, fingerprint, key_type}}` (both `200`) |
| PUT | `/system/backups/offsite` | `{kind, endpoint, region, bucket, path_style, access_key, secret_key}` or `{kind, host, port, user, auth, password, accept_host_key}`, with `folder, keep_daily (1-60), keep_weekly (1-52), keep_monthly (1-36)` | Test, then save; credentials left empty keep the stored ones. Answers like `GET /system/backups` |
| DELETE | `/system/backups/offsite` | | Stop copying; the copies already there stay |
| POST | `/system/backups/offsite/key` | `{replace}` | Make the SFTP key pair (or a new one with `replace`): `{public_key}` |
| POST | `/system/backups/{name}/copy` | | Copy the backup off-host now |
| POST | `/system/backups/{name}/download` | | Pack the backup into an encrypted archive for download; when the job is done, its `file` is ready |
| GET | `/system/backups/downloads/{file}` | | The archive (`application/octet-stream`), once: it is deleted after it is sent |

Errors: `409` when the updater is not running or not ready (the message says why), when it has not taken the previous
request yet, and for Back up now, test restores, restores, copies, and downloads while a backup job, an update, or a
restore runs (or maintenance mode is on, for a restore); `400` for a restore whose confirmation does not match and for
off-host settings that fail their test; `409` when an SFTP server's host key differs from the pinned one (the test
endpoint gives the new `fingerprint`; save again with `accept_host_key` set to it); `404` for a backup
the updater does not list and for a download that is not ready or was already fetched. Every request is in the audit
log (`server_backup`, settings changes as `backup_settings`), and so is each completed download.

A restore or roll back is a run of `GET /system/update/runs` (`kind` `restore` or `rollback`, `backup_name`); it is
followed and canceled like an update (docs/self-update.md, section 7). A restore started on the first-run page has
`source` `first_run` and `backup_version`, the version the backup was taken with.

## A new server from a backup

The first-run page's restore (docs/self-update.md, section 7). No sign-in: every request but the progress of a restore
needs the server's setup code (section 11 there) in the `X-Setup-Code` header, in any case and with or without the
dashes: `403` code `setup_code` without it or with another one. They answer only while the server has no users (`409`
code `set_up` afterwards) and was not set up before (`409` code `setup_closed`), and the writes need the
`X-Requested-With: kajigger` header. Archives are
described as `{name, created_at, version, kind, opens, newer}`: `opens` when this server's own master key opens it,
`newer` when it was taken with a newer version than this server runs.

| Method | Path | Body | Answer |
|---|---|---|---|
| GET | `/setup/restore` | | `{blocked, incoming[] ({file, size, modified_at, archive \| error}), host_dir, chunk_size}`; `blocked` says why a restore cannot start now ("" when it can) |
| POST | `/setup/restore/uploads` | `{name, size}` | Start an upload, replacing any other: `201 {id, chunk_size}`. `409` when the archive would not fit with 1 GiB to spare |
| PUT | `/setup/restore/uploads/{id}?offset=` | the piece's bytes (`application/octet-stream`, at most 8 MiB) | `{received, size}`; a piece that does not start at `received` is not written. The last one answers `{received, size, done: true, archive}`; a file that is not an archive is refused and deleted |
| DELETE | `/setup/restore/uploads/{id}` | | Drop the upload |
| POST | `/setup/restore` | `{upload: id}` or `{incoming: file}`, with `master_key` (64 hex characters, or the `.env` line) when this server's key does not open it | `201 {run_id}`. `400` code `key_required`, `wrong_key`, or `bad_key`; `409` for a newer backup |
| GET | `/setup/restore/runs/{id}` | | `{id, state, error, steps[], log[] (the last 40 lines), backup, backup_version, backup_taken_at, version, updated_at}` for a restore started on the first-run page, also after the restart |

## Agents after a restore

`GET /system/restore-agents`: `{restore, items[], readmit_days, unknown_days}`. `restore` is the last restore of this
database (`{run_id, backup, backup_taken_at, restored_at, from, to, fixups}`, `fixups` each with `""` when done or the
error) or `null`. `items` are the agents the restore let in or turned away: `{id, what (readmitted |
unknown_deploy_id), deploy_id, client_id, client_name, device_id, device_hostname, machine_id, hostname, ip, attempts,
first_at, last_at, resolved_at, resolution}`.

| Method | Path | Body | |
|---|---|---|---|
| POST | `/system/restore-agents/{id}/assign` | `{client_id}` | Give an unknown deployment ID to a client: its agents enroll into the client's root |
| POST | `/system/restore-agents/{id}/dismiss` | | Take an entry off the list |

## Updates

Server updates (Administration > Server updates). How they work: [docs/self-update.md](../self-update.md).

`GET /system/update` returns:

- `version`, `commit`, `release_build` (false for a build of your own), and `key_configured` (the build has a release
  key, so it can check signatures).
- `config`: `{enabled (the daily check), channel (stable | beta | alpha), repo (GitHub owner/name), keep_backups}`,
  and `has_token` (a GitHub token is stored; the token itself is never returned).
- `checked_at`, `check_error`, and `latest`, the newest release whose signature is good: `{version, name, notes_url,
  notes, published_at, prerelease, min_from, agent_builds, schema}`.
- `available` (that release is newer), `can_update`, and `blocked_reason` (why it cannot be installed now, or `""`).
- `updater`: `{ok, problem, version, updated_at, host_dir, image, backups}`; `run`, the update in progress or the last
  one; and `maintenance`, as below.

| Method | Path | Body | |
|---|---|---|---|
| PUT | `/system/update/config` | `{enabled, channel, repo, keep_backups (1-50), token}`, any subset; an empty `token` removes it | Answers `config` |
| POST | `/system/update/check` | | Look for releases now. Answers like `GET /system/update` |
| POST | `/system/update/start` | `{version}` | Start updating to that release: `201` with the run. `409` when it is not the newest one found, or while `blocked_reason` says so |
| GET | `/system/update/runs?limit=&offset=` | | `{items, total}`, newest first (50 unless `limit` says otherwise, at most 200) |
| GET | `/system/update/runs/{id}` | | One run |
| POST | `/system/update/runs/{id}/cancel` | | Stop a run that has not begun to install: `{canceled: true}`. `409` afterwards |

A run is `{id, kind (update | restore | rollback), backup_name, from_version, to_version, state, notes_url,
requested_by_name, started_at, install_at, finished_at, error, backup_dir, source, backup_version}`. A single run also
has `status` (the updater's report with its steps and log) and `agent_import` (what happened to the Windows builds).

## Maintenance mode

While it is on, the API refuses changes, background work pauses, and agents are held off. Everyone sees the reason.

| Method | Path | Body | |
|---|---|---|---|
| POST | `/system/maintenance` | `{reason (up to 300 characters), minutes (5-480)}` | Start it, or change one you started. Answers `{reason, started_at, started_by, started_by_id, ends_at}`. `409` while an update holds it |
| DELETE | `/system/maintenance?force=1` | | End it: `{ended}`, false when it was not on. While an update installs, it answers `409` code `update_running` without `force=1` |

## HTTPS

`/system/https` and the routes below it are described in [docs/https.md](../https.md). `GET /system/https/problem`
answers `{problem}` for the banner: `{severity (warning | error), message}` or `null`.

## Server health

`GET /system/health` (Administration > Server health): how the server, its host, and its database are doing.

- `status`: the worst of the checks, `ok`, `warning`, or `critical`. `checks[]`: `{key, status, title, detail}`.
- `server`: `{version, commit, go_version, os, arch, hostname, started_at, uptime_seconds, container, workers,
  memory_rss, go_memory, goroutines}`.
- `host`: `{cpus, cpu_percent, load, uptime_seconds, memory_total, memory_available, memory_percent, swap_total,
  swap_used, error}`. `container`: `{cgroup, cpu_limit, cpu_percent, memory_used, memory_limit, memory_percent}`, or
  `null` outside a container.
- `disks[]`: `{roles (data | update | database), paths, total, available, used, used_percent, status, error}`.
- `data_folder`: `{path, bytes, files, items[] ({name, bytes, files}), measured_at, error}`, or `null` until it has
  been measured.
- `database`: `{version, name, host, local, size, connections, max_connections, ping_ms, pool ({in_use, idle, max,
  waits}), largest_tables[] ({name, bytes, rows}), error}`.
- `update_backup_need`: the free space the next update's backup needs, or `null`.
- `history[]`: the last hour, `{t, cpu, memory, container_cpu, container_memory}` in percent.

Sizes are in bytes. A figure that cannot be measured is `null`.

## Data retention

How long records are kept (Administration > Settings).

`GET /settings-retention`: `{categories[]}`, each `{key, label, hint, unit (days | hours), default, min, max, forever,
value, rows, bytes}`. `forever` says that `0`, which keeps everything, is allowed. `rows` and `bytes` are an estimate
of what is stored now.

`PUT /settings-retention` takes the values to change, by key: `metrics_days`, `activity_days`, `jobs_days`,
`condition_jobs_days`, `alerts_days`, `backup_runs_days`, `backup_unmatched_days`, `preview_hours`, `mail_log_days`,
`audit_days`. It answers like `GET`. The audit log is kept for a year at least.

## Company logo and email templates

| Method | Path | Body | |
|---|---|---|---|
| GET | `/public/branding/logo?v=` | | The logo as an image, without signing in, for email and the public pages. `404` without one |
| GET | `/branding` | | For every technician: `{logo ({mime, width, height, size, updated_at, updated_by}), logo_url}`, both `null` without a logo |
| POST | `/branding/logo` | `multipart/form-data` with the image as `file`, at most 1 MB | Replace the logo. Answers like `GET /branding` |
| DELETE | `/branding/logo` | | Remove it |
| GET | `/email-templates` | | `{items[] ({key, name, group, description, customized, updated_at, updated_by}), total}` |
| GET | `/email-templates/{key}` | | The template: `subject`, `body`, `default_subject`, `default_body`, `placeholders`, `company_placeholders`, `required` (placeholders it cannot do without), `reply_marker`, `ticket_tag`, `max_subject`, `max_body`, and the fields of the list |
| PUT | `/email-templates/{key}` | `{subject, body}` | Save it. The default wording removes the edited version. `400` when a required placeholder is missing |
| DELETE | `/email-templates/{key}` | | Back to the default wording |
| POST | `/email-templates/{key}/preview` | `{subject, body}` | The message with sample values, without saving: `{subject, text, html}`; `html` is `null` without a logo |
