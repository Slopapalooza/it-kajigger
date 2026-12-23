# System API reference

Server backups and restores (Administration > Server backups). Administrators only. The updater service takes the backups on the
Docker host; the server hands it requests and shows its reports, so each request answers `202` with the job's `id`,
and the job's progress and outcome appear in `GET /system/backups` (`status.jobs`). How backups work:
[docs/self-update.md](../self-update.md#6-backups).

## Backups

`GET /system/backups` returns:

- `settings`: `{enabled, time, keep_daily, keep_weekly, keep_monthly}`; `keep_update` (update backups to keep, the same
  setting as on Server updates); `time_zone` (the server's, which the schedule uses).
- `backups[]`, newest first: `name, path (on the Docker host), created_at, kind (scheduled | manual | update), from (the
  version that ran), to (the version an update backup was taken for), size, note, pinned, verified_at, warnings (data
  folder files that changed while it was copied), test_restore ({at, ok, seconds, tables, error}), image`.
- `status`: the updater's report, or `null` before it has made one: `next_at, waiting (why a due backup has not
  started), last_scheduled ({due, at, ok, error, name, tries}), last_success, last_test, last_test_of, since, jobs[]`.
  A job is `{id, action (backup | scheduled | test_restore | pin | unpin | delete | copy | download), state (waiting |
  running | done | failed), name, note, requested_by, started_at, finished_at, error, log[] ({at, text}), file (a
  prepared download), size (of a copy or a download)}`; the last 10 are kept. `status.offsite` is the off-host report,
  absent when copies are off: `{target, checked_at, error (the target could not be listed), last_copy ({name, at, ok,
  error, size, seconds, scheduled}), last_success, archives[] ({backup, size, modified})}`.
- `updater`: `{ok, problem, version, updated_at, host_dir, busy (the backup job running, if any), backups_free (bytes)}`.
- `problem`: `{kind (failed | missed | test_failed | offsite_failed), title, message}` or `null`; `next_at`; `request_waiting` (the
  updater has not taken the last request yet); `updating` (an update is in progress).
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
