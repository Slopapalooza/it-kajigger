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
  A job is `{id, action (backup | scheduled | test_restore | pin | unpin | delete), state (waiting | running | done |
  failed), name, note, requested_by, started_at, finished_at, error, log[] ({at, text})}`; the last 10 are kept.
- `updater`: `{ok, problem, version, updated_at, host_dir, busy (the backup job running, if any), backups_free (bytes)}`.
- `problem`: `{kind (failed | missed | test_failed), title, message}` or `null`; `next_at`; `request_waiting` (the
  updater has not taken the last request yet); `updating` (an update is in progress).
- Restores: `restore_blocked` (why a restore cannot start now, `""` when it can), `confirm_name` (the server's host
  name, typed to confirm), `current_version`, and `restore_run` (the restore or roll back in progress, as in
  `GET /system/update/runs/{id}`).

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

Errors: `409` when the updater is not running or not ready (the message says why), when it has not taken the previous
request yet, and for Back up now, test restores, and restores while a backup job, an update, or a restore runs (or
maintenance mode is on, for a restore); `400` for a restore whose confirmation does not match; `404` for a backup the
updater does not list. Every request is in the audit log (`server_backup`, settings changes as `backup_settings`).

A restore or roll back is a run of `GET /system/update/runs` (`kind` `restore` or `rollback`, `backup_name`); it is
followed and canceled like an update (docs/self-update.md, section 7).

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
