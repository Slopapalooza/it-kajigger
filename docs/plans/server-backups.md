# Server backups: scheduled, managed, and restored from the interface

Date: 2026-12-17. Status: **approved by the maintainer on 2026-12-17 with the recommended answers to section 2**
(both off-host targets in stage 3; daily at 02:00, keep 7 daily, 4 weekly, 3 monthly, on by default; stage 1 ships on
its own). Written against `main` at 40af041 (server 0.1.18, agent 0.1.38) on branch `claude/server-backups`.

## 1. What exists

- The updater (`server/internal/updater`) backs up before every update: `pg_dump -Fc` in the Postgres container,
  read back with `pg_restore -l`, a gzipped tar of the data volume, and `backup.json` with versions, the running
  image, and each file's size and SHA-256. Folders go in `deploy/backups/<UTC time>-<from>-to-<to>/` (0700), the
  newest N are kept (`update.config.keep_backups`, default 5), and the heartbeat lists them on Server updates.
- When an update fails its health check, the updater restores that backup and starts the previous image by itself
  (`rollback`). Restoring any other backup is done by hand ("Restore by hand" in `docs/self-update.md`).
- The server and the updater talk only through files in the shared update volume. The updater trusts nothing there
  except a manifest signed with its own key, and keeps its own record of a run in `deploy/.updater-run.json`.
- Agents already enroll again by themselves after `unknown_device` (`reenroll: true`, protocol section 1). The
  server refuses that with `device_removed` for a machine a technician removed, and an agent that is refused
  (`device_removed`, `invalid_deploy_id`) forgets what it enrolled with and stays idle until it is installed again.
- `/admin/backups` is Backup monitoring (client backups). This page is **Server backups**, at
  `/admin/server-backups`, next to Server updates.

## 2. Decisions for the maintainer

1. **Off-host targets first** (stage 3): S3-compatible object storage, SFTP, or both in one stage.
   Recommended: both in one stage. They share the encrypted archive and retention; each target is small.
2. **Default schedule and retention** for scheduled backups, on by default in new and existing installs.
   Recommended: daily at 02:00 in the server's time zone; keep 7 daily, 4 weekly, 3 monthly (at most 14 scheduled
   backups on the host). Update backups keep their own count (5). The free-space check stops a backup that would
   fill the disk, and raises an alert instead.
3. **Ship stage 1 on its own** before restore is built. Recommended: yes. Scheduled backups and the page are useful
   alone and change nothing on the running system; restore is the risky part and needs a dev VM test.
4. **Full restore test on the dev VM (VM 160)** for stage 2. Asked for when stage 2 is ready.

## 3. Design

### 3.1 Backups

- **Kinds:** `update` (before an update, as today), `scheduled`, `manual` (Back up now, with an optional note), and
  `restore` (taken before a restore, so the restore can be undone). `backup.json` gains `kind`, `version` (what ran),
  `note`, `pinned`, `verified_at`, and `test_restore` (when, how long, result). New folders use the format
  `it-kajigger-backup/2`; the updater still reads `it-kajigger-update-backup/1` folders as kind `update`. An older
  updater ignores the new format, so a downgraded updater never prunes scheduled backups.
- **Without maintenance mode:** `pg_dump` runs in one snapshot, so the database copy is consistent while the server
  keeps working. The data folder is archived after it, so it can hold files newer than the dump; a file that
  disappears while the archive is written is skipped, and one that changes size is read again once, then skipped
  with a line in the log. The documentation says so.
- **Verified when taken:** SHA-256 of each file and `pg_restore -l`, as today; `verified_at` records it.
- **Weekly test restore:** after the first scheduled backup of each week, the updater restores the newest backup
  into a scratch database (`<db>_restore_test`) in the same Postgres container, checks that `schema_migrations`
  matches `backup.json`, and drops it. It checks the Postgres volume's free space first (`df` in that container).
  The result goes in that backup's `backup.json`; a failure raises the alert below.
- **Free space** (database plus data folder plus 1 GiB, as today) is checked after expired backups are pruned and
  before the dump.
- **Retention:** scheduled backups by days, weeks, and months (the newest of each day, ISO week, and month, for the
  configured number of each); update and restore backups by count (the existing setting); manual backups until they
  are deleted. A pinned backup is never deleted by retention. Unfinished folders (no `backup.json`) are removed after
  a day, as today.
- **One job at a time:** update runs and backup jobs share the updater's one worker. A scheduled backup due during
  an update waits for it; Update now is refused while a backup runs, and the server does not time out an update
  request while the updater reports that it is busy with a backup. A scheduled backup waits while maintenance mode is
  on or the server container is stopped (someone may be restoring by hand).

### 3.2 Server and updater files (stage 1)

| File | Written by | Holds |
|---|---|---|
| `backup-config.json` | server | schedule (on, time, time zone), retention counts |
| `backup-request.json` | server | one job: `backup` (note), `pin`, `unpin`, `delete`, `test_restore`; id, who asked |
| `backup-status.json` | updater | the current or last job (state, log, error), next scheduled time, last scheduled result, last test restore |
| `updater.json` | updater | the heartbeat, whose `backups` list gains the new fields |

The updater copies the configuration into `deploy/.updater-backups.json` and works from that copy, so backups keep
running on schedule while the server is down. It applies floors (at least one of each kind is kept) so a compromised
server cannot set retention to delete everything at once; pinned backups and the newest backup are never deleted by a
request. Backup names in requests must match an existing folder with a valid `backup.json`.

### 3.3 Alerts

The server checks the updater's report every minute. A failed scheduled backup, a failed test restore, or a missed
backup (the schedule is on, and no scheduled backup succeeded within 3 hours after it was due, which also covers an
updater that is not running) sends a notification through the alert channels (as HTTPS certificate problems do,
severity major) once per problem, and shows an administrators' banner until a backup succeeds.

### 3.4 API (stage 1, administrators only)

- `GET /system/backups`: backups (all kinds), schedule, last results, next time, the updater's state, and the host
  folder.
- `PUT /system/backups/config`: schedule and retention (the update backup count stays in `update.config` and is shown
  on both pages).
- `POST /system/backups` `{note}`: back up now. `POST /system/backups/{name}/pin` `{pinned}`.
  `DELETE /system/backups/{name}`. `POST /system/backups/test-restore`.
- Each call is audited when the server hands it to the updater; the outcome shows in the job status.

### 3.5 Restore and roll back (stage 2)

- A restore is a run in `update_runs` (new columns `kind`: `update`, `restore`, `rollback`; `backup_name`), with
  the same progress card, steps, log, and History entry as an update. Steps: verify the backup (checksums), check
  free space, make sure the backup's image is on the host (pulled by digest if not), then, in maintenance mode: a
  fresh `restore` backup, stop the server, restore the database and the data folder, start the backup's image, check
  its health. If that fails, the updater puts the fresh backup back (today's rollback path).
- The updater starts only the image recorded in its own `backup.json` (in the deployment folder, which the server
  cannot write). This is the one case where it runs an older version than `.env` has.
- **Preview:** the server shows the backup's time and version and counts what was created since (tickets, devices,
  clients, invoices, documents, credentials). The administrator types the server's name to confirm.
- **History after a restore:** the restored database does not know the restore run, and an update backup holds its
  own update as still installing. The restore request carries the run and the outcome of the update the backup was
  taken for; the updater keeps them in its run record, and the restored server records the restore from the
  updater's report, closes that update with its real outcome, and audits the restore (as rollbacks are recorded
  today).
- **Roll back an update:** a succeeded update in History offers "Roll back to <version>" while its backup exists,
  warning that changes made since are lost. It is a restore of that backup. The newer release is offered again by the
  next release check.

### 3.6 Agents after a restore (stage 2)

What happens today when the database goes back in time:

- A device enrolled after the backup, or whose key was rotated after it: `unknown_device`, then it enrolls again with
  its deployment ID and gets a device (the same machine keeps its device when one exists). This works.
- A device a technician removed before the backup and installed again after it: the restored `removed_devices` row
  refuses it, and the agent forgets its deployment ID. For 14 days after a restore the server accepts these
  re-enrollments and lists them on Server backups, so a technician can remove them again.
- A device of a client created after the backup: its deployment ID is unknown (`invalid_deploy_id`) and the agent
  forgets it. Agent change: after a refusal during automatic re-enrollment (not an installation), keep the ID and try
  again every 6 hours for 30 days. The server records refused attempts after a restore (host name, deployment ID,
  when) and lists them; creating the client again can take over the lost deployment ID, and its agents come back.
- Numbers agents check against replays: the signed publisher list number (a lower one is refused), agent build
  versions (an older build is refused), Admin access policy bundles, and Ghost Shell generations. After a restore the
  server moves each past anything it may have issued, and resends rollouts and Admin access policies as agents
  reconnect. Stage 2 checks each against the agent code and the protocol before changing anything.

### 3.7 Off-host copies and download (stage 3)

- A portable archive: the backup folder as one tar, encrypted on the host with AES-256-GCM in chunks under a key
  derived (HKDF) from the master key, which the updater reads from `.env`. The header names the format and a key
  check, so a wrong master key is reported as such. The master key is never in a backup or an archive.
- Each scheduled backup is copied to the configured target (S3-compatible or SFTP) with its own retention. Target
  credentials are sealed in the server's vault and handed to the updater encrypted under the derived key, so the
  update volume never holds them in plain text. SFTP pins the server's host key on first use.
- Download prepares the same archive in the update volume for the server to stream once, then deletes it (1 hour at
  most). It needs free space for one archive.
- The page says where the master key must be kept: somewhere other than this host, since no backup can be read
  without it.

### 3.8 A new server from a backup (stage 4)

The first-run page offers "Restore from a backup" beside creating the first administrator. It is open only while
the server has no users and holds no clients, devices, or tickets; creating the first administrator is refused while
a restore runs, and a restore is refused once an administrator exists. Since 2026-12-22 it also asks for the server's
setup code, stays closed after a restore whatever the backup holds, and refuses a backup without an active
administrator (docs/self-update.md, section 11).

- **The archive** comes from an upload or from the deployment folder's `backups/incoming/`. An upload goes in 4 MiB
  pieces (small enough for proxies that limit a request's size) into the update volume, one upload at a time: a new
  one replaces the last, and an upload is deleted after a day, so the page cannot be used to fill the disk. Its
  declared size is checked against the free space first. The updater lists `backups/incoming/` in its heartbeat with
  each archive's header (read without the key), which suits large archives copied to the host with `scp`.
- **The master key.** The server checks the key against the archive's header before anything starts, and the page
  asks for it only when the server's own key does not open the archive (the administrator may have put the old
  `.env` in place before the first start). The key goes to the updater sealed under the server's own master key,
  which the updater reads from `.env`, never in plain text on disk.
- **The run** is a restore (kind `restore`, source `first_run`) with the usual progress, log, and history. Prepare
  unpacks and checks the archive into `backups/` (the checks of `kajigger archive unpack`), then the free space.
  Install backs up the empty server, restores, writes the backup's master key into `.env` (the previous `.env` kept
  as `.env.before-restore` until the run ends), recreates the server, and checks its health. A failure puts the empty
  server and its `.env` back.
- **The image.** An archive is authenticated only by the master key, so the image it names is never started: the
  restored database runs on the image the deployment already runs, whose migrations bring an older backup forward as
  an update would. A backup from a newer version is refused: install that version or later first.
- **Progress** is read by run ID (only the page that started the run knows it) from the updater's status file, so
  it carries on through the switch to the restored server, whose users make the first-run page close.
- The restored server records the run and audits it, with the address the page was used from. The page then asks
  for a sign-in with an account from the backup.

### 3.9 Access and audit

Everything here is for administrators. Back up now, pin, delete, download, settings, restore, and roll back are
audited. A restore's audit entry is written after it, from the updater's report, so the restore does not erase it.

## 4. Stages

Each stage ships on its own. Done means: `go vet ./... && go build ./...`, Go unit tests (the updater against the
fake Docker CLI), web typecheck and a web build into a scratch folder, cargo tests when the agent changed, the page
checked in the demo preview, `docs/self-update.md`, `docs/api`, demo fixtures and a What's new entry, committed on
`claude/server-backups`.

1. **Scheduled backups and the Server backups page:** sections 3.1 to 3.4. The updater's backup jobs, schedule,
   retention, test restore; the server API, alerts, and banner; the page; the Server updates page links to it.
   Built 2026-12-17. The server also audits each finished backup and test restore from the updater's report (the
   schedule's as System), so every backup is in the audit log, not only the requested ones.
2. **Restore, roll back, and agents after a restore:** sections 3.5 and 3.6, with `docs/agent-protocol.md` and the
   agent change. Needs the dev VM restore test.
   Built 2026-12-17; the dev VM restore test and the integration test passed the same day (docs/self-update.md,
   section 10). Where the build differs from 3.5 and 3.6, after reading the agent code:
   - A lost deployment ID is given to a client through `deploy_id_aliases`, not by changing the client's own ID, so
     installers that already use the client's ID keep working.
   - Only `invalid_deploy_id` keeps the agent trying; `device_removed` is handled by the server alone (a removal
     older than the backup lets the device in for 14 days), so a removed device does not keep calling for a month.
   - The fix-ups (`app.OnRestore`) run in the restored server at startup, before it serves agents, from
     `restored.json`: the publisher list renumbered (its number already starts from the current time, but the stored
     list was sent again unchanged), pending agent updates dropped, unfinished jobs canceled and new job numbers
     started far above (found in the VM test: agents send a kept result by job number after reconnecting, and a
     reused number would put it on the wrong job), file library numbers moved on the same way (agents report a
     file's signature once per version number), open Ghost Shell workspaces closed and new numbers started far
     above, Admin access policies reissued. Policy versions are hashes, and module builds are checked by
     hash, so neither needed a change. Keys replaced after the backup cannot be brought back.
   - A successful restore reports the run its backup was taken during as that run ended, so a restored server older
     than restores still closes it and ends its maintenance mode; the restore itself is recorded only by servers
     that have restores.
3. **Off-host copies and download:** section 3.7.
   Built 2026-12-17; the dev VM off-host test passed the same day, after the fixes it found (docs/self-update.md,
   section 10). Where the build differs from 3.7:
   - The SFTP host key is pinned when the settings are saved, by the server's test, not on the updater's first
     copy, so the administrator sees the fingerprint. A changed key stops copies until an administrator pins the new
     fingerprint, which is read without signing in. The ED25519 key is pinned when the server has one (the one
     administrators check), and only the pinned key's type is asked for afterwards.
   - Saving tests the settings by writing, reading back, listing, and deleting a small file. A target that takes
     writes but refuses deletes is saved with a warning (retention cannot delete there).
   - Off-host retention is its own (7 daily, 4 weekly, 12 monthly by default) and deletes only archive names.
   - The sealed credentials in `backup-config.json` use a deterministic nonce, so an unchanged config compares equal
     and the updater does not reload the target every 30 seconds.
   - `kajigger archive info|unpack` reads an archive on the host, so a new server with the same master key can
     restore an off-host copy by hand before stage 4.
4. **Restore on the first-run page:** section 3.8. Changes 3.8's first sketch, which started the backup's image:
   section 5 rules that out for an imported archive.
   Built 2026-12-17, with unit tests and the page checked in the demo; the dev VM test passed the same day, after the
   fixes it found (docs/self-update.md, section 10). Where the build differs from 3.8:
   - The unpacked backup is pinned (it may be months old, and retention would delete it), and an earlier attempt's
     unpacked backup is used again, so a failed restore from `backups/incoming` can be tried again at once.
   - The backup's master key stays in the updater's memory between prepare and install; an updater restart in
     between ends the run with nothing changed. `.env.before-restore` is the durable copy a rollback, also after a
     restart, puts back.
   - The backup of the empty server is deleted after a restore that worked.
   - A server built from source (version `dev`) does not refuse newer backups: it has no version to compare with.

## 5. Risks

- A restore loses everything since the backup, and a backup holds every client's data. Hence administrators only,
  audit, and typing the server's name.
- A compromised server could ask for a restore of an old backup, which starts an older (genuine, once-running) image.
  It could already destroy its own database; the updater still never installs an image it did not run itself.
- Same-host backups do not survive losing the host. Off-host copies (stage 3) are the answer, and the page says so
  until one is configured.
- An archive is authenticated only by the master key, which a compromised server can read. Stage 4 must not trust an
  imported archive's recorded image for that reason: it starts only the image the deployment already runs.
- Whoever has a new server's setup code can restore an archive on its first-run page, as they can create the first
  administrator. They get no more: the image is not theirs, the upload is bounded by the free space and
  replaced by the next one, and nothing opens once an administrator exists.
