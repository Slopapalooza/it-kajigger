# Server self-update

How the IT-Kajigger server (the Docker Compose deployment in `deploy/`) finds new releases, tells administrators,
and updates itself with one click: maintenance mode, backup, new version, database migrations, health check, and
automatic rollback. The same updater backs the server up every night, copies each backup off the host, encrypted
(section 6), and restores a backup from the interface (section 7). Each server release carries the Windows builds
made for it (section 8).

Decisions (maintainer, 2026-12-01): releases are GitHub Releases with prebuilt images on GitHub Container Registry and
a signed `release.json`; the container is replaced by an updater sidecar in the same Compose project; a server
release may carry agent builds, which are imported after a successful update but never rolled out by it. From 0.1.1
(maintainer, 2026-12-10) the server image carries every Windows build instead, published when the server starts, and
uploads are off by default. Scheduled backups (maintainer, 2026-12-17): on by default, daily at 02:00 in the server's
time zone, keeping 7 daily, 4 weekly, and 3 monthly backups; then restore from the interface, and off-host copies to
S3-compatible storage or SFTP (`docs/plans/server-backups.md`).

## 1. Pieces

| Piece | Where | Does |
|---|---|---|
| Install script | `deploy/install.sh` (attached to each release) | Sets up a new host: Docker, the release (its `release.json` signature checked with OpenSSL), the deployment folder with a new `.env`, and the first start, plus optional steps (the first administrator, a certificate, ITKJ Remote's servers, NetBox). It never changes the version of an installed server; run again after an update, it rebuilds ITKJ Remote's servers when that release changed them. `docs/plans/install-script.md` gives the reasons. |
| Release pipeline | `.github/workflows/release.yml` | On tag `vX.Y.Z`: builds the agent, tray, and admin access module, and ITKJ Remote (`remote.yml`), puts them in the server image, builds the server and updater images, pushes them to ghcr.io, writes `release.json`, and creates a draft GitHub Release with the Windows builds attached. The maintainer signs `release.json` offline and publishes the draft (`deploy/sign-release.sh`). |
| Server | `server/internal/update` | Daily release check and "Check now", the Updates page API, maintenance mode endpoints, the run watcher, the agent build import. |
| Maintenance mode | `server/internal/app/maintenance.go`, `update/guard.go` | Refuses changes, pauses background work, holds agents off. |
| Updater | `server/internal/updater` (`kajigger updater`) | The only part with Docker access. Verifies, downloads, backs up, replaces the server, checks it, rolls back. Takes the scheduled and requested backups (`jobs.go`). |
| Shared format | `server/internal/release` | The manifest, its signature check, and the files server and updater exchange. |
| UI | Administration > Server updates and Server backups; banners in `web/src/layout/SystemBanners.tsx` | Status, release notes, Update now with live progress (shown while an update runs), maintenance mode, settings, and the history, where each update opens with its steps and log. Server backups lists every backup and runs Back up now, pin, delete, and test restores. |

Nothing downloaded is trusted without the signature: the server only reads release metadata and the agent builds
the signed manifest lists by hash, and the updater only runs images the signed manifest pins by digest.

![How IT-Kajigger checks every update: the signed release, the checks the server and its updater make, and the checks each agent makes before it installs a build](images/update-trust.svg)

The agent's side of the drawing is specified in `docs/agent-protocol.md`: section 2.3 for the update checks, and
sections 10 and 10.1 for code signing and the pinned publisher list.

## 2. Releases

`release.json` pins everything by content hash and is signed with the project's Ed25519 release key, offline, on the
maintainer's computer. The private key is never stored on GitHub, so nothing that runs there can sign a release:

```json
{ "version": "1.4.0", "released_at": "2027-01-10T15:00:00Z",
  "notes_url": "https://github.com/Slopapalooza/it-kajigger/releases/tag/v1.4.0",
  "image": "ghcr.io/slopapalooza/it-kajigger", "digest": "sha256:…",
  "updater_image": "ghcr.io/slopapalooza/it-kajigger-updater", "updater_digest": "sha256:…",
  "min_from": "", "schema": "0094_server_updates.sql" }
```

Release 0.1.0 also lists its agent and tray builds under `agent_builds` (section 8).

- The public key is `deploy/release-public-key.txt`; the release workflow stamps the tagged commit's copy into the
  images (`RELEASE_KEY` build argument), so changing it takes a commit. `KAJIGGER_UPDATE_PUBLIC_KEY` overrides it
  for forks and tests. A build without a key (any local build, version `dev`) never offers or installs updates.
- `min_from` lets a release require an intermediate version first.
- Key setup, once: `go run ./cmd/kajigger release keygen -out release-key.txt` in `server/` prints the public key
  and writes the private key to the file, which never goes to GitHub. Put the public key in
  `deploy/release-public-key.txt`, and keep the private key file offline with a backup copy somewhere safe.
  Losing it means servers cannot verify new releases until they are updated by hand to a build with a new key
  (section 12).
- Publishing: `git tag -a v1.4.0 -m "release notes"` and push the tag. The release workflow builds everything and
  leaves a draft release with an unsigned `release.json`; servers ignore drafts. The annotation becomes the release
  notes, followed by the two pinned image lines for manual installs. Then, on the maintainer's computer:

  ```
  deploy/sign-release.sh v1.4.0 --key-file /path/to/release-key.txt
  ```

  Before it signs, it checks that GitHub's tag is the tag made on that computer, that the release run succeeded at
  that commit, that the release is the workflow's unsigned draft, that `release.json` names that version and the
  expected images and that the registry serves the digests it names (`kajigger release check`), and that the key
  matches `deploy/release-public-key.txt` at the tag. Then it uploads `release.json.sig` and publishes the release,
  which is immutable from then on (release immutability is on). `--dry-run` runs the checks and signs into a
  temporary folder without uploading anything; on a published release its signature must equal the published one.
- Channels: the tag says which servers are offered a release. `v1.4.0` is stable and reaches every server.
  `v1.4.0-beta.1` and `v1.4.0-rc.1` reach servers on the beta or alpha channel; `v1.4.0-alpha.3` reaches only servers
  on the alpha channel. Pre-releases are named for the stable release they lead to, numbered with a dot (`alpha.9`,
  `alpha.10`) so they sort in order, and that stable release is newer than all of them. The workflow marks every tag
  with a `-` as a GitHub pre-release, which keeps it from becoming the repository's latest release (install.sh and
  the README's download link use that one). Alpha releases can come several times a day, so alpha servers check every
  hour instead of once a day.
- Windows builds in a pre-release: an agent installs a build only under the version its files carry (section 8),
  which has no pre-release part. When an alpha or beta changes the agent or ITKJ Remote, bump its version
  (`agent/Cargo.toml`, `remote/VERSION`) in that pre-release, so servers on the channel offer the new build to their
  agents. The demo's version constants (`web/src/demo/data/base.ts`) change with stable releases only.
- What's new: a release with features technicians or administrators will notice adds an entry to
  `web/src/lib/whatsNew.ts` under its exact version before it is tagged. After an update, each technician sees the
  entries newer than the last version they saw, once (the preference `whats_new_seen`); new accounts start at the
  running version. The account menu's What's new opens the recent entries again. A release without an entry shows
  nothing.
- While the repository is private, the server needs a GitHub token (Administration > Server updates > Settings)
  that can read the repository's releases and packages (a classic token with `repo` and `read:packages`). The
  server uses it for the check, and hands it to the updater for the image download from ghcr.io only. Once the
  repository and its packages are public, remove the token; nothing else changes.

## 3. Release check

- `GET https://api.github.com/repos/{repo}/releases` once a day (spread over an hour; every hour on the alpha
  channel) and on "Check now". It takes the newest non-draft release its channel offers (section 2: stable, beta, or
  alpha), downloads its `release.json` and `release.json.sig`, and verifies them. Only that metadata is fetched; the
  result is stored in settings (`update.status`).
- Settings (`update.config`, administrators only): daily check on or off (default on; off means no outbound calls
  at all except "Check now"), channel (stable, beta, or alpha), repository, update backups to keep (default 5, also
  set on Server backups), and the token (`update.token`, sealed).
- `KAJIGGER_UPDATE_API` points the check at a test feed instead of `https://api.github.com`.
- Banner for administrators on every page: "IT-Kajigger 1.4.0 is available (this server runs 1.3.2). Release
  notes · Update now", hidden per browser until the next release.

## 4. The updater

The `updater` service in `deploy/docker-compose.yml` (Compose profile `updater`, on in `.env.example`) runs
`kajigger updater` in an image with the Docker CLI and the Compose plugin. It has the Docker socket, which amounts to
root on the host, so:

- It publishes no ports and talks to the server only through files in the shared `update` volume (`/update`).
- It acts on a request only when the manifest in it verifies with the updater's own key, the release is newer than
  the version in `.env` (it never downgrades), and `min_from` allows it. A compromised server can only ask for a
  genuine, newer release.
- The registry token (private ghcr.io only) is read from the request, used for one pull with a temporary Docker
  configuration, and the request file is deleted as soon as it is read.
- It finds its own Compose project, the deployment folder's host path, and the Compose files the project was
  started with (including override files) from its own container, and runs Compose with exactly those, pointed at
  the host path (linked to `/deploy` inside the updater), so relative paths in override files keep working.
- Below the top of the update volume it opens nothing by path: `downloads/` and `uploads/` must be real folders, and
  every file in them is read, written, renamed, or deleted through a handle on the volume, so a symbolic link the
  server puts there cannot lead the updater to `.env` or the backups. Files at the top are read the same way and
  replaced by a rename, which replaces a link rather than following it.
- `.env`, its own run record, and each backup are flushed to disk before and after they are replaced, so a power loss
  right after an update leaves the old file or the new one, never an empty `.env`.

Files in the update volume:

| File | Written by | Holds |
|---|---|---|
| `request.json` | server | run id, phase (`prepare`, `install`, `cancel`), signed manifest and signature, who asked |
| `status.json` | updater | state, steps with times, log, backup path, error; refreshed at least every 20 s while working |
| `updater.json` | updater | heartbeat every 30 s: version, host folder, running image, backups, what blocks updates, the backup job running, free space where backups go |
| `server.json` | server | written at startup: version, migrations `ok` or `failed` with the error |
| `backup-config.json` | server | the backup schedule and retention (section 6) |
| `backup-request.json` | server | one backup job: back up, pin, unpin, delete, test restore, copy off-host, prepare a download; taken and removed by the updater |
| `backup-status.json` | updater | backup jobs with their logs (the last 10), the last scheduled backup, the last test restore, the next time, off-host copies (without credentials) |
| `downloads/` | updater | a prepared download, `<id>.itkj-backup`, owned by the server's user; deleted by the server once sent, or by the updater after an hour |
| `restored.json` | updater | written while a restore starts the restored server, removed when the restore ends: which run and backup, when it was taken (section 7) |
| `setup-code.json` | server | the setup code of a server without accounts (section 11), readable only by the server's user and root; deleted once the server is set up |
| `setup-done.json` | server, updater | that the server was set up, and how (section 11): its first-run page stays closed whatever the database holds |

The server can write anything in the update volume, so the updater never takes decisions from what it reads back
there: it keeps its own record of the current run in `deploy/.updater-run.json` (mode 0600, outside the server's
reach) and only copies it to `status.json` for the server to show. Before installing it checks the release again
against the running image in `.env`, and the image it rolls back to also comes from `.env`. If the updater is
stopped (`docker stop`, a host shutdown) in the middle of an install, it leaves the run unfinished and rolls back
when it starts again; a run that had already passed its health check is recorded as succeeded instead. The backup
and the restore get at most 3 hours, starting or stopping the server 15 minutes.

Not running the updater: leave `updater` out of `COMPOSE_PROFILES`. The Updates page then shows releases but no
Update button; update by hand (section 9).

## 5. Maintenance mode

- Stored in settings (`maintenance`: reason, who, start, end, update run id), cached in memory and reloaded every
  3 s, so a second server sharing the database follows it and the new version starts in it.
- Every write (`POST`, `PUT`, `PATCH`, `DELETE`) anywhere gets `503` with code `maintenance` and `Retry-After`:
  technician API, client portal, payment links and Stripe webhooks, backup-monitor webhooks, agent enrollment and
  tickets, remote access reports. Exceptions: sign-in, sign-out, and ending maintenance. Reads keep working.
- Agents: open sessions are closed and new ones get `503`. Agents treat that as "try again later" (backoff 2 s
  doubling to 5 min) and keep final job results on disk until they reconnect, so nothing is lost, also not on a
  rollback. Device offline alerts count from the end of maintenance, so the reconnect delay raises no alerts.
- Background workers (schedules, alerts, ticket email, SLA checks, billing, accounting sync, agent update
  rollouts, backup monitors, the release check) skip their passes. SNMP traps received meanwhile are dropped.
- Work that writes to the data folder does not start in maintenance mode: publishing the bundled Windows builds
  (section 8) and signing ITKJ Remote Support again wait for its end. Work already running (a build being signed, an
  upload) goes on, and an update waits for it (section 7).
- Everyone sees a banner with the reason and the latest end time, also on the sign-in page.
- By hand: Administration > Server updates > Maintenance mode, with a reason and a duration (15 min to 8 h). Started
  while an update or restore is being prepared, it cancels that run before it changes anything (the run would
  otherwise take the window over and restart the server during that work); start it again afterwards.
- It always ends: by hand; at its end time (an update holds it for at most 2 h); when the update run succeeds,
  fails before changing anything, or is rolled back; or when the updater goes quiet for 10 minutes before it
  touched the server. Only a failed rollback keeps it on (until its end time) so an administrator looks first.

## 6. Backups

The updater backs up the server's database and data folder on the Docker host: every night on a schedule, by hand
(Administration > Server backups, Back up now), and before every update.

**A backup** is a folder `deploy/backups/<UTC time>-<version>-<kind>/` (update backups: `-<from>-to-<to>`), mode 0700
and owned like the deployment folder, with:

- `db.dump`: `pg_dump -Fc` run inside the Postgres container (same major version as the server's database).
- `data.tar.gz`: the server's data volume (uploads, agent builds, the file library), without client exports, which
  must not outlive their expiry.
- `backup.json`: the kind, the version that ran and the image it ran as, the newest migration, each file's size and
  SHA-256, when it was checked, the note, whether it is pinned, and the last test restore.

The master key is never in a backup; it stays in `.env`. Without it a restored server cannot read stored credentials,
two-factor seeds, or integration tokens, so keep a copy away from the host, as `.env.example` says. Backups on the
host do not survive losing the host: set up off-host copies (below), or copy the `backups` folder to other storage, as
carefully as the server itself (a backup holds every client's tickets and documents).

| Kind | Taken | Kept |
|---|---|---|
| `scheduled` | every day at the set time (default 02:00 in the server's time zone, Administration > Settings) | the newest of each of the last 7 days, 4 weeks, and 3 months (Server backups settings) |
| `manual` | Back up now, with an optional note | until it is deleted |
| `update` | by an update, in maintenance mode, before anything changes (section 7) | the newest 5 (setting) |

A pinned backup is never deleted by retention, and neither is the newest backup. A folder without `backup.json` (a
backup that never finished) is removed after a day. Backups made by updaters before scheduled backups existed (format
`it-kajigger-update-backup/1`) are listed as update backups; new ones are `it-kajigger-backup/2`, which older updaters
do not list, so a downgraded updater never prunes them.

**Without maintenance mode.** Scheduled and manual backups run while everyone keeps working. `pg_dump` reads the
database in one snapshot, so the dump is consistent. The data folder is archived after the dump, so it can hold files
newer than the dump; a file removed while it is archived is left out, and one changed while it is copied is noted.
The backup's warnings and its job log name them. Update backups run in maintenance mode, after the work that was
changing files has ended, and fail on any change instead.
An agent build replaced or a file library version deleted between the dump and the archive is listed in the dump but
missing from the archive: after a restore of such a backup, the server lists those files once in the activity feed, so
they can be uploaded or deleted again.

**Checks.** Before a backup, the space where backups go must hold the database plus the data folder plus 1 GiB,
counted after expired backups are deleted. After it, the dump is read back with `pg_restore -l`, the archive is read
to the end, and both files' SHA-256 are recorded (`verified_at`). Every week, after the first scheduled backup, the
updater restores the newest backup into a scratch database (`<database>_restore_test`, in the same Postgres container,
after checking that its volume has room), checks its tables and that its newest migration matches `backup.json`, and
drops it. Test restore on the page does the same on request.

**Schedule.** The server hands the settings to the updater in `backup-config.json`. The updater keeps its own copy in
`deploy/.updater-backups.json` and runs the schedule from it, also while the server is down. A due backup waits while
an update is in progress, while maintenance mode is on, and while the server container is stopped (someone may be
restoring by hand), and starts as soon as that is over. A scheduled time missed while the updater was not running is
made up for once when it starts; times before the schedule was turned on are not. A failed scheduled backup is tried
again an hour later, three times in all. Update now waits while a backup runs, and a scheduled backup never starts
between an update's preparation and its install.

**Alerts.** The server checks every 30 seconds. A failed scheduled backup, a missed one (none succeeded within 3 hours
of its time, which includes an updater that is not running), and a failed test restore each go out once through the
alert channels (Administration > Alert notifications, severity major) and show administrators a banner until a
scheduled backup succeeds or the next test restore passes. A server without an updater takes no backups, and the page
says so instead.

**Requests.** The server writes one job at a time to `backup-request.json`: back up (with a note), pin, unpin, delete,
or test restore. It creates the file only when none waits, so of two requests at the same moment the second is refused
instead of replacing the first. The updater checks every name against its own backup folders. It refuses to delete a pinned backup,
the newest one, or the one an unfinished update needs, and keeps at least one backup of each kind whatever the
settings say, so a compromised server cannot leave the site without a backup. The server audits each request when it
hands it over; the outcome and log show on the page. API: [docs/api/system.md](api/system.md).

### Off-host copies and downloads

Off-host copies send each scheduled backup to S3-compatible object storage or an SFTP server (Server backups,
Off-host copies), so losing the host does not lose the backups. Download hands one backup to an administrator's
browser. Both are the same **archive**, `<backup>.itkj-backup`:

- The backup folder (`backup.json` first, then the files it lists) as one tar, encrypted with AES-256-GCM in 1 MiB
  chunks under a key derived from the master key (HKDF-SHA256, with a random salt per archive).
- A header, readable without the key, that names the backup, its version, and when it was taken, with a key check:
  an archive made with another master key is reported as such. Every chunk is bound to the header and numbered, and
  the last one is marked, so a changed, reordered, or cut-short archive is refused.
- The updater reads the master key from `KAJIGGER_MASTER_KEY` in the deployment's `.env`. No archive can be opened
  without it, so keep the key away from the copies too: a copy of `.env` beside them would undo the encryption.

**Settings.** Saving tests them first: the server connects, writes a small file, reads it back, lists the folder, and
deletes the file. A file that can be written but not deleted is a warning: copies work, but retention cannot delete
old ones (which may be what storage that keeps every object is for).

- S3-compatible storage: the endpoint, the bucket, the region (default `us-east-1`), an access key and secret key, and
  whether the bucket is addressed in the path (`https://host/bucket`, which most self-hosted storage needs) or in the
  host name. Requests are signed with Signature Version 4.
- SFTP: the server, port, and user, signing in with a key the server makes (the page shows its public key, for the
  account's `authorized_keys`) or a password. The server's host key is pinned when the settings are saved, and its
  type and fingerprint are shown: the ED25519 key when the server has one, as OpenSSH prefers, so it is the one to
  check (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` on the server). Once a key is pinned only its type is
  asked for, so a server that adds a key type later is not taken for a changed one, and a server without a key of
  that type has changed its key. If the key changes, copies stop and the settings show the new fingerprint, which an
  administrator must confirm to pin it. The new key is read without signing in, so neither the password nor a key
  signature reaches a server whose key changed. Archives are written readable by the SFTP account alone (mode 600)
  where the server allows it.
- The folder (an S3 key prefix) the archives go in, `it-kajigger` unless changed, and the retention.

**Credentials** are sealed in the vault (settings `backup.offsite.secret`, and `backup.offsite.ssh_key` for the key
made here). The server hands them to the updater in `backup-config.json`, sealed under a second key derived from the
master key, so the update volume never holds them in plain text; the updater's status leaves them out.

**Copies.** After each scheduled backup (and its weekly test restore), the updater streams the archive to the target,
then lists the folder and checks that the archive arrived with every byte it sent. On S3-compatible storage a large
archive goes up in parts of at least 16 MiB, each retried, and an upload that fails is aborted; on SFTP it is written
as `<name>.partial` and renamed when complete. Copy off-host, on a backup, copies it on request. Then the target's own
retention runs: the newest archive of each of the last 7 days, 4 weeks, and 12 months (settings), plus the newest and
the one just copied, are kept; older archives are deleted. Before a copy, the backup's files are checked against
their SHA-256, so a backup damaged on disk since it was taken is not copied as a good one. A copy made on request counts like a scheduled one: the
newest copy of a day is the one that day keeps. Only archives are deleted (names `<UTC time>-….itkj-backup`);
anything else in the folder is left alone. A copy that fails leaves the backup on the host, alerts like a failed backup
(`Off-host backup copy failed`), and shows on the page until a copy succeeds. When the settings change, the updater
lists the target again, and the page shows whether it can reach it. Turning copies off leaves the archives where they
are. Copies, downloads, and backups share the updater's one worker: a scheduled backup waits for a long copy.

**Download.** The updater checks the backup's files, writes the archive into the update volume
(`downloads/<id>.itkj-backup`, after checking there is room for all of it), and the page fetches it from the server,
which sends it once and deletes it. One not fetched within an hour is deleted by the updater. The request and each
completed download are audited. Copies and downloads asked for while an update is between its preparation and its
install are refused, since they could hold the install for hours.

**Reading an archive.** `kajigger archive info <file>` shows which backup an archive holds, without the key.
`kajigger archive unpack <file>` decrypts it, checks every file against `backup.json`, and puts the backup folder in
`backups/`, where Server backups lists it and can restore it. See "From an archive" below.

### Restore by hand

When a restore's or an update's rollback failed, when the updater is not running, or for a backup without a recorded
image. From the deployment folder on the host:

```sh
B=backups/<folder>                                      # the backup to restore
docker compose stop kajigger
docker compose exec -T postgres sh -c 'psql -U "$POSTGRES_USER" -d postgres -c "drop database if exists \"$POSTGRES_DB\" with (force)"'
docker compose exec -T postgres sh -c 'pg_restore -U "$POSTGRES_USER" -d postgres --create --exit-on-error' < $B/db.dump
docker compose run --rm --no-deps -v "$PWD/$B:/backup:ro" --entrypoint sh updater -c \
  'find /data -mindepth 1 -delete && tar -xzf /backup/data.tar.gz -C /data'
grep from_image $B/backup.json                          # put this value in KAJIGGER_IMAGE in .env
docker compose up -d kajigger
```

An update backup was taken during maintenance mode, so the restored server starts in it. If the restored database
still shows that update in progress, the server reads the updater's last status, records the outcome (noting that it
now runs the older version), and ends maintenance mode by itself; otherwise end it on the Updates page. A scheduled or
manual backup starts normally. Scheduled backups wait while the server is stopped, so none runs halfway through these
commands.

**From an archive** (an off-host copy or a download). On a new server, the first-run page does this (section 7, "A new
server from a backup"). By hand, on a server with the same `KAJIGGER_MASTER_KEY` in `.env`, put the archive in the
deployment folder, then:

```sh
docker compose run --rm --no-deps --entrypoint kajigger updater archive unpack /deploy/<backup>.itkj-backup
```

This reads the master key from `/deploy/.env`, refuses an archive made with another key or damaged on the way, and
adds the backup to `backups/`, marked as imported. Restore it on Server backups (on a new server, after creating the
first administrator: the restored database brings its own accounts back), or with the commands above and
`B=backups/<backup>`. Its `backup.json` came with the archive, so Server backups never starts the image it names: the
restored database runs on the image the deployment runs now, whose migrations bring an older backup forward, and a
backup from a newer version is refused.

## 7. An update run

| Step | Who | Site |
|---|---|---|
| 1. Administrator clicks Update now; the server verifies the manifest again, checks the updater heartbeat, records the run, audits it, writes `request.json` (prepare). | server | up |
| 2. Verify the signature with the updater's own key, newer than `.env`, `min_from`; free space; pull both images by digest. | updater | up |
| 3. Seeing `prepared`, the server turns maintenance mode on, waits a few seconds for agent sessions to close and up to 5 minutes for changes still being made (requests in flight, a build being signed, a mailbox being read), and writes `request.json` (install). Changes that take longer end the run with nothing changed. | server | read-only |
| 4. Backup (section 6). A failed backup ends the run with nothing changed. | updater | read-only |
| 5. `KAJIGGER_IMAGE` in `.env` set to the new image, `docker compose up -d --no-deps kajigger`. The new server starts in maintenance mode, runs its migrations, writes `server.json`. | updater | restarting |
| 6. Health: `server.json` shows the new version with migrations done, `/healthz` answers, and the container stays up for 30 s without restarting. Timeout 10 min. | updater | read-only |
| 7a. Success: backups retention no longer keeps are deleted, run `succeeded`. The new server ends maintenance mode, audits it, and imports the agent builds its manifest lists, if any (section 8). The updater hands over to the new updater image: a one-off helper container (`<project>-updater-swap`, kept afterwards for its log), started with the updater's own security options and Docker socket, recreates it. If `.env` still names another updater release 10 minutes later, the heartbeat says the hand-over did not finish, and Server updates shows it. | both | up |
| 7b. Failure in 5 or 6: stop the new server, drop and restore the database, restore the data volume, set `KAJIGGER_IMAGE` back, start the previous image (still on disk), check its health. Run `rolled_back` with the reason; the old server ends maintenance mode and audits it. | both | restarting, then up |
| 7c. The rollback fails too: run `rollback_failed`; maintenance mode stays on; restore by hand. | updater | down or read-only |

- Migrations still run at startup, each file in its own transaction. A failed migration stops the new server after
  it reports the error in `server.json`; the restore removes whatever earlier migrations of the same update did.
- The run record lives in the database, which a rollback restores to the moment of the backup. Whichever server runs
  at the end copies the updater's final status into it, so the history and the audit log show the outcome.
- An updater restarted mid-run finishes the run: before the server was replaced, as failed with nothing changed;
  after, by rolling back. A prepared run the server never continues is canceled after 15 minutes.
- A run that has not started installing can be canceled from the Updates page.
- Audit log entries: update started, maintenance on, outcome (succeeded, failed, rolled back, canceled), maintenance
  off, agent builds imported, settings changes, checks.

### Restore and roll back

Administration > Server backups restores any backup that records its server image (every backup since restores
existed, and update backups before): Restore in the backup's panel shows what goes (rows created since, counted), the
version that comes back, and asks for the server's host name to be typed. Server updates > History offers **Roll back
to <version>** on the newest update while the server still runs its version and its backup is kept; that is a restore
of the update's backup. Administrators only.

A restore is a run in `update_runs` (`kind` `restore` or `rollback`, `backup_name`) with the same progress card, steps,
log, and history as an update, and the same steps in the updater (`restore.go`):

| Step | Who | Site |
|---|---|---|
| 1. The server checks the updater (it must report `restores`), records the run, audits it, and writes `request.json` (phase `restore`) with the backup's name and how the run the backup was taken during ended (`closes`). | server | up |
| 2. Check the backup: a name in the updater's own folder, `backup.json` with an image from the repository the deployment's own image comes from, pinned by digest, every file against its SHA-256. Free space for a fresh backup. The backup's image on the host, downloaded by its recorded reference if not. An imported backup (unpacked from an archive) runs on the deployment's own image instead. | updater | up |
| 3. Seeing `prepared`, the server turns maintenance mode on, waits as for an update, and writes `request.json` (install). | server | read-only |
| 4. A fresh backup of the server as it is (kind `restore`, kept like update backups), so the restore can be undone. | updater | read-only |
| 5. Stop the server, drop and restore the database, restore the data folder, write `restored.json`, set `KAJIGGER_IMAGE` to the backup's image, start it. | updater | restarting |
| 6. Health check as for an update, for the backup's version. | updater | read-only or up |
| 7a. Success: `restored.json` removed, run `succeeded`. | updater | up |
| 7b. Failure in 5 or 6: the fresh backup is put back and the previous image started, as an update rolls back. | both | restarting, then up |

The server that asked never sees a successful restore end: its database is the one replaced. So:

- **History.** The restored database does not know the restore run, and a backup taken during a run (an update's,
  or a restore's fresh backup) still shows that run installing. After a successful restore the updater's status
  reports the run the backup was taken during, ended as the request said (so even a restored server older than
  restores closes it and ends its maintenance mode), and carries the restore run along in `restore`. A server with
  restores records that run in its history and audits it (`server_backup`, in the name of the administrator who
  asked).
- **Agents.** At startup, before it serves agents, the restored server reads `restored.json` and, once per restore,
  moves past what agents may have been sent after the backup (`app.OnRestore`): the signed publisher list is renumbered
  from the current time (agents refuse a lower number), pending agent updates are dropped (offered again, they could
  move devices back to an older build), jobs still open in the backup are canceled (they may have run since; run
  them again if still needed) and new job numbers start far above the old ones, so a result an agent kept for a lost
  job never lands on a new one, new file library numbers start far above the old ones too (agents keep placed files
  by number), open Ghost Shell workspaces are closed and new workspace numbers start far above the
  old ones, and each Admin access broker gets a new policy revision when it connects. Devices removed before
  the backup and clients created after it are handled at enrollment (docs/agent-protocol.md, section 1) and listed on
  Server backups. An agent that got a new key after the backup enrolls again: from agent 0.1.44 it proves with its
  earlier key which device it is, and an older agent waits until a technician accepts it on the device's page (section
  1.1 there). What a restore cannot undo: agent builds and module builds uploaded after the backup are gone, so
  agents keep the newer build they run; signing or Admin access keys replaced after the backup are lost with it, and
  agents that took the new keys refuse what the restored keys sign until they are installed again.
- **Versions.** The server runs the backup's version afterwards, even an older one; the next release check offers
  the newer release again. The master key stays in `.env` as it is: credentials stored after a change of master key
  need the key they were sealed with.

### A new server from a backup

When the old host is lost, install IT-Kajigger on a new host (README, "Install"), open its address, and choose
**Restore a backup** on the first-run page instead of creating an administrator. With the install script, give it the
old master key, `sudo bash install.sh --master-key-file old-key.txt` (the file holds the key or the old `.env` line),
so the page does not have to ask for it. The page asks for the server's setup code first (section 11). It restores
only while the server has no users and holds no clients, devices, or tickets.

- **The archive** is an off-host copy or a download from Server backups (`.itkj-backup`). Upload it from the page, or
  copy it into `backups/incoming/` in the new deployment folder (`mkdir -p backups/incoming` first), which is quicker
  for a large one; the page lists the archives there. Uploads go in 4 MiB pieces, so a proxy that limits a request's
  size does not stop them, and a dropped connection carries on where it stopped. The page shows the backup's date and
  version before anything starts.
- **The master key.** The archive is encrypted with the old server's master key. If the old `.env`'s
  `KAJIGGER_MASTER_KEY` was put in the new `.env` before the first start, nothing more is needed; otherwise the page
  asks for it (pasting the whole `.env` line works). The key travels to the server, so use its https address if it has
  one. It is checked against the archive before anything starts, and handed to the updater sealed with the new
  server's own key.
- **Versions.** The restored database runs on the version the new server was installed with, which must be the
  backup's version or later: an older backup is brought forward by the new version's migrations, as an update would
  be, and a backup from a newer version is refused.

It is a restore run (`source` `first_run` in its status) with one more step and no download:

| Step | Who | Site |
|---|---|---|
| 1. The server checks the setup code, that it has no users or data, and that the updater reports `setup_marker` (it closes the page and checks for an administrator, below); it reads the archive's header, checks the key against it, records the run (requested by "First-run page"), and writes `request.json` (phase `restore`) with the archive and the sealed key. | server | first-run page |
| 2. The updater checks the server itself (no users, clients, devices, or tickets, and no `setup-done.json`; again before step 3), since the server's check is the server's word. Unpack the archive into `backups/` with every check of `kajigger archive unpack`, and pin the backup so retention keeps it; an upload is deleted once read. Then the checks of a restore, against the image the deployment runs. | updater | up |
| 3. Maintenance mode, a backup of the empty server, then close the first-run page (`setup-done.json`), stop the server, and restore the database and data folder. | both | read-only |
| 4. Put the backup's master key into `.env` (the previous `.env` kept as `.env.before-restore`), recreate the server with it, and check its health and that its database has an administrator who is not disabled. | updater | restarting |
| 5a. Success: the setup code, the backup of the empty server, and `.env.before-restore` are deleted. When `backups/` held other backups too, the deployment had a past those backups may need the old key for, so both are kept instead, the previous `.env` as `.env.before-restore-<UTC time>`, and the run log says so. The restored server records the run and audits it, with the address the page was used from. An archive in `backups/incoming` stays until someone deletes it. | both | up |
| 5b. Failure: the empty server's database, files, and `.env` are put back, and the first-run page opens again with the same setup code. The unpacked backup stays, so trying again skips the unpacking; the empty server's backup stays until retention removes it. | updater | restarting, then up |

The page follows the run by its ID through the restart, then asks for a sign-in with an account from the backup.
Agents reach the new server when it answers at the old address, so move the DNS name to the new host; "Agents" above
says what a restore changes for them. Off-host copies go on with the restored settings.

The archive's recorded image is never started, because an archive is authenticated only by its master key, which
whoever made it has. An upload is at most 1 TiB, bounded by the free space (with 1 GiB to spare
where uploads and backups go, checked again before each piece), replaced by the next one, and deleted after a day.

## 8. Windows builds

The server image carries every Windows build made for its version in `/app/bundle` (`KAJIGGER_BUNDLE_DIR`): the agent
and tray, the four programs of the admin access module, the ITKJ Remote module and viewer, and ITKJ Remote Support.
The release workflow builds them (`release.yml`, with `remote.yml` for ITKJ Remote), writes `bundle.json` with each
file's SHA-256 and size, and attaches the same files to the GitHub release. The signed manifest pins the image by
digest, so its signature covers the builds too.

When the server starts, it publishes each bundled build it has not published before (`server/internal/rmm/bundle.go`):
it checks the file against `bundle.json`, then stores it exactly like an upload (same checks, signed with this
server's code-signing certificate, audited in the System's name). A bundled build an administrator deletes stays
deleted. Failures go to the activity feed and the audit log and are tried again at the next start. A server that starts
in maintenance mode, as after an update, publishes its builds when maintenance mode ends.

Publishing never starts an agent rollout: a new agent build is used for new installs, pinned policies, and "Update
now", and an administrator starts the rollout under Agent updates. The admin access module and the ITKJ Remote module
have no rollout of their own: devices that have them turned on move to the newest published build, as they did after
an upload.

Uploads under Agent updates and Remote access are off. `KAJIGGER_ALLOW_BUILD_UPLOADS=1` turns them on for development
and lab servers. A server set to accept only builds the operator signs (Code signing, presigned) cannot publish the
unsigned bundled builds: it skips them, says so in the activity feed, and allows uploads of the signed copies.

Release 0.1.0 attached only the agent and tray, listed under `agent_builds` in its manifest; a server that updates to
0.1.0 imports them after the update the same way. Later manifests leave the list out.

An agent installs a build only when the build's own file version (major.minor.patch) is the version it was offered
under, so a build must be published under the version its files carry; `deploy/publish-agent.ps1` takes it from the
agent's file version. Prereleases are ordered part by part after a dot, numbers by value and text as text, so
`0.2.0-rc10` sorts before `0.2.0-rc9`: name them `0.2.0-rc.9`, `0.2.0-rc.10`.

## 9. Updating by hand

Without the updater, or for a source build:

- Release images: take a backup (section 6 commands, `pg_dump` and the data volume), turn maintenance mode on, put
  the two image lines from the release notes in `.env`, `docker compose up -d`, end maintenance mode.
- The database image is pinned by digest in `docker-compose.yml` (from 0.1.24), and neither the updater nor the
  install script changes that file on an installed server. A new PostgreSQL image of the same major version comes
  with `docker compose pull postgres && docker compose up -d postgres`, after a backup.
- Source build (`docker-compose.build.yml`): pull the source and run
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`. A source build is version `dev`.

## 10. Testing

Unit tests: manifest signing and validation (`internal/release`), version order (`internal/version`), maintenance
state and the write guard, the backup alerts (`internal/update`), and the updater's state machine against a fake
Docker CLI: updates (prepare, install, failed migration with rollback, refused downgrade and foreign signature, cancel,
recovery after a restart) and backups (a scheduled backup once when due and its weekly test restore; waiting for
maintenance mode, a stopped server, and an update; a failure tried again hourly; no catch-up for times before the
schedule began; Back up now with a note, pin, unpin, and refused deletes of a pinned backup, the newest one, and a
path; retention by days, weeks, and months; old-format backups; a damaged archive), and restores (rolling an update
back, with the server's copy closing the update and carrying the restore; a restore whose version fails put back;
refused names, missing and damaged backups; a missing image downloaded), and off-host copies (a scheduled backup
copied, checked, and the target pruned to its retention without touching other files; a failed copy reported while
the backup stands; a copy on request; an unreachable target; a download prepared and unpacked with `kajigger archive`,
a bad id refused, an old download deleted; no master key), and restores on the first-run page (an uploaded archive
restored on the deployment's own image with the old master key, never the archive's image; an archive in
`backups/incoming` whose restore fails, put back with the empty server's key, and tried again with the backup it had
unpacked; refused newer backups, wrong keys, damaged archives, paths, and an install after the updater lost the key
by restarting; the incoming list in the heartbeat; a server with data refused, also between prepare and install; the
previous key and the backup before it kept when there were backups before; an imported backup restored on the
deployment's image; a backup naming an image from another repository refused; the page closed before the restored
server starts, and open again with the same setup code when the restore fails, when the updater stops halfway, and
when the backup has no active administrator), and the update volume (a symbolic link
in place of `downloads` or of an upload, and a file in place of the folder, lead nowhere outside it), and copies and
downloads refused during an update or of a damaged backup. `internal/update` tests the upload pieces (a piece sent twice,
one too many bytes, one over the size limit, a file that is not an archive, a replaced and an expired upload) and
the master key as typed. `internal/app` tests the setup code and the record of a server that was set up (section 11),
and the integration test `internal/update/firstrun_integration_test.go` every request of the first-run page on a new
server, one updated from an older version, one whose accounts are gone, and one where only the database or only the
update volume is new. `internal/updater/administrators_integration_test.go` checks which accounts count as active
administrators. `internal/update/settle_integration_test.go` checks that an install waits for work that still changes
files, and `internal/rmm/bundle_integration_test.go` that the data folder stays as it is once maintenance mode has begun
while the bundled builds are being signed. `internal/backuparchive` tests the archive (every chunk
boundary, wrong key, cut-short, changed, and extra bytes, files that do not match `backup.json`), and
`internal/offsite` the targets against an in-process S3-compatible bucket that checks every signature (path and host
addressing, multipart with a retried part and an aborted upload, paging, refusals) and an in-process SSH server
(host key pinning and a changed key, key and password sign-in), with the reference Signature Version 4 vector. The
integration test `internal/rmm/restore_agents_integration_test.go` covers enrollment after a restore and the fix-ups.

End to end (2026-12-01, dev VM, separate Compose project `kj-selfupdate` on port 8097 with its own Postgres, a local
registry on 127.0.0.1:5097, a release feed standing in for GitHub, releases signed with a throwaway key, and three
simulated agents):

- 1.0.0 → 1.1.0 from the Updates page: check, banner, progress page through the restart, a new migration applied,
  writes and new agent sessions refused with 503 during maintenance, agents reconnected afterwards, updater replaced
  itself, audit trail complete.
- 1.1.0 → 1.2.0 with a migration that fails after an earlier one of the same release succeeded: rolled back
  automatically; the earlier migration's table was gone, data written before the update intact, maintenance ended.
- Updater killed during the post-install health watch and started again: it rolled back by itself.
- Updater stopped: the page and the API refuse to start an update and say why.
- Manual maintenance: writes refused, ended by hand, and a second window ended at its end time (audited).
- Agent builds attached to a release imported after the update, not rolled out; already present ones skipped (the
  0.1.0 mechanism; later releases bundle them, section 8).
- Backup retention (oldest pruned) and the "Restore by hand" commands above, run as written.

Restore end to end (2026-12-17, dev VM, separate Compose project `kj-restorelab` on port 8096 with its own Postgres,
a local registry, and stage 1 and stage 2 built with the lab version numbers 0.1.19 and 0.1.20): a restore at the same version; a restore that
put back the older 0.1.19 server; a restore of a backup taken during an update, which closed that update and ended its
maintenance mode; a restore whose version failed, put back with the data written after the backup intact; Roll back
from the history, including its refusals; and an agent whose deployment ID was lost, given to a client recreated
after the restore. It found that unfinished jobs and reused job numbers needed a fix-up, added and checked the same day.

Off-host end to end (2026-12-17, dev VM, Compose project `kj-offsitelab` on port 8096, with two open-source
S3-compatible servers, one of them strict about signatures and with a region of its own, and an OpenSSH SFTP server
in containers on its network):

- Settings tested, and refused with a clear reason for a wrong secret or access key, a region the storage does not
  use, a missing bucket, an address that cannot be reached, and an endpoint with a path; nothing secret in plain text
  in the update volume, and the change audited.
- A 40 MiB archive sent in parts to both S3-compatible servers, with the bucket in the path and in the host name,
  then fetched back from the storage and unpacked with every file checked against `backup.json`.
- SFTP with a password and with the key made here; the ED25519 host key pinned; a replaced server refused before any
  sign-in, the copy alerted, saving refused until its new fingerprint was confirmed, then pinned and copying again.
- A scheduled backup, its test restore, and its copy, with the target pruned to 1 daily, 2 weekly, and 2 monthly
  copies and someone else's file in the folder left alone; a target that was down, alerted, then cleared by a copy.
- A download fetched once by the page, then refused; archives with another master key, a changed byte, or cut short
  refused by `kajigger archive`, leaving nothing behind.
- A host wiped down to its `.env`, set up again with a new administrator, the SFTP copy unpacked with the command in
  section 6 and restored from the page: data and accounts back, and copies going on with the restored settings.

It found, and the same day fixed and checked: unclear messages for a wrong region, wrong keys, and an unreachable
address; the ECDSA host key pinned where administrators check the ED25519 one; archives readable by every account on
the SFTP server; a backups folder made by `archive unpack` on a new host owned by root; and Copy off-host or Test
restore refused for up to 30 seconds after a backup ended.

First-run restore end to end (2026-12-17, dev VM, two Compose projects `kj-frlab-a` and `kj-frlab-b` on ports 8096
and 8097, each with its own Postgres and master key, and one commit built with the lab version numbers 0.1.21 and
0.1.22):

- An old server at 0.1.21 with clients, a ticket, a stored credential, and a large file in its data folder, backed up
  and downloaded as an archive.
- A new server at 0.1.22 set up from that archive in the browser: uploaded in pieces, refused with a wrong key, then
  restored with the old key through the restart, signed in with the old administrator. The credential opened with the
  old key now in `.env`, the large file's checksum matched, the server still ran 0.1.22, the run and audit entry named
  the first-run page and the address, and `.env.before-restore`, the empty server's backup, and the upload were gone.
- Refused through the API: a piece over the size limit, a piece at the wrong offset, a request without the CSRF
  header, a file that is not an archive (deleted), an upload too large for the disk, a second restore and the
  administrator setup while one ran, a backup from the newer 0.1.22 on a 0.1.21 server, a missing or wrong key, and
  names outside `backups/incoming`.
- An archive copied into `backups/incoming` of an empty 0.1.21 server with another master key: the server was stopped
  during the health watch, and the empty server, its `.env` byte for byte, and the first-run page came back; tried
  again, the restore used the backup unpacked the first time and succeeded.
- A new server given the old master key before its first start: the upload opened without asking for a key.

It found, and the same day fixed and checked: a backup unpacked on a new server owned by root, a History entry that
read "Restore 0.1.22 → 0.1.22", and a not-an-archive message that said it twice.

Not exercised end to end: hosted
S3-compatible storage (the lab's servers ran locally), a private ghcr.io pull with the token, the GitHub Actions workflow, the real Windows
agent's on-disk job result buffer (the simulated agents do not keep one), and offline alerts after a maintenance
window longer than the offline threshold.

## 11. The first-run page

Nobody can sign in to a server without accounts, so its first-run page creates the first administrator or restores a
backup (section 7). Two things keep that for whoever runs the server:

- **The setup code.** The page, and the API behind it, work only with the server's setup code, such as
  `K7QF-9XWM-3TNP`. The server makes the code when it starts without accounts, keeps it in `setup-code.json` in the
  update volume, and writes it to its log at every start until it is set up. The install script shows it at the end,
  or uses it itself when it creates the administrator. To see it, run this in the deployment folder:

  ```sh
  docker compose exec kajigger /app/kajigger setup-code
  ```

  Following a restore needs no code: the page knows the run's ID, and the restored server has accounts.
- **The page closes for good.** Once the server is set up, `setup-done.json` in the update volume says so. A restore
  replaces the database and the data folder but not that volume, so the page stays closed whatever the database holds.
  The server writes the file when the first administrator is created, and at startup when it has accounts (after an
  update from 0.1.25 or earlier, or a restore by hand). The updater writes it before a restore from the first-run page
  replaces the database, and removes it when it puts the empty server back.

A server without KAJIGGER_UPDATE_DIR keeps both files in its data folder. An existing server notices nothing: with
accounts, the page was closed and stays closed.

| The server | Its first-run page |
|---|---|
| New | Open with the setup code, the same one after each restart |
| Installed with 0.1.25 or earlier but never set up, then updated | Asks for the setup code from then on |
| Set up | Closed |
| A restore from the page failed and was put back | Open again with the same code |
| Set up, but the database has no accounts (emptied, replaced, or a new database volume beside an old update volume) | Closed; the sign-in page says so |
| A new update volume beside a database with accounts | Closed; recorded again at startup |

### Getting back in from the command line

When a server that was set up has no accounts, the sign-in page says so, and `setup-code` explains when and how the
server was set up instead of showing a code. If you emptied or replaced the database yourself, open the page again in
the deployment folder on the server:

```sh
docker compose exec kajigger /app/kajigger setup-code --reopen
```

This makes a new code, and the first-run page asks for it. It works only while the database has no accounts and no
update or restore is running. If you did not empty the database, do not set the server up again: take it off the
network, find out what happened (the command names the backup and the address a restore came from), and restore a
backup you trust on a new server.

A restore that fails and cannot be put back (`rollback_failed`) also leaves the page closed. Restore by hand
(section 6), or start over with an empty database and `--reopen`.

## 12. A lost or stolen release key

A server trusts the one release key built into it, and it cannot be told to trust another. So a new key reaches a
server only with a version installed by hand.

Either way, the maintainer:

1. makes a new key (`kajigger release keygen`, section 2), and puts its public half in `deploy/release-public-key.txt`
   and in the `RELEASE_KEY=` line of `deploy/install.sh`;
2. publishes a release signed with the new key. Its images carry the new key, so servers running it update themselves
   again from then on;
3. publishes a security advisory that names the new public key and both image digests, and says the same in the
   README and the release notes.

Older servers refuse that release: Administration > Server updates says it failed verification. That is the
expected message here, but check the advisory before acting on it, because a forged release looks the same. Then
update by hand (section 9) with the image lines from the advisory.

**Lost.** Nothing is at risk. Servers stay on the version they run until someone updates them by hand.

**Stolen.** Older servers still trust the stolen key. Whoever has it also needs to publish on the project's GitHub
repository to reach them, so the maintainer first secures that account and checks its releases. Until a server is
updated by hand, its administrator should not press Update now, and can turn the daily check off (Server updates >
Settings).
