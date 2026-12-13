# Server self-update

How the IT-Kajigger server (the Docker Compose deployment in `deploy/`) finds new releases, tells administrators,
and updates itself with one click: maintenance mode, backup, new version, database migrations, health check, and
automatic rollback. Each server release carries the Windows builds made for it (section 8).

Decisions (maintainer, 2026-12-01): releases are GitHub Releases with prebuilt images on GitHub Container Registry and
a signed `release.json`; the container is replaced by an updater sidecar in the same Compose project; a server
release may carry agent builds, which are imported after a successful update but never rolled out by it. From 0.1.1
(maintainer, 2026-12-10) the server image carries every Windows build instead, published when the server starts, and
uploads are off by default.

## 1. Pieces

| Piece | Where | Does |
|---|---|---|
| Release pipeline | `.github/workflows/release.yml` | On tag `vX.Y.Z`: builds the agent, tray, and admin access module, and ITKJ Remote (`remote.yml`), puts them in the server image, builds the server and updater images, pushes them to ghcr.io, writes and signs `release.json`, creates the GitHub Release with the Windows builds attached. |
| Server | `server/internal/update` | Daily release check and "Check now", the Updates page API, maintenance mode endpoints, the run watcher, the agent build import. |
| Maintenance mode | `server/internal/app/maintenance.go`, `update/guard.go` | Refuses changes, pauses background work, holds agents off. |
| Updater | `server/internal/updater` (`kajigger updater`) | The only part with Docker access. Verifies, downloads, backs up, replaces the server, checks it, rolls back. |
| Shared format | `server/internal/release` | The manifest, its signature check, and the files server and updater exchange. |
| UI | Administration > Server updates; banners in `web/src/layout/SystemBanners.tsx` | Status, release notes, Update now with live progress (shown while an update runs), maintenance mode, backups, settings, and the history, where each update opens with its steps and log. |

Nothing downloaded is trusted without the signature: the server only reads release metadata and the agent builds
the signed manifest lists by hash, and the updater only runs images the signed manifest pins by digest.

## 2. Releases

`release.json` pins everything by content hash and is signed with the project's Ed25519 release key:

```json
{ "version": "1.4.0", "released_at": "2027-01-10T15:00:00Z",
  "notes_url": "https://github.com/Slopapalooza/it-kajigger/releases/tag/v1.4.0",
  "image": "ghcr.io/slopapalooza/it-kajigger", "digest": "sha256:…",
  "updater_image": "ghcr.io/slopapalooza/it-kajigger-updater", "updater_digest": "sha256:…",
  "min_from": "", "schema": "0094_server_updates.sql" }
```

Release 0.1.0 also lists its agent and tray builds under `agent_builds` (section 8).

- The public key is stamped into release builds (`RELEASE_KEY` build argument, from the repository variable
  `KAJIGGER_RELEASE_PUBLIC_KEY`). `KAJIGGER_UPDATE_PUBLIC_KEY` overrides it for forks and tests. A build without a
  key (any local build, version `dev`) never offers or installs updates.
- `min_from` lets a release require an intermediate version first.
- Release setup, once: `go run ./cmd/kajigger release keygen -out release-key.txt` in `server/` prints the public
  key and writes the private key to the file. Put the public key in the repository variable
  `KAJIGGER_RELEASE_PUBLIC_KEY`, the file's content in the secret `KAJIGGER_RELEASE_KEY`, then delete the file.
  Losing the private key means servers cannot verify new releases until they are updated by hand to a build with
  a new key; keep an offline copy.
- Publishing: `git tag -a v1.4.0 -m "release notes"` and push the tag. The annotation becomes the release notes,
  followed by the two pinned image lines for manual installs.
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

- `GET https://api.github.com/repos/{repo}/releases` once a day (spread over an hour) and on "Check now". It takes
  the newest non-draft release (pre-releases only on the beta channel), downloads its `release.json` and
  `release.json.sig`, and verifies them. Only that metadata is fetched; the result is stored in settings
  (`update.status`).
- Settings (`update.config`, administrators only): daily check on or off (default on; off means no outbound calls
  at all except "Check now"), channel (stable or beta), repository, backups to keep (default 5), and the token
  (`update.token`, sealed).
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

Files in the update volume:

| File | Written by | Holds |
|---|---|---|
| `request.json` | server | run id, phase (`prepare`, `install`, `cancel`), signed manifest and signature, who asked |
| `status.json` | updater | state, steps with times, log, backup path, error; refreshed at least every 20 s while working |
| `updater.json` | updater | heartbeat every 30 s: version, host folder, running image, backups, what blocks updates |
| `server.json` | server | written at startup: version, migrations `ok` or `failed` with the error |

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
- Everyone sees a banner with the reason and the latest end time, also on the sign-in page.
- By hand: Administration > Server updates > Maintenance mode, with a reason and a duration (15 min to 8 h).
- It always ends: by hand; at its end time (an update holds it for at most 2 h); when the update run succeeds,
  fails before changing anything, or is rolled back; or when the updater goes quiet for 10 minutes before it
  touched the server. Only a failed rollback keeps it on (until its end time) so an administrator looks first.

## 6. Backup

Taken by the updater after maintenance mode starts and before anything changes:

- `pg_dump -Fc` run inside the Postgres container (same major version as the server's database), checked by
  reading it back with `pg_restore -l`; a gzipped tar of the server's data volume; `backup.json` with versions,
  the image that was running, and the size and SHA-256 of each file.
- On the Docker host in `deploy/backups/<UTC time>-<from>-to-<to>/`, mode 0700, owned like the deployment folder.
  The Updates page lists them with their host paths.
- Free space is checked before maintenance mode starts: database size plus data volume plus 1 GiB.
- The master key is not in the backup (it stays in `.env`); keep it safe separately, as `.env.example` says.
- Retention: the newest N update backups (setting, default 5); older ones are deleted after a successful update.

### Restore by hand

When an update's rollback failed, or to go back later. From the deployment folder on the host:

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

The backup was taken during maintenance mode, so the restored server starts in it. If the restored database still
shows that update in progress, the server reads the updater's last status, records the outcome (noting that it now
runs the older version), and ends maintenance mode by itself; otherwise end it on the Updates page.

## 7. An update run

| Step | Who | Site |
|---|---|---|
| 1. Administrator clicks Update now; the server verifies the manifest again, checks the updater heartbeat, records the run, audits it, writes `request.json` (prepare). | server | up |
| 2. Verify the signature with the updater's own key, newer than `.env`, `min_from`; free space; pull both images by digest. | updater | up |
| 3. Seeing `prepared`, the server turns maintenance mode on, waits a few seconds for requests in flight, writes `request.json` (install). | server | read-only |
| 4. Backup (section 6). A failed backup ends the run with nothing changed. | updater | read-only |
| 5. `KAJIGGER_IMAGE` in `.env` set to the new image, `docker compose up -d --no-deps kajigger`. The new server starts in maintenance mode, runs its migrations, writes `server.json`. | updater | restarting |
| 6. Health: `server.json` shows the new version with migrations done, `/healthz` answers, and the container stays up for 30 s without restarting. Timeout 10 min. | updater | read-only |
| 7a. Success: old backups pruned, run `succeeded`. The new server ends maintenance mode, audits it, and imports the agent builds its manifest lists, if any (section 8). The updater hands over to the new updater image (a one-off helper container recreates it). | both | up |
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

## 8. Windows builds

The server image carries every Windows build made for its version in `/app/bundle` (`KAJIGGER_BUNDLE_DIR`): the agent
and tray, the four programs of the admin access module, and the ITKJ Remote module and viewer. The release workflow
builds them (`release.yml`, with `remote.yml` for ITKJ Remote), writes `bundle.json` with each file's SHA-256 and
size, and attaches the same files to the GitHub release. The signed manifest pins the image by digest, so its
signature covers the builds too.

When the server starts, it publishes each bundled build it has not published before (`server/internal/rmm/bundle.go`):
it checks the file against `bundle.json`, then stores it exactly like an upload (same checks, signed with this
server's code-signing certificate, audited in the System's name). A bundled build an administrator deletes stays
deleted. Failures go to the activity feed and the audit log and are tried again at the next start.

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
- Source build (`docker-compose.build.yml`): pull the source and run
  `docker compose -f docker-compose.yml -f docker-compose.build.yml up -d --build`. A source build is version `dev`.

## 10. Testing

Unit tests: manifest signing and validation (`internal/release`), version order (`internal/version`), maintenance
state and the write guard, and the updater's state machine against a fake Docker CLI (prepare, install, failed
migration with rollback, refused downgrade and foreign signature, cancel, recovery after a restart).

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

Not exercised end to end: a private ghcr.io pull with the token, the GitHub Actions workflow, the real Windows
agent's on-disk job result buffer (the simulated agents do not keep one), and offline alerts after a maintenance
window longer than the offline threshold.
