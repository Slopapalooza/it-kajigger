# IT-Kajigger

Open-source RMM/PSA for managed service providers. Inspired by ITFlow (PSA data model), integrated with a
standard NetBox (infrastructure source of truth). UI: health first, few clicks, the fix next to the problem. License: AGPL-3.0.

## Layout

- `server/` Go API server, agent gateway, background workers. Module name `kajigger`. Embeds the built UI.
- `web/` React + TypeScript + Vite single-page UI. Builds into `server/web/dist`.
- `agent/` Rust endpoint agent (Windows first) and tray helper.
- `docs/agent-protocol.md` is the agent/server contract. Change both sides together.
- `deploy/` Docker Compose for production.

## Server conventions (Go)

- Packages: `internal/app` (shared `App`: DB pool, config, vault, audit, activity feed, settings),
  `internal/httpx` (JSON helpers and typed errors), `internal/auth`, `internal/crud` (generic REST resource),
  `internal/core`, `internal/psa`, `internal/netbox`, `internal/rmm`.
- Each module exposes `Mount(pub, priv chi.Router, a *app.App)`; `priv` already requires a signed-in technician,
  blocks writes by read-only users, and enforces the `X-Requested-With: kajigger` CSRF header.
- Handlers have the signature `func(w, r) error` wrapped with `httpx.H`. Return `httpx.BadRequest(...)`,
  `httpx.NotFound(...)`, and so on; never write error bodies by hand. Unknown errors become a logged 500.
- API is under `/api/v1`, JSON with `snake_case` keys. Lists return `{ "items": [...], "total": n }` and accept
  `q`, `limit`, `offset`, `sort` (`-field` for descending), and `client_id`.
- Simple tables use `crud.Resource` (see `internal/core/core.go` for clients). Write custom handlers only when
  the record has behavior (tickets, credentials, devices).
- SQL goes through pgx with positional parameters. Never build SQL from user input except through whitelists.
  `app.QueryMaps` / `app.QueryMap` return rows as JSON-ready maps; cast `uuid`/`inet` columns to text.
  Pass dates/timestamps/numerics as strings with `$n::text::date` style casts.
- Secrets at rest (stored credentials, TOTP seeds, API tokens) are sealed with `app.Vault` into `*_enc` bytea
  columns. `crud.Scrub` strips `*_enc`/`*_hash` columns and adds `has_<name>` booleans. Never return or log secrets.
- Record technician actions with `a.Audit(r, action, entityType, id, clientID, summary)` and device/system
  events with `a.LogActivity(ctx, app.Activity{...})`.
- Schema changes are new files in `server/internal/db/migrations` (applied in name order at startup). Before the
  first release it is fine to edit existing migration files, but then the dev database must be reset.
- Verify with `go vet ./... && go build ./...` from `server/`.

## UI conventions

- All requests go through `web/src/lib/api.ts` (adds the CSRF header, throws `ApiError`).
- Data fetching uses TanStack Query. Every page exists at `/x` (all clients) and `/c/:clientId/x` (one client); use `useScope()`.

## Writing

American English spelling in code, comments, UI text, docs, and commit messages.

## Local development

- `server/.env` (git-ignored) holds the dev database URL, master key, NetBox dev URL/token, and a dev admin login.
  Never print or commit its values.
- Run the server: `cd server && go run ./cmd/kajigger`. Run the UI: `cd web && npm run dev` (proxies `/api` and `/agent` to :8080).
