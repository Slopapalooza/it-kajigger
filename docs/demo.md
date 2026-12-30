# The browser-only demo

The demo at https://itkajigger.com/ is the real web UI with a fake API that runs in the browser.
GitHub Pages hosts only static files, so there is no server, database, or agent behind it. Everything shown belongs to
a fictional MSP, Brightline IT, and its clients Summit Ridge Accounting, Harborview Dental, and Bluewater Logistics.

## What visitors can and cannot do

- They are signed in as the administrator Alex Morgan. Signing out and back in with any email and password works.
- The demo runs the latest release. Its What's new does not open by itself; the account menu shows it.
- Pages read from fixtures. Some changes stay until the page is reloaded (ticket replies, status changes and time,
  acknowledging and resolving alerts, approving patches and Auto approve rules, approving Admin access requests,
  invoices made from unbilled work, device folders and moving devices between them, custom field values, a device's
  name, type, and folder, which volumes are monitored, the Chocolatey package list, how the dashboard is arranged);
  other changes answer "Changes are not saved in the demo."
- Importing credentials never reads the chosen file: any file previews as the same sample export, and the records the
  visitor imports appear in the list (without secrets) until the page is reloaded.
- A client export is made in a few seconds and shows made-up keys. There is no file behind its download.
- Ghost Shell works on a pretend computer behind each online device: services, processes, printers, and event logs
  change as the visitor works, and the terminal is a simulated PowerShell and Command Prompt that knows the common
  commands (`help` lists them). The front desk PC SRA-WS-102 has a print job stuck at the reception copier to fix.
  Disk space scans the same pretend disk that Files shows, and what is deleted or emptied there is gone in both. It
  opens with last night's scan.
- Anything else that needs a live device or server answers "... is not available in the demo": remote control, file
  transfer, running scripts, payments, and email.
- File downloads, software icons, desktop previews, and rack elevations are images or files a real server serves, so
  they do not load in the demo.

## How it is built

`npm run build:demo` (in `web/`) runs `vite build --mode demo`. In that mode:

- `vite.config.ts` writes to `web/demo-dist` and copies `index.html` to `404.html`. Pages serves `404.html` for any
  path without a file, so a deep link such as `/c/1/devices/5` loads the app, and the router opens the page. The app keeps its normal URLs this way;
  a hash router would have needed a second set of links.
- `main.tsx` passes the base path to the router and, only when `import.meta.env.MODE` is `"demo"`, imports
  `src/demo/install.ts` before the first render. That file replaces `fetch` for `/api/v1/...` with the fake API.
  Because the import sits behind a build-time constant, the normal build (`npm run build`) contains no demo code or
  data. To check: `grep -rl "Brightline" ../server/web/dist` after `npm run build` finds nothing.
- `SystemBanners.tsx` shows a slim banner saying that the data is fictional and nothing is saved. It links to the
  security commitment in the README and shows the project's OpenSSF badges, the only thing the demo loads from another
  site (bestpractices.dev).

The workflow `.github/workflows/demo.yml` builds the demo on every push to `main` that touches `web/` and deploys it
with the official Pages actions. Pages is set up in Settings > Pages: Source "GitHub Actions" and the custom domain
`itkajigger.com`. The demo is served from the site root. To serve it under a path instead, such as
`https://<owner>.github.io/it-kajigger/` without a custom domain, set `KAJIGGER_DEMO_BASE=/it-kajigger/` for the
build step.

To look at it locally as Pages serves it:

```sh
cd web && npm run build:demo && npm run preview:demo
# then open http://localhost:4173/
```

`npm run dev:demo` runs the same demo with hot reload at http://localhost:5173/.

## Updating the fixtures

The fake API lives in `web/src/demo/`:

| File | What it holds |
|---|---|
| `server.ts` | The route table (`on`, `get`), list paging and filtering like the server's, error answers, and time helpers |
| `install.ts` | Replaces `fetch` and registers every fixture module |
| `data/base.ts` | The release the demo shows (`SERVER_VERSION`, `AGENT_VERSION`, `REMOTE_VERSION`), and the cast: technicians, clients, and the 22 devices, each with a `trait` (threat, low disk, ...) the other modules follow |
| `data/core.ts` | Sign-in, users, clients, the dashboards (counted from the other modules' tables), search, the HTTPS page, and Server updates with its history |
| `data/health.ts` | Server health: a Docker install whose disk is getting full, with an hour of CPU and memory that moves with the clock |
| `data/rmm.ts` | Devices and their tabs, device folders and policies, alerts, patching, antivirus, BitLocker, backups, remote sessions, agent builds and updates, jobs, and the activity feed |
| `data/software.ts` | Software inventory: one row per app, duplicate installs, Replace with Chocolatey, and failed installs |
| `data/library.ts` | The file library and the IT folder: four sample files with their versions, signatures, and VirusTotal answers, which devices have them, uploads that take chunks and add files or versions, and each device's IT folder |
| `data/fields.ts` | Custom field definitions, and the values on clients, tickets, and contacts (device values are in `rmm.ts`) |
| `data/ghost.ts` | Ghost Shell: who may open a workspace, the workspaces, panel calls, and the record of changes |
| `data/ghost-host.ts` | The pretend computer behind each device: services, processes, printers and queues, event logs |
| `data/ghost-shell.ts` | The simulated terminal: line editing, the commands it knows, and their output, and the pretend disk it shares with the Files panel |
| `data/ghost-registry.ts` | Ghost Shell Registry panel: the pretend registry, search, and changes to keys and values |
| `data/ghost-files.ts` | Ghost Shell Files panel: browsing that disk, properties and hashes, downloads and uploads, new folders and files, copy, move, rename, edit, and delete, and removing user profiles |
| `data/ghost-disk.ts` | What fills the pretend drives: Windows, programs, user profiles, temporary files, recycle bins, and what each kind of server keeps |
| `data/ghost-space.ts` | Ghost Shell Disk space: a scan of that disk, its results by folder, and emptying temporary folders and the recycle bin |
| `data/psa.ts`, `data/billing.ts` | Tickets and replies, contacts, documentation, time, invoices, quotes, and agreements |
| `data/clientExport.ts` | Client exports: one that is ready, one that expired, and new ones that take a few seconds |
| `data/netbox.ts` | NetBox objects per client, the same sites, racks, and networks `server/cmd/devseed` creates |
| `data/jit.ts` | Admin access requests, sessions, rules, catalog, blocklist, audit, and settings |
| `data/admin.ts` | Administration: API keys, the audit log, code signing, email templates and their previews, notification channels, single sign-on, ticket email, data retention, and the company logo. The audit log and the ticket email logs are built from the other modules' tickets, devices, and alerts |
| `data/misc.ts` | Scripts, scheduled tasks, reports, the Chocolatey package list and Chocolatey for Business, agent update settings, and company settings |

With each release, set `SERVER_VERSION` (and `AGENT_VERSION` or `REMOTE_VERSION` when the release ships a new agent or
ITKJ Remote) in `data/base.ts`. The Server updates page, its history, What's new, the agent builds, and the devices'
versions follow from them.

Fixtures use the server's response shapes: `snake_case` keys, lists as `{ "items": [...], "total": n }`. When a
page changes what it reads, check the handler under `server/internal/...` or `docs/api/` and change the fixture to
match. Times are relative to when the demo loads (`minutesAgo`, `daysAgo`, `day`), so the data never looks stale.

A GET without a fixture answers an empty list and logs `[demo] no fixture for GET /path` in the browser console, so a
new page shows its empty state instead of an error. A write without a route answers "Changes are not saved in the
demo." To add data for a page, register its route in the matching module with `get("/path/:id", (ctx) => ...)`, or
`on("POST", ...)` for a write kept in memory.

All demo data is invented. Use the documentation IP ranges (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) or
private addresses, `.example` domains, and 555-01xx phone numbers, and never real customer data or secrets.
