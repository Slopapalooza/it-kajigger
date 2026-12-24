# Single company mode and MSP mode

IT-Kajigger runs in one of two modes:

- **MSP mode** (the default) serves a managed service provider and its client companies: client switching,
  per-client settings, billing, accounting sync, and the client portal's billing pages.
- **Single company mode** serves one organization's own IT team. Everything belongs to one company, so client
  management, billing, and accounting are turned off and hidden.

The mode is chosen during first-run setup ("How will you use IT-Kajigger?") and changed later under
**Administration > Settings > Mode**. Switching never deletes or moves data.

## What single company mode changes

| Area | Single company mode |
|---|---|
| Clients page, client switcher, "All clients", client columns, client pickers | Hidden. Every page is scoped to the company. |
| Billing: invoices, quotes, agreements, recurring invoices, unbilled work, payments, products, tax rates, receivables settings, Stripe | Hidden. The server answers their API requests with 404 `msp_only`. |
| Accounting sync (QuickBooks Online, QuickBooks Desktop, Xero) | Hidden, and the sync worker does not run. |
| Reports | Revenue, receivables aging, recurring revenue, and the client summary are hidden; the others lose their "by client" grouping. |
| Ticket parts (materials billed to the client), unbilled time, billable flags, work type rates | Hidden. Time is still logged and reported. |
| Purchases, purchase settings, suppliers | Kept, for internal purchase orders. The "Parts to order" tab is hidden. |
| Client portal | Kept as the **Self-service portal** for employees: requests and knowledge base articles. Invoices, quotes, and payment methods are always off. |
| Client settings | Shown as **Company settings** (details, SLA policy, default policies, device approval, NetBox tenant), without billing or archiving. |
| Customer contacts, customer vendors, MSP vendors | Shown as **People**, **Vendors**, and **Suppliers**. |
| Technicians' client access | Hidden (there is one company). |
| Dashboard | The fleet dashboard without the client list. |
| NetBox pages | All of NetBox, not only the company's tenant. |
| Email templates | The invoice and quote templates are hidden. |
| Incoming ticket email | Messages from unknown senders go to the company when the mailbox has no default client. |

Tickets, projects, time tracking, SLAs, the whole RMM side, automation, documentation, and NetBox work the same in
both modes.

## The company

The company is an ordinary client record. When you switch to single company mode:

- With exactly one active client, that client becomes the company.
- With no active client, one is created from the company name under **Administration > Settings > Company**.
- With more than one active client, the switch is refused (`409 too_many_clients`). Archive the others first, or
  stay in MSP mode. Their records would otherwise mix into one company.

In single company mode the company cannot be archived or deleted, no other client can be created or restored
(`409 single_company`), and links to `/c/<id>/...` open the same page at `/...`.

## Switching to MSP mode

One click, at any time, with no data changes: the company becomes the first client and everything hidden comes
back, including billing records created before the switch to single company mode.

While single company mode was on, the billing worker skipped recurring invoices, agreement billing, and automatic
billing. Anything that came due in that time is billed on the worker's next run after switching back, so review
**Billing > Recurring** and **Billing > Agreements** before switching.

The Stripe webhook keeps working in both modes, so a payment that was under way when the mode changed is still
recorded.

## API

| Method | Path | Notes |
|---|---|---|
| GET | `/auth/status` | Includes `mode` (`msp` or `single`); signed-in users in single company mode also get `company_client_id`. |
| GET | `/settings/mode` | Any technician. `{mode, company_client_id, company_name, active_clients, billing_records}`. In MSP mode `company_name` is the client that would become the company (the only active one), or null. |
| PUT | `/settings/mode` | Admin. `{mode: "single" \| "msp"}`. Returns the same object as GET. Refused with 409 `too_many_clients` as described above. |
| POST | `/auth/setup` | Accepts `mode` (`single` or `msp`, default `msp`). Needs the setup code in the `X-Setup-Code` header (docs/self-update.md, section 11). |

Routes that exist only in MSP mode answer `404 {"code": "msp_only", "error": "this is turned off in single company mode"}`.
The list is in `server/cmd/kajigger/mode_test.go` (`mspOnlyRoutes`), which also checks that the routes kept in both
modes stay available. Servers cache the mode for 15 seconds, so a change made on one instance reaches the others
within that time.
