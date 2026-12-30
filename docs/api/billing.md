# Billing API reference

All paths are under `/api/v1`. Conventions are the same as the rest of the API (see `rmm.md`): JSON, `snake_case`,
lists return `{ "items": [...], "total": n }`, errors are `{ "error", "code"? }`. Money is a decimal number in the
invoice currency (two places); quantities allow three places. `*_cents` fields are integers.

## Settings

| Method | Path | Notes |
|---|---|---|
| GET | `/billing/settings` | Any technician. See fields below. Never returns Stripe secrets. |
| PUT | `/billing/settings` | Admin. Send the fields to change. |
| POST | `/billing/stripe/test` | Admin. `{ok, livemode?, error?}`: checks the saved keys against Stripe. |
| GET / PUT | `/settings-mail` | Admin. Outgoing email for everything IT-Kajigger sends (see [outgoing-email.md](../outgoing-email.md)). GET `{config, method (smtp|microsoft365|google), configured, problems: {smtp, microsoft365, google}, from, has_password, has_graph_secret, has_google_key, graph_certificate, graph_next_certificate, graph_mailboxes[]}`. `config`: `method, from_name`; SMTP `host, port, username, from, tls (starttls|tls|none)`; Microsoft 365 `graph_mailbox_id` (send through a ticket mailbox) or `graph_tenant_id, graph_client_id, graph_auth (certificate|secret), graph_sender`; Google `google_client_email, google_client_id, google_project_id, google_key_id, google_sender, google_from` (an alias to send as). `problems.<method>` is empty when that method can send, else what is missing. A certificate is `{thumbprint, subject, not_before, expires_at, pem}`; `graph_mailboxes`: `{id, name, address, graph_auth, send_via_graph, enabled}`, the Microsoft 365 ticket mailboxes. PUT changes only the fields it names, plus the write-only `password`, `graph_secret`, `google_key` (the service account's JSON key file as text), `clear_password`, `clear_google_key`. Switching `method` to one with a problem is a 400 naming it. |
| POST | `/settings-mail/test` | Admin. `{method?}` (default: the one in use). Sends a test message through that method to the signed-in technician: `{ok, to, method, error?, certificate_switched?}`. A waiting new certificate is used for the test and replaces the current one when it works (`certificate_switched`). |
| POST | `/settings-mail/certificate` | Admin. Creates a Microsoft 365 certificate (RSA 2048, two years): the first becomes the current one, a later one waits as `graph_next_certificate` until a test with it works. Returns the GET body. |
| DELETE | `/settings-mail/certificate/next` | Admin. Discards the waiting certificate. Returns the GET body. |

Settings fields: `currency` (three letters, lowercase), `invoice_prefix`, `net_days` (default payment terms),
`invoice_footer`, `payment_terms` (text printed on invoices), `card_enabled`, `ach_enabled`, `card_fee_enabled`,
`card_fee_percent`, `card_fee_fixed`, `card_fee_credit_only`, `stripe_publishable_key`.
Time and materials: `default_hourly_rate` (used when a client has no rate of its own), `time_increment_minutes` (bill time
rounded up to this many minutes per ticket: 0 exact, 1, 5, 6, 10, 15, 30, 60), `labor_tax_rate_id` (tax rate for time
lines; null = labor is not taxed), `materials_bill_on` (`received`, the default: a material is ready to bill once
received or used; or `ordered`: as soon as it is ordered), `material_markup_percent` (prices a material that has a cost
but no price at cost plus this percentage), `purchase_prefix` (default `PO-`).
Read-only: `stripe_configured`, `stripe_mode` (`test` | `live` | ""), `has_webhook_secret`, `webhook_url` (the URL to
register in Stripe), `mail_configured`, `public_url_is_loopback` (true when the server's public URL is localhost, so
emailed links and webhooks will not work for anyone else).
Write-only on PUT: `stripe_secret_key` (a restricted key `rk_...` is recommended; `sk_...` accepted), `stripe_webhook_secret`
(`whsec_...`), `clear_stripe: true` (remove all Stripe keys). Empty or omitted secrets keep the stored value.

**Card fee:** when `card_fee_enabled`, a client who pays by card is charged `card_fee_percent` % of the amount plus
`card_fee_fixed` on top. With `card_fee_credit_only` (default) the fee applies to credit cards only: debit and prepaid
cards pay no fee. ACH never carries a fee. A client with `card_fee_exempt` never pays it. The fee is collected with the
payment and recorded as `fee_amount`; it is not an invoice line and does not change the invoice total.
Surcharge rules differ by state, country, and card network (caps, disclosure, where it is not allowed); the settings
page must say that the business is responsible for checking them.

**Terms:** `net_days` and `payment_terms` in settings are the defaults for every client. A client overrides them with
its own `net_days` and `payment_terms` (null or empty = use the default). The same goes for `hourly_rate` against
`default_hourly_rate`.

Client billing fields (on `/clients/{id}`, PATCH to change): `billing_email`, `net_days` (null = default),
`payment_terms` (text; null = default), `hourly_rate` (null = default), `tax_exempt`, `card_fee_exempt`. Read-only:
`has_autopay`, `autopay_method` (`{type: card|ach, brand, last4, funding, bank_name}` or null), and the `auto_bill*` fields, which are
changed through the endpoint below. `DELETE /billing/clients/{id}/autopay` forgets the saved payment method.

`GET /billing/clients/{id}` is the client's billing profile for one card: `client_id, client_name, billing_email,
tax_exempt, card_fee_exempt, net_days, effective_net_days, default_net_days, payment_terms, effective_payment_terms,
default_payment_terms, hourly_rate, effective_hourly_rate, default_hourly_rate, autopay_method, has_autopay, auto_bill,
auto_bill_time, auto_bill_materials, auto_bill_resolved_only, auto_bill_send, auto_bill_autopay, auto_bill_next,
auto_bill_last, unbilled_minutes, unbilled_materials, unbilled_materials_amount, outstanding`.

## Catalog (generic CRUD: GET list, POST, GET/PATCH/DELETE `{id}`, POST `{id}/restore`; `?archived=1`)

- `/billing/products`: `name*`, `description`, `category`, `unit` (hour, device, user, month...), `unit_price`, `taxable`,
  `tax_rate_id`, `kind` (`service` | `part`), `sku`, `cost` (what we usually pay; updated to the latest cost when a
  purchase is received), `is_stocked` (kept on the shelf), `stock_qty` (on hand; set it directly to correct a count).
  Rows add `tax_rate_name`, `tax_percent`. Filter: `kind`.
- `/billing/purchase-payment-methods`: how the business pays vendors. `name*` ("Company Visa"), `kind`
  (`card|ach|check|cash|terms|other`), `last4`, `notes`.
- `/billing/tax-rates`: `name*`, `percent*` (0-100).

The catalog is shared by every client: technicians limited to selected clients can read it but not change it (403).

## Invoices

`GET /billing/invoices` filters: `client_id`, `status` (`open` = sent/viewed/partial, `overdue`, or a comma list of
`draft,sent,viewed,partial,paid,void`), `recurring_id`, `q` (number, client, notes), `sort` (`number`, `client`,
`issue_date`, `due_date`, `total`, `balance`, `status`; `-` prefix for descending), `limit`, `offset`.

Row: `id, number, prefix, display_number ("INV-1001"), client_id, client_name, status, issue_date, due_date, currency,
subtotal, tax_total, total, amount_paid, balance, overdue, recurring_id, sent_at, viewed_at, paid_at, voided_at, created_at`.

`GET /billing/summary?client_id=` -> `{outstanding, overdue, open_count, overdue_count, draft_count, paid_30d,
payments_pending, unbilled_tickets, unbilled_materials, parts_to_order, purchases_on_order, purchases_unpaid}`.

`GET /billing/invoices/{id}` adds: `notes` (printed on the invoice), `internal_note`, `public_url` (the client's
"view and pay" link), `editable` (lines can still change: nothing paid or pending, not void), `billing_email`,
`client_email`, `tax_exempt`, `card_fee_exempt`, `has_autopay`, `autopay_method`, client address fields,
`created_by_name`, `recurring_name`, and:

- `items`: `id, position, kind (item|time|material), product_id, ticket_id, ticket_number, material_id, description,
  quantity, unit_price, unit, tax_rate_id, tax_percent, amount, tax_amount`
- `payments`: see Payments.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/billing/invoices` | `{client_id*, issue_date?, due_date?, notes?, internal_note?, items: [...]}` -> the invoice (status `draft`). Due date defaults to issue date + the client's or default net days. |
| PATCH | `/billing/invoices/{id}` | Same fields. Sending `items` replaces all lines; 409 once the invoice has payments. 409 when void. |
| DELETE | `/billing/invoices/{id}` | Drafts without payments only (409 otherwise; void instead). |
| POST | `/billing/invoices/{id}/send` | `{email?: bool}` (default true). Draft becomes `sent` (or `paid` when it owes nothing). -> `{emailed?, to?, email_error?}`. Emails the link to the client's billing email (else billing/primary contacts) when outgoing email is configured. |
| POST | `/billing/invoices/{id}/void` | 409 when it has payments (refund first) or a payment is processing. The time and materials it billed go back to the unbilled list, and with automatic billing on they go on the next automatic invoice. To prevent that, set the time to not billable before the next billing date. |
| POST | `/billing/invoices/{id}/reopen` | Void back to draft, taking its time and materials back. 409 when some of that work has since been billed on another invoice. |
| POST | `/billing/invoices/{id}/duplicate` | -> `{id}` of a new draft. |
| POST | `/billing/invoices/{id}/charge` | Charge the client's saved payment method for the balance now. -> `{payment: {status, total_cents, fee_cents, method}}`; 409 when there is no saved method or the invoice is not open; 402 with Stripe's message when the charge fails. |
| POST | `/billing/invoices/{id}/payments` | Record a payment received outside Stripe: `{amount*, method*: check|cash|bank_transfer|card|ach|other, reference?, note?, paid_at?}` -> the invoice. An online payment that is still processing counts against the balance: 409 `payment_pending` when the amount is more than what remains besides it, 400 when more than the balance, 409 for draft or void. A payment the client is making online at that moment finishes first. |

Item input: `{product_id?, description*, quantity (default 1), unit_price (may be negative for a discount), tax_rate_id?, kind?, ticket_id?, material_id?}`.
When saving an edited invoice, send each existing line back with its `kind`, `ticket_id`, and `material_id` unchanged:
a `time` line that is removed releases that ticket's billed time, and a `material` line that is removed releases the
material, so both show up as unbilled again. New time or material lines cannot be added by hand; use the unbilled
endpoints, which mark the work as billed.
Tax per line = amount x the tax rate's percent (0 when the client is tax exempt). Totals are computed by the server.

Statuses: `draft` -> `sent` -> `viewed` (client opened the link) -> `partial` / `paid`; `void`. `overdue` is a flag
(open and past due), not a status. An invoice with a zero or negative total (a $0 period, a credit) is `paid` once sent.

## Payments

`GET /billing/payments` filters `client_id`, `status` (`pending|succeeded|failed|canceled`), `q`.
Row: `id, invoice_id, invoice_number, client_id, client_name, amount` (applied to the invoice), `fee_amount` (card fee
collected on top), `refunded_amount, method (card|ach|check|cash|bank_transfer|other), status, source (manual|online|autopay),
reference, note, paid_at, method_detail ({brand, last4, funding} or {bank_name, last4}), failure_message, online (paid through Stripe), created_by_name`.

- `DELETE /billing/payments/{id}`: manual payments only (409 for online ones).
- `POST /billing/payments/{id}/refund` `{amount?}`: refund all or part of the invoice amount (default: what remains). For an
  online payment this refunds through Stripe, including the matching share of the card fee. -> `{refunded_cents}`.

ACH payments stay `pending` for a few business days and then become `succeeded` or `failed` (Stripe webhook). The billing
worker also asks Stripe about payments that have been pending for more than an hour, at most once an hour each, in
case a webhook never arrived. Before a payment is made, online or with the saved method, Stripe is asked for the client's
payments since the invoice was made: one for this invoice that is not recorded here (its answer was lost) is recorded
instead of charging again. When Stripe does not answer, nothing is charged. A charge of the saved payment method that a
technician starts (`charge`, a sweep, an agreement, or a recurring invoice run) records them in `created_by_name` and in
the audit log; the worker's charges have no technician.

## Ticket materials (part orders)

A material is a part or other item used on a ticket: a catalog item taken from stock, a catalog item that has to be
ordered, or a one-off. Statuses: `requested` (needs ordering) -> `ordered` -> `received` -> `used`. A material linked
to a purchase follows the purchase's status.

`GET /billing/materials` filters: `ticket_id`, `client_id`, `status` (comma list), `unbilled=1` (billable and not on
an invoice), `unordered=1` (requested, not on a purchase, not from stock: the "parts to order" list), `q`, `limit`, `offset`.

Row: `id, ticket_id, ticket_number, ticket_subject, ticket_status, client_id, client_name, product_id, product_name, sku,
is_stocked, stock_qty, description, quantity, unit_cost, unit_price, amount, cost_amount, tax_rate_id, tax_percent,
billable, from_stock, status, purchase_item_id, purchase_id, po_number, purchase_status, invoice_id, invoice_number,
notes, added_by_name, created_at, updated_at`.

| Method | Path | Body / notes |
|---|---|---|
| POST | `/billing/materials` | `{ticket_id*, product_id?, description?, quantity (default 1), unit_cost?, unit_price?, tax_rate_id?, billable (default true), from_stock?, status?, notes?}`. With `product_id`, blank description, price, cost, and tax come from the catalog. `from_stock: true` (stocked catalog items only) takes it off the shelf: stock drops and the status is `used`. A cost with no price is priced at cost plus the default markup. 409 when the ticket has no client. |
| PATCH | `/billing/materials/{id}` | Same fields, plus `clear_tax: true`. Changing the quantity of a stock item adjusts the stock count. 409 once it is on an invoice (only `notes` can change). |
| DELETE | `/billing/materials/{id}` | 409 once invoiced. Stock taken for it goes back. |

## Purchases

What the business bought from a vendor. A line can fulfill a ticket material (`ticket_material_id`), which links the
part order to the purchase: the material takes the line's cost, follows the purchase's status, and, when it has no
price yet, is priced at cost plus the default markup. Receipts are ordinary files: upload with `POST /files`
(multipart) using `entity_type=purchase`, `entity_id=<purchase id>`, and no `client_id`; download and delete through
the files API.

`GET /billing/purchases` filters: `client_id` (bought for the client, or any line is for one of its tickets),
`ticket_id`, `vendor_id`, `payment_method_id`, `status` (`open` = draft/ordered, or a comma list of
`draft,ordered,received,canceled`), `paid` (`1` | `0`), `from`, `to` (order date range), `q` (PO number, vendor,
reference, client, line description), `sort` (`number`, `po_number`, `vendor`, `client`, `order_date`, `total`,
`status`), `limit`, `offset`. The response adds `sum_total` and `sum_unpaid` for the filtered set (canceled excluded).

Row: `id, number, po_number, vendor_id, vendor_name, vendor` (the vendor on file's name, else the free text), `client_id,
client_name, ticket_id, ticket_number, ticket_subject, status, order_date, expected_date, received_date,
payment_method_id, payment_method_name, payment_method_kind, payment_method_last4, paid, paid_date, reference` (the
vendor's order or invoice number), `tracking, subtotal, shipping, tax, total, notes, item_count, receipt_count,
created_by_name, created_at, updated_at`.

`GET /billing/purchases/{id}` adds:

- `items`: `id, position, product_id, product_name, sku, is_stocked, description, quantity, unit_cost, amount,
  ticket_material_id, ticket_id, ticket_number, client_name, material_status, material_unit_price, material_billable,
  invoice_id, invoice_number`
- `receipts`: `id, name, mime, size, description, uploaded_by_name, created_at`

| Method | Path | Body / notes |
|---|---|---|
| POST | `/billing/purchases` | `{po_number? (default prefix + number), vendor_id?, vendor_name?, client_id?, ticket_id?, status? (draft, ordered, or received), order_date?, expected_date?, received_date?, payment_method_id?, paid?, paid_date?, reference?, tracking?, shipping?, tax?, notes?, items: [{product_id?, description?, quantity?, unit_cost?, ticket_material_id?}]}`. A line with `ticket_material_id` defaults its description, quantity, cost, and product from the material; the purchase takes its client and ticket from the materials when all lines agree. 409 when a material is already on another purchase; 400 for a material taken from stock. 400 when a vendor on file belongs to another client than the purchase's (checked when the vendor or client is set). Technicians limited to selected clients need one of their clients on the purchase. |
| PATCH | `/billing/purchases/{id}` | Same fields. `items` replaces all lines and is allowed while draft or ordered (409 otherwise). `clear: ["vendor_id", ...]` empties nullable fields (`vendor_id, client_id, ticket_id, payment_method_id, order_date, expected_date, received_date, paid_date`). `paid: true` sets `paid_date` to today when none is given. |
| POST | `/billing/purchases/{id}/order` | draft -> ordered. |
| POST | `/billing/purchases/{id}/receive` | draft or ordered -> received. Lines for stocked catalog items that are not for a ticket are added to stock, and each catalog item's `cost` becomes the latest unit cost. |
| POST | `/billing/purchases/{id}/cancel` | draft or ordered -> canceled. Its part orders go back to `requested`. |
| POST | `/billing/purchases/{id}/reopen` | canceled -> draft, or received -> ordered (stock added on receipt is taken back). |
| DELETE | `/billing/purchases/{id}` | Draft or canceled, and without receipts (409 otherwise). |

All four actions return the purchase.

## Unbilled work

Time is billed from time entries (`/time`, see psa.md): each entry records the invoice that billed it, so an open
ticket can be billed for the work so far and again later for the rest. An entry is ready to bill when it is
billable, its work type is billable, its ticket (if any) is billable, and it is not on an invoice. Time is grouped
into invoice lines by ticket (or, without a ticket, by client) and work type: hours are the group's minutes rounded
up to `time_increment_minutes`, and the rate is the work type's fixed rate or the client's rate (else the default
rate) times the work type's multiplier. Each time line keeps `time_entry_ids` (send them back unchanged when
editing lines): removing a line returns its entries to the unbilled list, voiding returns all of them, and reopening
takes back what the remaining lines billed (409 if some of it was billed elsewhere meanwhile).

`GET /billing/unbilled?client_id=&resolved_only=1` ->

- `items`: one row per ticket with unbilled time, or per client for time without a ticket (`ticket_id` and `number`
  null): `ticket_id, number, subject, client_id, client_name, status, resolved, minutes, hours, rate` (the average
  when work types differ), `amount, last_worked_at, entry_ids[], bill_by_hand` (automatic billing leaves some of it out;
  see Agreements), `work_types: [{work_type_id, name, minutes, hours, rate, amount}]`.
- `materials`: unbilled billable materials (the material row above) plus `ready` (its status makes it ready to bill
  under `materials_bill_on`).
- `clients`: a roll-up per client: `client_id, client_name, tickets, minutes, hours, rate, time_amount, materials,
  materials_ready, materials_amount, amount, auto_bill, auto_bill_next, auto_bill_last`.

`resolved_only=1` keeps only resolved or closed tickets (time without a ticket always counts).

| Method | Path | Body / notes |
|---|---|---|
| POST | `/billing/unbilled/invoice` | `{client_id*, time_entry_ids?, ticket_ids?, material_ids?}` -> `{invoice_id, id, tickets, materials}`. A draft invoice with the chosen time (by entry, or every unbilled entry of the chosen tickets) as lines per ticket and work type, each ticket's materials after its time. 409 when nothing in the selection is unbilled. |
| POST | `/billing/clients/{id}/sweep` | `{time?, materials?, resolved_only?, send?, autopay?}` -> `{invoice_id, tickets, materials, emailed?, to?, email_error?, charged?, autopay_error?}`. Bills everything unbilled for the client now; options left out use the client's automatic billing choices. Materials are included when ready. `invoice_id` is null (HTTP 200) when there is nothing to bill, otherwise 201. The schedule is not touched. |

## Automatic billing

Per client: on each billing date the server sweeps the client's unbilled time and materials into one invoice, then
moves the date forward one period. Nothing to bill means no invoice; the date still moves.

`PATCH /billing/clients/{id}/auto-billing` -> the billing profile. Body, all optional:

| Field | Notes |
|---|---|
| `auto_bill` | `off` | `daily` | `weekly` | `monthly` | `quarterly` |
| `auto_bill_time` | Sweep unbilled ticket time (default true). |
| `auto_bill_materials` | Sweep unbilled materials that are ready (default true). |
| `auto_bill_resolved_only` | Only tickets that are resolved or closed (default true). Applies to time and materials. |
| `auto_bill_send` | Create the invoice as sent and email it; otherwise leave a draft to review (default false). |
| `auto_bill_autopay` | Charge the saved payment method when the invoice is sent (default false; needs `auto_bill_send`). |
| `auto_bill_next` | The next billing date (`YYYY-MM-DD`, not in the past). When a schedule is turned on or its frequency changes without a date, it starts at the next period boundary: tomorrow, next Monday, the first of next month, or the first day of next quarter. Later dates keep the same day of the week or month (the last day of shorter months for a date on the 29th to 31st). |

400 when the frequency is not `off` and both `auto_bill_time` and `auto_bill_materials` are false. `off` clears
`auto_bill_next`. `POST /billing/auto-billing/run` (admin) runs everything that is due now instead of waiting for the
worker, which checks every 15 minutes.

## Recurring invoices

`GET /billing/recurring?client_id=&q=`, `GET /billing/recurring/{id}`, `POST /billing/recurring`, `PATCH /billing/recurring/{id}`,
`DELETE /billing/recurring/{id}`, `POST /billing/recurring/{id}/run` (generate an invoice now -> `{invoice_id, emailed?, to?,
email_error?, charged?, autopay_error?}`).

Fields: `client_id*`, `name*`, `frequency` (`weekly|monthly|quarterly|semiannual|annual`), `next_run*` (date of the next
invoice), `net_days` (null = default), `items*` (same shape as invoice items, without `kind`/`ticket_id`), `notes`,
`auto_send` (create the invoice as sent and email it; otherwise it is created as a draft), `autopay` (charge the client's saved
payment method; needs `auto_send`), `enabled`. Rows add `client_name, client_has_autopay, autopay_method, invoice_count,
amount` (pre-tax), `last_run`, and `anchor_day` (the day of the month the schedule keeps, taken from `next_run` when it is
set: a schedule on the 31st runs on the last day of shorter months and returns to the 31st).

When an automatically sent invoice (recurring, automatic billing, or agreement) cannot be emailed, it stays marked
sent and a `billing.invoice_email_failed` error activity names it; send it again from the invoice. An invoice that owes
nothing is not charged.

## Public invoice page (no sign-in; the key in the URL is the credential)

The client opens `public_url` = `/pay/{key}`. Used by the page:

- `GET /public/invoices/{key}` -> `{invoice: {number, status, issue_date, due_date, currency, notes, subtotal, tax_total, total,
  amount_paid, balance, balance_cents, overdue, client_name, client address...}, items[], payments[], company: {name, phone, email, website, address},
  footer, terms, pay}`. `pay` is `{enabled: false}` or `{enabled, publishable_key, methods: ["card", "us_bank_account"], test_mode,
  fee: {enabled, percent, fixed, credit_only}}`. Drafts return 404. The first view by someone who is not signed in marks the invoice `viewed`.
- `POST /public/invoices/{key}/quote` `{confirmation_token}` -> `{method: card|ach, detail, base_cents, fee_cents, total_cents, fee_note}`.
- `POST /public/invoices/{key}/pay` `{confirmation_token, expected_total_cents, save}` -> `{status: succeeded|processing|requires_action|failed,
  client_secret?, message?, total_cents, fee_cents}`. 409 code `amount_changed` (with a fresh `quote`) when the total differs from
  what the payer saw; 409 `payment_pending` when a payment is processing, or when another request for this invoice did not finish
  within 10 seconds; 503 `payments_busy` when too many payments run at once; 402 `payment_failed` with Stripe's message. A
  payment that has started goes on, and is recorded, when the payer closes or reloads the page.
- `POST /public/invoices/{key}/sync`: refresh in-flight payments for this invoice from Stripe (call it after the payer returns
  from card or bank verification, then reload the invoice). Attempts abandoned mid-verification are canceled after 15 minutes.
- `quote`, `pay`, and `sync` together answer 30 requests per invoice and 150 per address in 10 minutes, then 429
  `too_many_requests` with `Retry-After`. Links that belong to no invoice return 404 and are counted apart (30 per address in
  10 minutes, then 429), and refused requests are not counted, so neither keeps others behind the same address from paying.
  The address is the client's as the server sees it, so a reverse proxy must pass it on (`KAJIGGER_TRUSTED_PROXIES`).
- `POST /stripe/webhook`: Stripe's endpoint (signature verified). Register `payment_intent.succeeded`, `payment_intent.processing`,
  `payment_intent.payment_failed`, `payment_intent.canceled`, `charge.refunded`, and `charge.dispute.created`. Each event
  is recorded as processed only once it was handled: when handling fails or the server stops midway, Stripe's retry is
  processed again. An event larger than 1 MiB is answered `413`, one that takes longer than 10 seconds to
  arrive `408`.

## Agreements

A client's recurring contract, billed in advance each period (`monthly`, `quarterly`, `annual`) on `next_bill_on`
by the billing worker (every 15 minutes), or now with `POST /billing/agreements/{id}/bill`. Each period is one
invoice (`invoices.agreement_id`), a draft unless `auto_send` (then emailed, and charged to the saved method with
`autopay`). Lines: `fixed` (quantity x price), `per_device` (approved devices, optionally only `workstation` or
`server`, counted when the period is billed), and `per_contact` (contacts that are not archived). Line descriptions
get the period ("Managed workstations (December 2026)"). Periods keep the day of the month of `starts_on`: an agreement
starting January 31 bills January 31, February 28, March 31, and so on.

With `covers_time`, time of the covered work types (`covered_work_type_ids`; empty means every billable work type)
is covered: it carries `time_entries.agreement_id` and is left out of time and materials billing. With
`included_minutes`, each period's allowance is used in the order the work was done, and time beyond it stays
billable (overage). Coverage is recalculated for the current and previous period when an agreement is saved, before
a sweep, when the unbilled list is read, and by the worker. Each agreement decides about its own two periods, and time in its
older periods keeps its coverage, also while another agreement with longer periods is recalculated. When agreements overlap,
the one that starts first covers first, and time that finds no included hours there goes to the next one. Recalculations for one
client take turns, and time that has been invoiced is never marked covered.

An active agreement covers time from `starts_on`, and an ended one through `ends_on`; an ended one without a date covers
nothing. When `status` is set to `ended`:

- An active agreement ends on the `ends_on` of the same request, which can be in the past or later. Until a later day it
  covers time but is not billed (`still_covering`).
- Without `ends_on` in the request, it ends on the last day that an invoice covers (`invoiced_through`), so that days the
  client has paid for stay covered, or today in the company's time zone if that is later. An earlier end date that it has stays.
- With an `ends_on` before `invoiced_through`, time after it is billed by the hour, although the flat fee covers those days. No
  credit is made. The editor says so.
- A draft, or an agreement that has not started, never ran: it gets no end date, also when the request gives one.

Saving an ended agreement again keeps its date, unless the request gives another one. Setting `status` back to `active`
clears an end date that has come or that leaves no period to invoice, unless the request gives one.

Unbilled time that loses its coverage because a person changed an agreement is released: it goes back to the unbilled list
with `bill_by_hand`. Automatic billing leaves it out, and a technician reviews and bills it. Another agreement takes it only when
it covers time without a limit; included hours are never used up by it. A `billing.labor_released` warning activity names the
agreement, the reason, and the time. Invoices are not changed. This is what is released:

- The end moves to an earlier day, also a past day of an agreement that stays active: all time after it.
- The billing period, start, covered work types, or included hours change: time of the current and previous period that the
  agreement no longer includes. Older time keeps its coverage, also time before a start that moves to a later day.
- The agreement becomes a draft or no longer covers time: its time of the current and previous period. Older time keeps its
  coverage.
- The agreement is deleted: all its time.

When an agreement covers more after a change (it is active again, covers time again, ends later, or has more hours or work
types), it covers the released time again, within its included hours.

Updating the server gives agreements that were ended without a date the earliest day the data supports: the day of their
last change, or the day before their next invoice was due, if that is earlier (an active agreement would have been billed).
One whose first invoice was due and never made, or that ended before it started, never ran and gets no date. Time after that
day is released as above. Each of these agreements gets a `billing.agreement_end_date` activity with the date and the reason, to
be checked by hand. Ended agreements that have a date keep it, also a later one.

Earlier versions took the coverage off time in older periods when the client had another agreement with longer periods. That time
was then not covered, or it used up the included hours of the other agreement. After the update, each client that has or had more
than one agreement is checked once for unbilled time in past periods that an agreement includes. The agreement gets it back when it
is certain: neither the agreement nor the time was changed since that period was last recalculated, and an agreement with included
hours has no invoiced time in that period. Otherwise it waits with `bill_by_hand`; time that another agreement covers stays there
when it takes no included hours from other time. One `billing.coverage_checked` activity per client tells how much was covered again,
how much moved back from another agreement, and how much waits. Time that was invoiced is not changed.

| Method | Path | Notes |
|---|---|---|
| GET | `/billing/agreements?client_id=&status=&still_covering=1` | Adds `active_count`, `still_covering_count`, and `monthly_amount` to the list. Rows: `id, client_id, client_name, name, status (draft|active|ended), starts_on, ends_on, frequency, next_bill_on, last_billed_on, auto_send, autopay, covers_time, covered_work_type_ids, included_minutes, notes, device_count, contact_count, period_amount` (with today's counts), `invoice_count, invoiced_through` (the last day that an invoice covers, or null; earlier when `next_bill_on` was moved back to invoice days again), `still_covering` (ended early with a later end date: not billed, but covers time until then) |
| GET | `/billing/agreements/{id}` | Adds `items`, `invoices` (latest 24), and `usage: {period_start, period_end, included_minutes, covered_minutes, billable_minutes}` when it covers time |
| POST / PATCH | `/billing/agreements`, `/billing/agreements/{id}` | `client_id* (POST), name*, status, starts_on, ends_on (or clear_ends_on), frequency, next_bill_on, auto_send, autopay, covers_time, covered_work_type_ids, included_minutes (or unlimited: true), notes, items: [{kind, description, quantity, unit_price, device_role, product_id, tax_rate_id}]` (replaces the lines). A new agreement's first period starts on `starts_on` |
| DELETE | `/billing/agreements/{id}` | 409 once it has invoices; end it instead. Unbilled time that it covered is released |
| GET | `/billing/agreements/{id}/preview` | `{period_start, period, items}`: the next invoice's lines with today's counts |
| POST | `/billing/agreements/{id}/bill` | Invoices the next period now -> `{invoice_id, emailed?, charged?, ...}` |

## Quotes

`status`: `draft` -> `sent` -> `accepted` or `declined` -> (`accepted`) `invoiced`. Lines and totals work like
invoice lines (`recalc_quote`). The client opens `public_url` = `/quote/{key}` (drafts are not shown), and accepts by
typing their name or declines with an optional reason; the first view by someone not signed in sets `viewed_at`.
An expired quote (`expires_on` in the past) cannot be accepted online.

| Method | Path | Notes |
|---|---|---|
| GET | `/billing/quotes?client_id=&status=&q=` | Rows: `id, number, prefix, display_number, client_id, client_name, contact_id, contact_name, title, status, issue_date, expires_on, currency, subtotal, tax_total, total, sent_at, viewed_at, accepted_at, accepted_by, declined_at, decline_reason, invoice_id, invoice_number, project_id, project_name, expired` |
| GET | `/billing/quotes/{id}` | Adds `intro, terms, internal_note, public_url, tax_exempt, items` |
| POST / PATCH | `/billing/quotes`, `/billing/quotes/{id}` | `client_id*, title*` (POST); `contact_id` (0 clears), `issue_date, expires_on` (or `clear_expires_on`), `intro, terms, internal_note, items` (as invoice items). A new quote is valid 30 days and takes the default payment terms. Only draft and sent quotes change |
| DELETE | `/billing/quotes/{id}` | Draft or declined only |
| POST | `/billing/quotes/{id}/send` | `{email?: true}`: marks it sent and emails the link to the contact, else the client's billing address |
| POST | `/billing/quotes/{id}/accept` | `{name?, create_project?}`: records acceptance (for example by phone); `create_project` starts a project with the quote's subtotal as its budget |
| POST | `/billing/quotes/{id}/decline` | `{reason?}` |
| POST | `/billing/quotes/{id}/reopen` | Back to draft (not once invoiced) |
| POST | `/billing/quotes/{id}/invoice` | Accepted only: a draft invoice with the quote's lines (`invoices.quote_id`) -> `{invoice_id}` |
| POST | `/billing/quotes/{id}/duplicate` | -> `{quote_id}` |
| GET | `/public/quotes/{key}` | No sign-in: `{quote, company}` |
| POST | `/public/quotes/{key}/accept`, `/decline` | `{name}` / `{reason}`. 409 when already answered or expired |

## Accounting sync

Sends invoices, payments, card surcharges, purchases (as bills), bill payments, Stripe payouts, and the customers
and vendors they need to QuickBooks Online, Xero, or QuickBooks Desktop, one way: IT-Kajigger is where these are
made. Administrators only. The procedure for connecting an existing company is in
[docs/accounting-setup.md](../accounting-setup.md).

Links, mappings, and sync records belong to one company, kept with its own ID (`company`; QuickBooks Online: the realm, Xero:
the organization, QuickBooks Desktop: the path of the company file). When another company connects, nothing is sent to it: it
waits as `new_company` until `POST /accounting/company` decides, and the connection in use goes on. A connection made before
the company was kept records it at its next use. Links whose company was disconnected before that have no known company, so the
next company to connect waits too, with `can_keep`.

Records dated on or after `sync_from` are sent: invoices once they leave draft (a change to an invoice's lines,
dates, or totals sends it again as an update in QuickBooks Online and Xero; a voided invoice is voided there);
payments (less refunds) applied to their invoices; the card fee collected with a payment, once the payment is sent;
purchases once ordered or received (changes update the bill in QuickBooks Online and Xero; a canceled purchase's
bill is voided, or deleted in QuickBooks Online); a bill payment once the purchase is marked paid; and each paid
Stripe payout. Each record posts to the mapped accounts or items. What was sent, and failures with their error, are
kept per system in `accounting_sync`. A failure that needs a mapping or a client/vendor link keeps it in `missing`
and is tried again when mappings are saved, a link is decided, or the catalog is read; other failures are retried
after 1 minute, 5 minutes, 30 minutes, 2 hours, and 12 hours, then wait for Retry. Nothing is sent while a required
step of the setup checklist is left (`POST /accounting/sync` answers 409 `setup_incomplete`; QuickBooks Desktop runs
only read the catalog).

| Method | Path | Notes |
|---|---|---|
| GET | `/accounting` | `settings, connection, company {id, name}` (the company the links belong to, or null), `new_company {id, name, found_at, found_by, can_keep}` (another company that waits for a decision, or null), `catalog {fetched_at, counts, refresh_requested}, connected, has_client_secret, has_qbd_password, redirect_url, qbwc_url, counts` (by status; `waiting` = failed for a missing mapping or link), `pending, sync_from, checklist {items: [{key, label, detail, done, required, tab}], ready}` (`tab`: the tab of this page that fixes the step, or another page's path), `mapping` (the mapping rows below), `billing {card_enabled, ach_enabled, card_fee_enabled, stripe_configured}, review {client, vendor}` (`{undecided, likely, linked, create, skipped}`) |
| PUT | `/accounting` | settings plus `client_secret` and `company_id` (optional: the `company.id` the page was loaded with; 409 when another company was connected since). Unknown mapping keys are refused. Changing the system or app forgets the connection; changing the system clears the mappings |
| POST | `/accounting/connect` | `{url}` to send the administrator to (OAuth 2.0); the system returns to `GET /accounting/callback`, which reads the catalog, or keeps another company waiting |
| POST | `/accounting/company` | `{id, action}` decides about `new_company` (`id`: the one that was shown; 409 when it changed). `new_links`: connect it and remove the links, mappings, catalog, and sync records of the earlier company, except clients and vendors that are never sent; `sync_from` must be confirmed again before anything is sent. `same_company` (only with `can_keep`): connect it and keep everything. `cancel`: do not connect it. Returns the status |
| POST | `/accounting/disconnect`, `/accounting/sync`, `/accounting/retry` | forget the authorization; send what is pending now (QuickBooks Online and Xero); retry failures |
| GET | `/accounting/catalog?kind=account\|item\|tax_code\|customer\|vendor&q=&limit=` | the cached catalog: `{items: [{kind, id, name, code, type, detail, email, account_id, expense_account_id, parent, group}]}`. Customers and vendors are searched (50 by default); accounts carry `group` (`income, expense, cogs, asset, bank, card, ar, ap, liability, equity, other`) |
| POST | `/accounting/catalog/refresh` (also `/accounting/lists`) | read the chart of accounts, items, tax codes, customers, and vendors again; QuickBooks Desktop reads them on the next Web Connector run |
| GET | `/accounting/matches?kind=client\|vendor&state=review\|undecided\|linked\|create\|skipped\|all&q=` | `{items: [{local_id, name, email, tax_id, state, external_id, external_name, matched_by, error, suggestions: [{id, name, email, score, reason, linked_to}]}], total, counts, rule}` (500 at most; likely matches first) |
| POST | `/accounting/matches` | `{kind, items: [{local_id, action: link\|create\|skip\|clear, external_id}]}`: link to a catalog record, create a new one on the next sync, never send (skip), or forget the decision |
| POST | `/accounting/matches/accept` | `{kind}` -> `{linked}`: links every undecided client or vendor whose best suggestion scores 85 or more (same tax ID, name, email, or name apart from punctuation and Inc./LLC), is not linked elsewhere, and has no rival |
| GET | `/accounting/records?status=failed\|waiting\|synced\|voided&entity=` | what was sent or failed (200 newest), with `missing` |
| POST | `/accounting/qbd/password` | a new Web Connector password, returned once |
| GET | `/accounting/qbd/app.qwc` | the file to add to the QuickBooks Web Connector |
| POST | `/public/accounting/qbwc` | the Web Connector's SOAP service (user name `kajigger` and the password). 404 unless QuickBooks Desktop is the accounting system. A call may be larger than 64 KB (up to 32 MB, else 413) only when it is `sendRequestXML` or `receiveResponseXML` with the ticket of a running session; `connectionError` is recorded and logged (message cut to 200 characters) only for a running session |

Settings: `provider (qbo|xero|qbd|"")`, `client_id`, `sandbox` (QuickBooks Online), `xero_scopes` (default
`offline_access accounting.contacts accounting.invoices accounting.payments accounting.banktransactions
accounting.settings.read`; Xero apps created since March 2, 2026 accept only granular scopes, and card surcharges and
payouts need `accounting.banktransactions`), `sync_from` (empty until confirmed), `auto_sync` (every 2 minutes),
`sync_payments`, `sync_purchases`, `sync_payouts`, `new_customers` and `new_vendors` (`create`: link an exact match,
wait when a likely match exists, else create; `wait`: send nothing until decided), `us_sales_tax` (QuickBooks Online:
lines are TAX or NON and the mapped code is the invoice's sales tax; off, each line gets its mapped tax code), and
`map {key: ref}`. A ref is `{id, name, code}`. Settings saved by the first version (`default_item`,
`deposit_account`, `items`, `taxes`) are moved into `map` when read.

Mapping keys (`mapping[].target` says whether a key takes an item, account, tax code, or vendor; invoice-line keys take
QuickBooks items and Xero revenue accounts):

| Key | Used for |
|---|---|
| `product.{id}` | a product's lines (QuickBooks item; Xero item, whose sales account is used when it has one) |
| `income.category.{category}` | lines of products in a category (lowercased) |
| `discount` | lines below zero |
| `income.labor.{work_type_id}`, `income.labor` | time lines |
| `income.materials`, `income.products` | materials used on tickets; lines with a part product |
| `income.recurring`, `income.project` | lines of agreement and recurring invoices; of invoices from quotes |
| `income.default` | everything else (required) |
| `income.surcharge` | card fees collected with payments |
| `tax.{tax_rate_id}`, `tax.0` | tax codes; `tax.0` for lines without tax |
| `ar` | QuickBooks Desktop A/R account (QuickBooks Online invoices always use the default A/R account) |
| `deposit.stripe_card`, `deposit.stripe_ach`, `deposit.{check\|cash\|bank_transfer\|ach\|card\|other}`, `deposit.default` | where payments are deposited (empty: Undeposited Funds in QuickBooks) |
| `stripe.payout_bank`, `stripe.fees` | the bank account payouts arrive in; the Stripe fee expense |
| `ap` | QuickBooks A/P account |
| `expense.category.{category}`, `expense.stock`, `expense.parts`, `expense.default` | purchase lines: by category, stocked parts, part orders and purchases for a client, everything else |
| `expense.shipping`, `expense.tax` | shipping and tax on purchases |
| `paid_from.{purchase_payment_method_id}`, `paid_from.default` | the account a payment method pays bills from; bills on terms or with no method |
| `vendor.default` | the vendor for purchases with no vendor on file |

Stripe payouts are read with the Stripe secret key (`GET /v1/payouts` with status paid, and
`GET /v1/balance_transactions?payout=`) into `accounting_payouts`, split into card and ACH parts by the payments
IT-Kajigger recorded; Stripe's own fees (billing, Radar) count as fees, and anything unexplained stays with cards so
the entry balances. QuickBooks Online and Desktop get a journal entry (debit the bank the net and the fee account the
fees, credit each clearing account its gross); Xero gets, per clearing bank account, a bank transfer of the net and
"spend money" for the fees to a "Stripe" contact, each with an `Idempotency-Key`.

QuickBooks Online uses minor version 75. A total that differs from the invoice's (usually a tax mapping) is kept as
a warning on the record. QuickBooks Desktop: a Web Connector run reads the catalog (items, sales tax items,
accounts, customers, vendors) every 12 hours or when asked, then adds customers and vendors (looking one up when its
name is taken), invoices, payments, surcharges, bills, bill payments, payout journal entries, and voids. The first run
records the company file. A run with another file open gets no request; its error and an `accounting.other_company` warning
activity give the full paths of both files, because the same file by another path (a mapped drive, a share, or another PC)
has the same name. Opening the recorded file again ends the question. Changes to invoices and bills already in QuickBooks
Desktop are not sent. The Web Connector requires HTTPS except on localhost. An add
request is marked in flight (`accounting_sync.sending_at`) until QuickBooks answers. When the answer is lost (the
server restarts, the session expires, or QuickBooks reports an error after it may have applied the request), the next
run looks the invoice, bill, or payout journal entry up by its reference number and adopts it, sending it again only
when QuickBooks does not have it. A payment, surcharge, or bill payment has no number to look up: it is marked failed
with a note to check the company file, and is sent again only after a retry from Accounting.
