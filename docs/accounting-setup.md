# Connecting an existing accounting system

This is the procedure for connecting IT-Kajigger to a QuickBooks Online, Xero, or QuickBooks Desktop company that
already has a chart of accounts, customers, and vendors. Done in this order, nothing is created twice and nothing
posts to the wrong account. It is all under **Administration > Accounting**, for administrators only. The API is
described in [docs/api/billing.md](api/billing.md#accounting-sync).

The sync is one way. IT-Kajigger is where invoices, payments, and purchases are made, and the accounting system
receives them:

| IT-Kajigger | QuickBooks Online | Xero | QuickBooks Desktop |
|---|---|---|---|
| Client | Customer | Contact | Customer |
| Invoice (once it leaves draft; changes and voids follow) | Invoice | Sales invoice (ACCREC) | Invoice (changes are not sent) |
| Payment | Payment applied to the invoice | Payment | Received payment |
| Card surcharge collected with a payment | Sales receipt of the surcharge item | Receive money | Sales receipt |
| Vendor | Vendor | Contact | Vendor |
| Purchase (ordered or received) | Bill | Bill (ACCPAY) | Bill (changes are not sent) |
| Purchase marked paid | Bill payment (check or credit card) | Payment on the bill | Bill payment (check or credit card) |
| Canceled purchase that was sent | Bill deleted (QuickBooks Online cannot void bills) | Bill voided | Bill voided |
| Stripe payout | Journal entry | Bank transfer plus spend money for the fees | Journal entry |

Nothing is sent until the **setup checklist** on the Setup tab is done. The checklist marks each step required or
recommended; syncing (automatic, **Sync now**, or a Web Connector run) waits while a required step is left.

## Before you start: prepare the accounting system

Ask the bookkeeper to have these ready in the accounting system, because IT-Kajigger maps to existing records and
does not create accounts or items:

- **Income accounts** for how you want revenue split, for example managed services, labor, hardware and software
  resale, project work, and shipping or fees.
- **QuickBooks only: one service item per income account.** QuickBooks invoice lines must name an item, and the
  item decides the income account. For example an item "Managed services" on the Managed Services Income account,
  "Labor - remote" and "Labor - onsite" on Labor Income, "Hardware" on Hardware Sales, "Card surcharge" on a fee
  income account. Xero lines post straight to an account, so Xero needs accounts only (each with a code).
- **A Stripe clearing account**, if clients pay online. In QuickBooks, an Other Current Asset or Bank account named
  "Stripe clearing". In Xero it must be a **bank account** (Xero's bank transactions and transfers need one), such as
  the "Stripe" bank account Xero's own Stripe feed creates. Payments land there, and each Stripe payout moves them
  to the real bank account.
- **A Stripe fees expense account** (merchant fees).
- **Cost of goods sold** for parts ordered for clients, and an **inventory asset** account for stocked parts. In
  QuickBooks, do not use QuickBooks' own "Inventory Asset" account: IT-Kajigger does not track QuickBooks inventory
  quantities, so use a separate Other Current Asset account (or map stocked parts to cost of goods sold).
- **The bank and credit card accounts** each purchase payment method pays from (the company Visa, the operating
  account), and the bank account payouts arrive in.
- **Tax codes or rates** for each IT-Kajigger tax rate (Xero, and QuickBooks Online outside the US).

Also add a **tax ID** to clients and vendors in IT-Kajigger where you have one (client and vendor edit forms). It is
the strongest match signal when linking them to the accounting system's records.

## 1. Choose the system and connect

- **QuickBooks Online or Xero:** create an app in the Intuit or Xero developer portal, register the redirect URI
  shown on the Setup tab, enter the client ID and client secret, save, and choose **Connect**. You sign in to the
  accounting system and pick the company. (QuickBooks Online: turn on **Sandbox company** only for a sandbox.)
- **QuickBooks Desktop:** choose **Make the password**, download the .qwc file, add it in the QuickBooks Web
  Connector on the bookkeeping PC (QuickBooks open with the company file), and enter the password. The server must be
  reachable over HTTPS. The first run records the company file, and later runs work only with that one.

IT-Kajigger remembers the company its links and mappings belong to, also while disconnected. See
[Changing to another company](#changing-to-another-company) when it changes.

## 2. Read the accounting system's lists

On the Mapping tab, **Refresh** reads the chart of accounts, items, tax codes, customers, and vendors (done
automatically right after connecting). QuickBooks Desktop sends them on its next Web Connector run; **Read on the
next run** asks for a fresh copy, and they are read again every 12 hours anyway. Refresh again whenever the
bookkeeper adds accounts, items, customers, or vendors.

A mapping that points to something the accounting system no longer has (deleted or made inactive) is flagged in red
and blocks syncing until it is mapped again.

## 3. Confirm the first date to send

On the Setup tab, **First date to send** is the cutover: invoices, payments, purchases, and payouts dated before it
are never sent. Pick the day after the last invoice and purchase the bookkeeper entered by hand, so nothing is in
the books twice. Saving the settings confirms it.

Also choose what to send: payments (with card surcharges), purchases with their bill payments, and Stripe payouts.

## 4. Map invoice lines

Each invoice line takes the most specific mapping that is set, in this order:

1. **The line's product**, if that product is mapped (Products section).
2. **The product's category** (one row per category in use, for example Shipping or Licensing).
3. **Discounts and credits**, for lines below zero.
4. **The kind of line:** labor by work type, then labor; materials used on tickets, then products and parts sold.
5. **Where the invoice came from:** agreements and recurring invoices; accepted quotes and projects.
6. **Products and parts sold**, for lines with a part product.
7. **The default for invoice lines** (required).

So a firm that only wants managed services, labor, and hardware split out maps three or four rows and leaves the
rest on the default. In QuickBooks each choice is an item, and the screen shows the income account the item posts
to; an item with no income account is flagged.

**Card surcharges:** when clients pay a card processing fee on top (Billing settings), map the surcharge item (Xero:
account). Each card payment with a fee then sends the fee as income, deposited where the payment was.

## 5. Map tax rates

Map every IT-Kajigger tax rate to a tax code (Xero: tax rate). Xero and QuickBooks Online outside the US need all of
them, plus "Lines without tax". With US sales tax in QuickBooks Online, lines go as taxable or not and the mapped code
(optional) becomes the invoice's sales tax; QuickBooks Desktop uses the mapped sales tax item, else the customer's.
The tax liability itself is set up in the accounting system's tax settings, not here.

## 6. Payment deposits and Stripe payouts

Map where each kind of payment lands: Stripe card payments, Stripe ACH payments (usually the same clearing account),
and checks, cash, bank transfers, and card or ACH payments recorded by hand. Anything not mapped uses the default
deposit account; in QuickBooks an empty default means Undeposited Funds. Xero has no Undeposited Funds, so it needs
a default.

With **Stripe payouts** on, IT-Kajigger reads each paid payout from Stripe (the restricted Stripe key needs read
access to payouts and balance transactions) and records it on its arrival date: the gross of the card and ACH
payments in it out of their clearing accounts, Stripe's fees to the fees account, and the net to the payout bank
account. The clearing account then nets to zero, and the bank deposit matches the bank feed.

## 7. Map purchases (with purchases on)

Each purchase line takes its product category's account, then **stocked parts** (asset), then **part orders and
purchases for a client** (cost of goods sold), then the **default for purchase lines** (required). Shipping and tax
on purchases have their own rows. QuickBooks: optionally the A/P account.

Map every purchase payment method (Billing settings > Payables) to the card or bank account it pays from; methods
on terms are paid from **Bills paid later** when the purchase is marked paid. A purchase with no vendor on file uses
the **vendor for purchases with no vendor on file**, else it waits.

## 8. Match clients to customers (and vendors to vendors)

The Customers tab (and Vendors tab, with purchases on) lists every client with suggestions from the accounting
system: same tax ID, same email, same name, the same name apart from punctuation and Inc./LLC, one name that is the
other plus more words ("Summit Ridge Accounting" and "Summit Ridge Accounting Group"), or a similar name. All but a
similar name count as likely matches, which go to **To review**.

1. **Link exact matches** links every client whose best suggestion is a same tax ID, email, or (near-)same name that
   nothing else shares. Look over the result under **Linked**.
2. Work through **To review**: **Link** the right suggestion, **Choose...** to search for another, **Create new**
   when the client is really not in the accounting system yet, or **Skip** to keep the client (and its invoices and
   payments) out of the accounting system entirely.
3. Decide the rule for clients with no decision yet (Setup tab):
   - **Create unless a match exists** (default): an exact match (same tax ID or name, not shared) is linked by
     itself; a likely match waits for you; anything else is created.
   - **Wait for a link**: nothing is sent for a client until you decide.

Links are kept. **Unlink** sends later records through the rule again; records already sent stay where they are.

## 9. Sync

When the checklist says **Ready to sync**, QuickBooks Online and Xero sync every two minutes (with automatic sync on)
or on **Sync now**; QuickBooks Desktop syncs on each Web Connector run.

## Day to day

The Records tab lists what was sent and what did not go:

- **Waiting** (amber): the record needs a mapping, or its client or vendor needs a link. The message names what is
  missing and **Fix it** opens the right tab. It is sent on the next pass after the mapping is saved, the link is
  made, or the lists are refreshed; there is no retry timer.
- **Failed** (red): the accounting system refused it, for example a duplicate invoice number or a closed period. It
  is retried after 1 minute, 5 minutes, 30 minutes, 2 hours, and 12 hours, then waits for **Retry all**.
- A total the accounting system computed differently (usually a tax mapping) is kept as a warning on the record.

Every mapping change, link, and sync is in the audit log.

## Changing to another company

Customers, accounts, and items have other IDs in every company, so links and mappings made for one company point to the
wrong records in another. When you connect another QuickBooks Online company or Xero organization, or the Web Connector
runs with another QuickBooks Desktop company file open, nothing is sent to it. **Administration > Accounting** shows both
companies and asks:

- **Start with new links** connects the new company. The links, mappings, and the list of what was sent to the earlier
  company are removed from IT-Kajigger (nothing changes in the accounting system); clients and vendors you skipped stay
  skipped. Then go through steps 3 to 8 again. Take care with the **first date to send**: everything from that date on is
  sent to the new company, so pick the day after the last invoice that is already in its books.
- **Cancel** does not connect the new company. The connection you have goes on. With QuickBooks Desktop, open the
  earlier company file again.
- **It is the same company, keep the links** is offered for QuickBooks Desktop, where the file can have been moved or
  renamed, and when the earlier company was disconnected before IT-Kajigger remembered it.

QuickBooks Desktop gives no ID for a company, only the path of its file, so the page shows both full paths. The same file
opened by another path (a mapped drive, a share, or from another PC) also asks: keep the links then. A copy of the file is
another company: open the original again.

Connecting the same company again, for example after its authorization ran out, keeps everything and asks nothing.

## Limits

- Refunds after a payment was sent, and disputes, are not sent; record them in the accounting system.
- Payments recorded in the accounting system do not come back to IT-Kajigger.
- Classes, locations, Xero tracking categories, and multiple currencies are not mapped.
- QuickBooks Desktop does not receive changes to invoices or purchases already sent (voids are sent).
- A manual Stripe payout cannot be broken down by payment, so it moves its amount out of the card clearing account
  with no fees.
- The QuickBooks Online, Xero, Stripe, and QuickBooks Desktop requests are built from the vendors' documentation and
  tested against simulated services; they have not been run against real companies yet.
