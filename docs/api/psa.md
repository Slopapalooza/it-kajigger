# PSA API reference

Service desk and documentation endpoints. Source: `server/internal/psa`.

## Conventions

- Base path `/api/v1`. All endpoints need a signed-in technician (session cookie or `Authorization: Bearer kjk_...`).
- Every non-GET request from a browser session must send `X-Requested-With: kajigger`.
- JSON bodies and responses, `snake_case` keys. The only non-JSON endpoints are `POST /files` (multipart) and
  `GET /files/{id}/download` (file content), and `GET /client-exports/{id}/download` (a ZIP file).
- Errors: `{ "error": "message", "code": "..." }` (`code` is optional).

| Status | Meaning |
| --- | --- |
| 400 | Validation failed; `error` says which field and why |
| 401 | Not signed in |
| 403 | Missing CSRF header, read-only role on a write, or admin/author-only action |
| 404 | Record (or sub-record) does not exist |
| 409 | State conflict: closed ticket, archived secret, duplicate, record still referenced |
| 408 | A request without a sign-in took longer than 10 seconds to arrive |
| 413 | Upload larger than 50 MiB, or a request without a sign-in larger than 64 KiB |
| 502 | `POST /certificates/fetch` could not reach the host |

- Lists return `{ "items": [...], "total": n }` and accept `q`, `limit` (default 100, max 1000), `offset`, and
  `sort` (`field` ascending, `-field` descending; an unknown field falls back to the default order).
- Timestamps are RFC 3339 strings. Date-only fields (`domains.expires_at`, `software.expires_at`,
  `software.purchase_date`, `/expirations`) are returned as midnight UTC (`2027-08-13T00:00:00Z`): show the UTC
  date. Send dates as `YYYY-MM-DD` and timestamps as RFC 3339.
- `PATCH` changes only the fields sent. `null` (or `""`) clears a nullable field. Unknown fields are ignored; a
  body with no known field is a 400 (`no fields provided`).
- Roles: `readonly` users can only `GET`. Admin-only actions are marked **admin**.
- Every create, update, archive, restore, delete, and secret view is written to the audit log (`GET /audit`).
- `client_id` can be set only when a record is created.

### Archiving (records that have `archived_at`)

Applies to contacts, vendors, documents, credentials, domains, certificates, software.

| Request | Effect |
| --- | --- |
| `DELETE /x/{id}` | Archive. Returns `{ "ok": true, "action": "archive" }` |
| `DELETE /x/{id}?permanent=1` | Delete for good. Returns `{ "ok": true, "action": "delete" }` |
| `POST /x/{id}/restore` | Un-archive. Returns the record |
| `GET /x?archived=1` / `?archived=all` | Only archived / both. Default: active only |
| `GET /x/{id}` | Returns archived records too; check `archived_at` |

### Generated resources

Contacts, vendors, folders, domains, certificates, and software share one set of endpoints:
`GET /x`, `POST /x` (201), `GET /x/{id}`, `PATCH /x/{id}`, `DELETE /x/{id}`, and `POST /x/{id}/restore` where
archiving applies. They sort by `id`, `created_at`, `updated_at`, or any writable field. Create and update return the
full record.

---

## Contacts `/contacts`

Generated resource, archivable. Default sort `name`.

| Field | Type | Notes |
| --- | --- | --- |
| `client_id` | int | **Required** on create |
| `name` | string | **Required** |
| `title`, `department`, `phone`, `extension`, `mobile`, `notes` | string | |
| `email` | string | Must be a valid address |
| `is_primary`, `is_billing`, `is_technical`, `is_important` | bool | |
| `netbox_site_id` | int | |
| `portal_access`, `portal_role` | bool, `user` \| `manager` | Client portal sign-in. Turning access on or changing the role needs `clients.edit` (see Client portal) |
| `custom_fields` | object | `{key: value}` of contact custom fields (see Custom fields in rmm.md). On create, every required field needs a value; on update, keys left out are unchanged, `null` or `""` clears one (not a required one). A bad value is a 400 and nothing is saved. A body with only `custom_fields` is a valid update |

Read-only: `id`, `client_name`, `archived_at`, `created_at`, `updated_at`. Responses include `custom_fields` with the
values technicians can see (no secrets, no empty fields).

- Filters: `client_id`, `netbox_site_id`, `q` (name, email, phone, mobile, title, department), `archived`.
- Saving a contact with `is_primary: true` clears `is_primary` on every other contact of that client.
- A technician limited to some clients cannot give a contact an email address that belongs to an active contact of
  another client (409): new email and portal sign-in find contacts by address. Technicians with every client can.
- Custom field values with their definitions: `GET|PUT /contacts/{id}/custom-fields`, `POST /contacts/{id}/custom-fields/{key}/reveal`
  (same shapes as for devices; "Edit documentation" to change, "Reveal secrets" to reveal).

## Vendors `/vendors`

Generated resource, archivable. Default sort `name`. `client_id` null = MSP-wide vendor.

Fields: `name` (**required**), `description`, `contact_name`, `phone`, `email`, `website`, `account_number`, `hours`,
`sla`, `code`, `notes`, `client_id` (optional, create only). Read-only: `id`, `client_name`, `archived_at`,
`created_at`, `updated_at`.

- Filters: `client_id` (that client's vendors), `client_id` + `include_global=1` (plus MSP-wide vendors),
  `global=1` (MSP-wide only: the MSP's own vendors, under Administration > Vendors), `client_only=1` (vendors that
  belong to a client: Documentation > Customer vendors), `q` (name, description, contact_name, email, account_number,
  code), `archived`.

## Folders `/folders`

Generated resource. **Not archivable:** `DELETE` removes the folder and its subfolders; documents and files in them
stay and lose their `folder_id`. No `updated_at`. Default sort `name`.

| Field | Type | Notes |
| --- | --- | --- |
| `name` | string | **Required** |
| `kind` | `document` \| `file` | Default `document`. Cannot be changed later |
| `parent_id` | int \| null | Must be a folder of the same kind and client; a folder cannot move under itself |
| `client_id` | int \| null | Create only. null = global knowledge base folder |

Read-only: `id`, `client_name`, `created_at`, `folder_count` (direct subfolders), `item_count` (documents or files
directly inside, archived documents excluded).

- Filters: `client_id` (+ `include_global=1`), `global=1`, `kind`, `parent_id` (`0` = top level), `q` (name).

---

## Tickets `/tickets`

Enums: `status` = `new` `open` `on_hold` `resolved` `closed`; `priority` = `low` `medium` `high` `critical`;
`source` = `technician` `portal` `email` `agent` `alert` `api`; reply `kind` = `public` `internal` `system`.

### Ticket object

| Field | Type | Notes |
| --- | --- | --- |
| `id`, `number` | int | `number` is the human-facing ticket number (starts at 1001) |
| `subject`, `details` | string | `details` is Markdown, `""` when empty |
| `status`, `priority`, `source` | enum | |
| `category`, `requester_name`, `requester_email` | string \| null | |
| `client_id`, `contact_id`, `device_id`, `assigned_to`, `created_by`, `alert_id` | int \| null | |
| `billable` | bool | |
| `due_at`, `first_response_at`, `resolved_at`, `closed_at` | timestamp \| null | |
| `created_at`, `updated_at` | timestamp | |
| `client_name`, `contact_name`, `assigned_name`, `created_by_name`, `device_name` | string \| null | |
| `reply_count` | int | Public and internal replies (system notes not counted) |
| `minutes_total` | int | Sum of `minutes_worked` |
| `minutes_unbilled` | int | Minutes not yet on an invoice (see billing.md) |
| `last_reply_at` | timestamp \| null | Latest public or internal reply |
| `custom_fields` | object | `{key: value}` of the ticket's custom field values technicians can see (no secrets, no empty fields) |

**Ticket detail** = ticket object plus:

- `replies`: `[{ id, ticket_id, kind, author_user_id, author_contact_id, author_name, body, minutes_worked, invoice_id, created_at }]`, oldest first.
  `invoice_id` is the invoice that billed the reply's time; while set, `minutes_worked` cannot change and the reply cannot be deleted (409).
- `attachments`: file objects (see Files) with `entity_type = "ticket"` and this ticket's id.
- `watchers`: `["email", ...]`.

**Every ticket write below returns the ticket detail**, so the UI can replace its copy.

### Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/tickets` | List of ticket objects (no replies). Default sort `-created_at` |
| GET | `/tickets/summary` | Counts, see below. Optional `client_id` |
| GET | `/tickets/{id}` | Ticket detail |
| POST | `/tickets` | Create. 201 |
| PATCH | `/tickets/{id}` | Update |
| DELETE | `/tickets/{id}` | **admin.** Deletes the ticket, its replies, watchers, and attachments. `{ ok, action: "delete" }` |
| POST | `/tickets/{id}/replies` | Add a reply. 201 |
| PATCH | `/tickets/{id}/replies/{replyId}` | Edit a reply (author or admin) |
| DELETE | `/tickets/{id}/replies/{replyId}` | Delete a reply (author or admin) |
| POST | `/tickets/{id}/merge` | Merge this ticket into another. Returns the **target** ticket detail |
| POST | `/tickets/{id}/watchers` | Add a watcher. 201 |
| DELETE | `/tickets/{id}/watchers/{email}` | Remove a watcher (URL-encode the email). 404 if not watching |
| GET, PUT | `/tickets/{id}/custom-fields` | Custom field values with their definitions (same shapes as for devices, see rmm.md). `PUT` is 409 on a closed ticket |
| POST | `/tickets/{id}/custom-fields/{key}/reveal` | A secret value ("Reveal secrets", audited) |

### `GET /tickets` query parameters

| Parameter | Notes |
| --- | --- |
| `client_id`, `device_id`, `contact_id` | Exact match |
| `status` | Comma-separated list, e.g. `new,open` |
| `open` | `1` = not resolved and not closed |
| `overdue` | `1` = open with `due_at` in the past (the summary's `overdue` count) |
| `priority` | Comma-separated list |
| `assigned_to` | User id, `me`, or `none` |
| `q` | Subject, ticket number (`1004` or `#1004`, prefix match), requester name/email, contact name |
| `sort` | `number`, `subject`, `status`, `priority`, `category`, `created_at`, `updated_at`, `due_at`, `last_reply_at`, `client_name`, `contact_name`, `assigned_name`, `id` (status and priority sort in workflow/severity order) |
| `limit`, `offset` | |

Invalid values (unknown status, non-numeric id) are a 400.

### `GET /tickets/summary`

```json
{ "by_status": { "new": 2, "open": 1, "on_hold": 0, "resolved": 0, "closed": 0 },
  "open": 3, "mine_open": 1, "unassigned_open": 2, "overdue": 1 }
```

`open` = not resolved/closed. `overdue` = open with `due_at` in the past. `mine_open` = open and assigned to the caller.

### `POST /tickets` and `PATCH /tickets/{id}` body

| Field | Notes |
| --- | --- |
| `subject` | **Required** on create; cannot be emptied |
| `details` | Markdown |
| `status` | Create default: `new`, or `open` when `assigned_to` is set |
| `priority` | Default `medium` |
| `category`, `requester_name`, `requester_email` | |
| `client_id`, `contact_id`, `device_id` | The contact and device must belong to the client. With no client, the ticket takes the client of the contact/device sent. On update, changing the client drops a contact/device (not sent in the same request) that belongs to another client |
| `assigned_to` | Id of an active user, or null |
| `billable` | bool |
| `due_at` | Timestamp or date |
| `source` | Create only. Default `technician` (`api` for API-key callers) |
| `custom_fields` | `{key: value}`. On create, every required ticket field needs a value (400 `<Label> is required`). On update, keys left out are unchanged and `null`/`""` clears a value (not a required one). Only fields technicians can edit. A body with only `custom_fields` is a valid update. Tickets created by email, the portal, and alerts skip the required check |

Rules:

- Status changes maintain the timestamps: `resolved` sets `resolved_at`; `closed` sets `closed_at` (and `resolved_at`
  if empty); any other status clears both.
- A **closed** ticket is read-only: `PATCH`, replies, reply edits, watchers, merges, and attachment uploads return
  409 until it is reopened. Reopening = `PATCH` with a `status` other than `closed`, **admin** only (403
  otherwise); the same request may change other fields.
- A **resolved** ticket can be reopened by any technician.
- Each status, priority, or assignment change adds a `system` reply: `Status changed from New to Open by Dana`,
  `Priority changed from High to Critical by Dana`, `Assigned to Sam by Dana`,
  `Assignment changed from Sam to Alex by Dana`, `Unassigned from Sam by Dana`.

### Replies

`POST /tickets/{id}/replies`

| Field | Notes |
| --- | --- |
| `body` | **Required** |
| `kind` | `public` (default) or `internal` |
| `minutes_worked` | 0 to 10080, default 0 |
| `status` | Optional new ticket status (for "reply and resolve") |

- The first `public` reply sets `first_response_at`.
- A reply to a `new` ticket moves it to `open` unless `status` is sent. Status changes add a system reply.

`PATCH /tickets/{id}/replies/{replyId}`: `body`, `kind`, `minutes_worked`. Only the author or an admin (403);
`system` replies cannot be edited or deleted (400).

### Merge

`POST /tickets/{id}/merge` with `{ "into_ticket_id": 123 }`.

- Both tickets must have the same client (400) and neither may be closed (409).
- All replies, attachments, and watchers move to the target. An internal note is added to both tickets (the
  target's note includes the source ticket's details). The source is closed.

### Watchers

`POST /tickets/{id}/watchers` with `{ "email": "boss@example.com" }`. Emails are stored lowercase; adding an existing
watcher is a no-op.

---

## Documents `/documents`

Markdown documents. `client_id` null = global knowledge base article. Archivable.

### Document object

`id`, `client_id`, `folder_id`, `title`, `is_template`, `created_by`, `updated_by`, `archived_at`, `created_at`,
`updated_at`, `client_name`, `folder_name`, `created_by_name`, `updated_by_name`, `version_count`, plus:

- in **lists**: `excerpt` (first 200 characters, whitespace collapsed). Lists never include `content`.
- in **single-record responses**: `content` (full Markdown).

### Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/documents` | List. Default sort `title` |
| POST | `/documents` | Create. 201 |
| GET | `/documents/{id}` | With `content` |
| PATCH | `/documents/{id}` | Update |
| DELETE | `/documents/{id}` | Archive (`?permanent=1` deletes, versions included) |
| POST | `/documents/{id}/restore` | Un-archive |
| GET | `/documents/{id}/versions` | `{ items, total }`, newest first: `{ id, document_id, title, size, created_by, created_by_name, created_at }` |
| GET | `/documents/{id}/versions/{versionId}` | Same plus `content` |
| POST | `/documents/{id}/versions/{versionId}/restore` | Make that version current. Returns the document |

Body (`POST`, `PATCH`): `title` (**required** on create), `content`, `folder_id` (a `document` folder of the same
client, or a global folder for a global document), `is_template` (bool), `client_id` (create only).

List filters: `client_id` (+ `include_global=1`), `global=1`, `folder_id` (id, or `none` for documents without a
folder), `is_template` (`1` / `0`), `q` (title and content), `archived`. Sort: `title`, `created_at`, `updated_at`,
`client_name`, `folder_name`, `id`.

Versions:

- An update that changes `title` or `content` first saves the previous title/content as a version. Updates that
  change neither create no version.
- A version's `created_by` / `created_at` are the author and time of the revision it preserves.
- Restoring a version saves the current revision as a new version first, so nothing is lost.

---

## Files `/files`

Each file follows the permission of what it belongs to: ticket attachments need `tickets.view` (`tickets.edit` to
upload, change, or delete), purchase receipts `billing.view` (`billing.edit`), and every other file `docs.view`
(`docs.edit`). Lists leave out the files the technician may not see; anything else answers 403.

### File object

`id`, `client_id`, `folder_id`, `entity_type`, `entity_id`, `name`, `mime`, `size` (bytes), `sha256`, `description`,
`uploaded_by`, `internal`, `created_at`, `client_name`, `folder_name`, `uploaded_by_name`.

`internal` (ticket attachments only): only technicians see the file; the client portal neither lists nor serves it.
Files a technician attaches with an internal note, and files that come with an email stored as an internal note, are
internal. Files from the portal, from client email, and from the tray app are not. Files stored before 0.1.24 had no
visibility and were all shown in the portal: the upgrade marks a technician's upload internal unless that technician's
next reply on the ticket, within 10 minutes, was public, and marks the files of a technician's email internal.

### Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/files` | List. Default sort `-created_at` |
| POST | `/files` | Upload, `multipart/form-data`. 201 with the file object |
| GET | `/files/{id}` | File object |
| GET | `/files/{id}/download` | File content. `?download=1` forces a download |
| PATCH | `/files/{id}` | `name`, `description`, `folder_id`, `internal` (ticket attachments only) |
| DELETE | `/files/{id}` | Permanent. `{ ok, action: "delete" }` |

### Upload

Multipart parts: `file` (**required**, exactly one, 50 MiB max, not empty) and the text fields below.

| Field | Notes |
| --- | --- |
| `client_id` | Optional. Filled in from the folder or ticket when omitted |
| `folder_id` | A `file` folder of the same client |
| `entity_type` + `entity_id` | Sent together. Lowercase identifier (`ticket`, `document`, `device`, ...). For `ticket` the ticket must exist and not be closed; such files appear in the ticket's `attachments` |
| `description` | |
| `internal` | `true` or `false` (default). Only for `entity_type` `ticket`: an internal attachment is not shown in the client portal |

- The stored `name` is the uploaded file name without any path. `mime` is detected from the content, not taken
  from the browser.
- Identical content is stored once; each upload still gets its own file record.

### List filters

`client_id`, `folder_id` (id or `none`), `entity_type` (a type, or `none` for files not attached to anything) with
optional `entity_id`, `q` (name, description). Sort: `name`, `size`, `mime`, `created_at`, `client_name`,
`uploaded_by_name`, `id`.

### Download

- `Content-Disposition: inline` only when the stored bytes are PNG, JPEG, GIF, WebP, PDF, or plain text **and** the
  name does not end in an active-content extension (`.html`, `.htm`, `.svg`, `.xml`, `.js`, ...). Safe to use in
  `<img>` / a new tab for those types. The server sends `X-Frame-Options: DENY`, so do not frame the URL; to preview a PDF in the page, fetch it and use a blob URL.
- Everything else (HTML and SVG always) is sent as `attachment` with `application/octet-stream`.
- Always sends `X-Content-Type-Options: nosniff`. Supports `Range` requests.

---

## Credentials `/credentials`

Secrets (`username`, `password`, `otp_secret`, `notes`) are encrypted at rest and are **never** returned by list,
get, create, or update. Archivable.

### Credential object

`id`, `client_id`, `name`, `description`, `uri`, `contact_id`, `vendor_id`, `device_id`, `netbox_object_type`,
`netbox_object_id`, `important`, `password_changed_at`, `archived_at`, `created_at`, `updated_at`,
`has_username`, `has_password`, `has_otp_secret`, `has_notes`, `client_name`, `contact_name`, `vendor_name`,
`device_name`.

### Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/credentials` | List. Default sort `name` |
| POST | `/credentials` | Create. 201 |
| GET | `/credentials/{id}` | |
| PATCH | `/credentials/{id}` | Update |
| DELETE | `/credentials/{id}` | Archive (`?permanent=1` deletes) |
| POST | `/credentials/{id}/restore` | Un-archive |
| POST | `/credentials/{id}/reveal` | `{ id, name, username, password, otp_secret, notes }` (empty string when not set). Audited as `view_secret` |
| GET | `/credentials/{id}/otp` | `{ code, seconds_remaining }`. Audited as `view_secret`. 400 when no OTP secret is stored; 403 for read-only users |

`reveal` and `otp` return 409 for an archived credential (restore it first).

### Body (`POST`, `PATCH`)

| Field | Notes |
| --- | --- |
| `client_id` | **Required**, create only |
| `name` | **Required** |
| `description`, `uri` | |
| `username`, `password`, `notes` | Plaintext in, sealed on the server. On `PATCH`: omit to keep, `""` or null to clear |
| `otp_secret` | Base32 secret (spaces/dashes allowed) or an `otpauth://` URI. Codes are 6 digits, 30 s, SHA-1 |
| `contact_id`, `device_id` | Must belong to the same client |
| `vendor_id` | Vendor of the same client or an MSP-wide vendor |
| `netbox_object_type` + `netbox_object_id` | Sent together, e.g. `dcim.device` + `42`; both null to clear |
| `important` | bool |

`password_changed_at` is set when a password is first stored or changed to a different value, and cleared with it.

### List filters

`client_id`, `device_id`, `contact_id`, `vendor_id`, `netbox_object_type` + `netbox_object_id` (both required),
`important` (`1` / `0`), `q` (name, description, uri), `archived`. Sort: `name`, `created_at`, `updated_at`,
`password_changed_at`, `client_name`, `important`, `id`.

### Import

Imports a password manager's or web browser's export into one client's credentials, in two requests with the same
file: a preview, then the import of the rows the technician kept. Both are `multipart/form-data` and need
`credentials.edit` and access to the client.

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/credentials/import/preview` | Parts: `file`, `client_id`, optional `format`. Answers the preview below |
| POST | `/credentials/import` | Parts: `file`, `client_id`, `format` (the preview's), `fingerprint` (the preview's), `rows`, optional `duplicates` |

- `file`: one export, 20 MiB at most, at most 5,000 records. It is parsed in memory and never written to disk, stored,
  or logged.
- `format`: omit (or `auto`) to detect it from the content. One of `bitwarden_json`, `bitwarden_csv`, `1password_1pux`,
  `1password_csv`, `lastpass_csv`, `keepass_xml` (KeePass 2.x and 1.x XML, KeePassXC XML), `keepassxc_csv`,
  `keepass_csv`, `dashlane_csv` (a CSV or Dashlane's ZIP of CSVs), `keeper_csv`, `keeper_json`, `nordpass_csv`,
  `protonpass_json` (the JSON or Proton Pass's ZIP), `protonpass_csv`, `roboform_csv`, `zohovault_csv`, `enpass_json`,
  `chrome_csv` (Chrome, Edge, and other Chromium browsers), `firefox_csv`, `safari_csv` (Safari and Apple Passwords),
  `generic_csv` (columns matched by common names). Keeper's CSV has no header row, so it is never detected: send
  `keeper_csv`. A ZIP is always recognized by its contents.
- Encrypted exports (Bitwarden encrypted JSON, Proton Pass PGP, a KeePass `.kdbx`) are refused with a 400 that says
  what to export instead.
- `rows`: a JSON array of preview `index` values to import (`[0, 2, 5]`).
- `duplicates`: `skip` (default) leaves out selected rows that are likely duplicates; `import` imports them as new
  credentials.

**Preview answer:** `{ format, format_label, items, total, duplicates, ignored, warnings, fingerprint }`. `ignored`
counts empty records and folder records left out; `warnings` are about the file as a whole. Each item:

| Field | Notes |
| --- | --- |
| `index` | The row number to send in `rows` |
| `kind` | `login`, `note`, `payment` (cards, bank accounts), `identity` (identities, personal documents), or `other` (SSH keys, Wi-Fi, servers, ...) |
| `name`, `username`, `uri`, `folder` | As they will be stored. A record without a name is named after its URL's host, then its username |
| `has_password`, `has_otp_secret`, `has_notes` | Whether the record has one. The values themselves are never in the answer |
| `fields` | Custom fields that go into the notes |
| `suggested`, `reason` | `false` with a reason for payment details, personal information, and records in a trash, recycle bin, or archive |
| `warnings` | What could not be imported as it was (a passkey, an attachment, a one-time code IT-Kajigger cannot generate) |
| `duplicate` | `{ id, name }` of an active credential of the client with the same username (compared without case, both may be empty) and the same name or the same URL host; else null. Usernames are sealed, so they are compared only for technicians with `credentials.reveal`; for others the same name or host is enough |

**Import answer:** `{ imported, skipped_duplicates, not_selected }`. 409 when `fingerprint` does not match the file
(a different or changed file): preview again. The rows are written in one transaction, and one audit entry (action
`import`, entity type `credential`) records the format and the counts, never names or secrets.

**How records map:** the first URL is `uri`; other URLs and every custom field are listed in the encrypted `notes`
after the record's own notes ("Other URLs:", "Fields:"). The folder, group, vault, or collection path becomes the
`description`, with `/` between levels. A TOTP secret becomes `otp_secret` when it is 6 digits, 30 seconds, and SHA-1;
any other one-time code (8 digits, HOTP, Steam) is kept in the notes with a warning. `password_changed_at` is the
export's password date where it has one (Bitwarden JSON, Firefox) and the import time otherwise.

---

## Client exports `/client-exports`

One encrypted ZIP with a client's passwords (a KeePass vault), documentation, and files, for its hand-off to another
provider ([client-export.md](../client-export.md)). Every route needs `clients.export` and access to the client, and
answers 404 `msp_only` in single company mode.

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/client-exports?client_id=` | List, newest first; `limit` (default 50, max 200) and `offset` |
| GET | `/client-exports/preview?client_id=` | What an export would hold: counts per kind, `file_bytes`, and `infrastructure` (whether the client has a NetBox tenant) |
| POST | `/client-exports` | `{client_id, days?, include_notes?, password}` -> 201 with the export. `days` is 1 to 30 (default 7) and counts from when the file is ready. 403 `password_required` or `reauth_required`; 429 after too many wrong passwords; 409 while another export of the client is being made; 507 `insufficient_storage` |
| GET | `/client-exports/{id}` | One export |
| POST | `/client-exports/{id}/reveal` | `{zip_key, vault_key}`. Audited |
| GET | `/client-exports/{id}/download` | The whole file; ranges are ignored. 403 when a page of another site asks; 404 `file_missing` when the file is not on the server. Audited |
| DELETE | `/client-exports/{id}` | Deletes the file and keys now, or stops an export that is being made. Answers the export |

`reveal` and `download` answer 409 while the export is being made, and 410 `export_gone` once it expired or was
deleted. API keys get 403 for them, for `POST`, and for `DELETE`.

| Field | Type | Notes |
| --- | --- | --- |
| `status` | enum | `queued`, `building`, `ready`, `failed`, `expired`, `deleted` |
| `client_id`, `client_name` | int \| null, string | The name stays when the client is gone |
| `days`, `include_notes` | int, bool | As asked |
| `created_by_name`, `created_at`, `ready_at`, `expires_at` | | |
| `ended_at`, `ended_by_name` | | When it expired, failed, or was deleted. `ended_by_name` is null when the server did it |
| `error` | string \| null | Why it failed |
| `warnings` | string[] | What could not be included |
| `contents` | object | Counts per kind: `credentials`, `recovery_keys`, `admin_passwords`, `license_keys`, `wifi_keys`, `secret_fields`, `articles`, `files`, `contacts`, `vendors`, `domains`, `certificates`, `licenses`, `devices`, `infrastructure` |
| `size`, `downloads`, `last_download_at` | | Bytes, and how often it was downloaded |
| `file_missing` | bool | Of a `ready` export: its file is not on the server. The keys still open a copy that was downloaded |

---

## Domains `/domains`

Generated resource (custom list), archivable. Default sort `name`.

| Field | Type | Notes |
| --- | --- | --- |
| `client_id` | int | **Required** on create |
| `name` | string | **Required**. Normalized to a bare lowercase domain (`https://Example.com/x` becomes `example.com`) |
| `description`, `notes` | string | |
| `registrar_id`, `dns_host_id`, `web_host_id`, `mail_host_id` | int \| null | Vendors of the same client or MSP-wide |
| `expires_at` | date | Editable; overwritten by a successful refresh |

Read-only: `id`, `ip`, `name_servers`, `mail_servers`, `txt_records` (newline-separated lists; MX lines are
`<preference> <host>`), `whois_raw` (RDAP JSON as text, at most 64 KiB, **single-record responses only**),
`last_checked_at`, `client_name`, `registrar_name`, `dns_host_name`, `web_host_name`, `mail_host_name`,
`archived_at`, `created_at`, `updated_at`.

- Filters: `client_id`, `registrar_id`, `q` (name, description, notes), `archived`. Sort: `name`, `expires_at`,
  `last_checked_at`, `created_at`, `updated_at`, `client_name`, `registrar_name`, `id`.

### `POST /domains/{id}/refresh`

Looks up A, NS, MX, and TXT records (10 s timeout) and the registration expiry through RDAP, then returns the
domain plus `lookup_errors: ["MX: ...", "registration: ..."]` (empty when everything worked). Always 200 for an
existing domain: a failed lookup keeps the value already stored. `last_checked_at` is always updated. Host names
such as `www.example.org` use the registration of their parent domain.

## Certificates `/certificates`

Generated resource, archivable. Default sort `name`.

| Field | Type | Notes |
| --- | --- | --- |
| `client_id` | int | **Required** on create |
| `name` | string | **Required** |
| `domain` | string | Host name or IP to check (scheme and path are stripped) |
| `port` | int | 1 to 65535, default 443 |
| `description`, `notes` | string | |
| `domain_id` | int \| null | A domain record of the same client |
| `subject`, `issued_by`, `public_key` | string | Editable; overwritten by a successful refresh. `public_key` is the leaf certificate in PEM |
| `expires_at` | timestamp | Same |

Read-only: `id`, `last_checked_at`, `last_error`, `client_name`, `domain_name`, `archived_at`, `created_at`,
`updated_at`.

- Filters: `client_id`, `domain_id`, `q` (name, domain, description, subject, issued_by), `archived`.

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/certificates/fetch` | Preview, nothing saved. Body `{ domain, port? }`. Returns `{ domain, port, subject, issued_by, issued_at, expires_at, dns_names, public_key }`. 502 with a fixed reason when no certificate can be read (the name does not resolve; the address is refused; the connection failed or timed out, or the service does not use TLS). The server resolves the name and connects only to an address it checked: never to loopback, link-local (cloud metadata included), multicast, or unspecified addresses, and to private and shared ranges (10/8, 172.16/12, 192.168/16, 100.64/10, 198.18/15, fc00::/7) only when the `certificates` setting has `internal_hosts: true` |
| POST | `/certificates/{id}/refresh` | Re-reads the certificate from `domain:port` (same address rules as `fetch`; the hourly check too) and returns the record. On failure the record keeps its details and `last_error` is set to the fixed reason (still 200). 400 when the record has no `domain` |

Certificates are read without validation, so expired and self-signed certificates work. To add a certificate,
call `fetch`, then `POST /certificates` with the returned `subject`, `issued_by`, `expires_at`, `public_key`.

## Software `/software`

Generated resource, archivable. Default sort `name`. The license key is encrypted and never returned by the
generated endpoints.

| Field | Type | Notes |
| --- | --- | --- |
| `client_id` | int | **Required** on create |
| `name` | string | **Required** |
| `version`, `description`, `type`, `license_type`, `notes` | string | |
| `key` | string | Write-only license key. On `PATCH`: omit to keep, `""` or null to clear. Send it in its own `PATCH`: it is saved even if another field in the same request fails validation |
| `seats` | int \| null | Not negative. Not enforced against assignments |
| `purchase_date`, `expires_at` | date | |
| `vendor_id` | int \| null | Vendor of the same client or MSP-wide |

Read-only: `id`, `has_key`, `seats_used` (number of assignments), `client_name`, `vendor_name`, `archived_at`,
`created_at`, `updated_at`.

- Filters: `client_id`, `vendor_id`, `type`, `license_type`, `q` (name, version, description, type, license_type),
  `archived`.

| Method | Path | Notes |
| --- | --- | --- |
| POST | `/software/{id}/reveal` | `{ id, name, key }`. Audited as `view_secret`. 409 when archived |
| GET | `/software/{id}/assignments` | `{ items, total }`: `{ id, software_id, contact_id, device_id, created_at, contact_name, contact_email, device_name }` |
| POST | `/software/{id}/assignments` | Body: exactly one of `contact_id` or `device_id` (same client). 201 with the assignment; 409 when already assigned |
| DELETE | `/software/{id}/assignments/{assignmentId}` | `{ ok, action: "delete" }` |

---

## Expirations `GET /expirations`

Domains, certificates, and software that are expired or expire within the window, soonest first. Archived records
and records of archived clients are excluded.

| Parameter | Notes |
| --- | --- |
| `days` | Window in days, default 45 (0 to 3650). Expired items are always included |
| `client_id` | Optional |

```json
{ "items": [ { "kind": "software", "id": 2, "name": "Antivirus", "client_id": 1, "client_name": "Bluewater Logistics",
               "expires_at": "2026-11-24T00:00:00Z", "days_left": -3, "expired": true } ],
  "total": 1 }
```

`kind` is `domain`, `certificate`, or `software`. `days_left` is negative once expired.

---

## Background jobs

One worker runs a minute after startup and then hourly:

- Refreshes certificates not checked for 20 hours and domains not checked for 7 days (25 of each per pass).
- Closes tickets that have been `resolved` with no update for `autoclose_hours` (the `tickets` setting,
  `GET/PUT /settings/tickets`; default 72, `0` turns it off) and adds a system reply saying so.

## For other server modules

`psa.CreateTicket`, `psa.AddSystemReply`, and `psa.SaveFile` (see `server/internal/psa/api.go`) create tickets,
system notes, and stored files without an HTTP request. Tickets created this way start as `new`; with no
`ContactID`, a contact of the client whose email equals `RequesterEmail` is linked automatically.

## Ticket email

Outgoing ticket email is queued in `email_outbox` and sent by the worker every 15 seconds (retries after 1, 5, 15,
60, and 240 minutes; failed after six attempts or at once when no SMTP server is set up). Every message has the
ticket number in the subject (`[#1004]`), `References: <kj-ticket-<id>@<host>>`, `In-Reply-To` the client's
latest message, `Auto-Submitted: auto-generated`, and the ticket's mailbox (or the first mailbox) as `Reply-To`.
Messages to clients start with the line `##- Reply above this line -##`. A mailbox of kind `graph` with
`send_via_graph` sends the email about its tickets from that mailbox through Microsoft Graph; everything else uses
the SMTP server (`/settings-mail`).

What is sent (each can be turned off in the settings):

| kind | when | to |
|---|---|---|
| `requester_created` | a ticket is created with a requester (any source but alerts) | the requester |
| `requester_reply` | a technician adds a public reply in the UI or the API | the requester; watchers copied |
| `requester_resolved` | a ticket becomes resolved (folded into the reply when a reply resolves it) | the requester |
| `tech_assigned` | someone assigns a ticket to another technician | the assignee |
| `tech_client_reply` | the client replies by email | the assignee, else `new_ticket_to` |
| `tech_new_ticket` | a ticket arrives by email, the portal, or the tray | `new_ticket_to` |

Incoming: each enabled mailbox is read every minute (25 messages a pass). A message answers a ticket when its
`In-Reply-To`/`References` name a message sent or received for the ticket (or `kj-ticket-<id>@`), or its subject
has `[#<number>]`. It becomes a public reply (`via: "email"`, quoted text removed) when the sender is a contact of
the ticket's client, the requester, or a watcher; a resolved or on-hold ticket goes back to open. Mail from a
technician's address becomes an internal note instead: a From header proves nothing, so it is never sent on to the
client, does not count as the first response, and adds no watchers. A From address recovered from a malformed
header identifies nobody, and so does a message whose sender the receiving mailbox found forged (its
`Authentication-Results` header says `dmarc=fail`, or `spf=fail`/`softfail` without an aligned DKIM pass): it becomes a
new ticket headed by a "Sender could not be verified" warning, with no contact or client matched (the mailbox's
`default_client_id` still applies), no watchers, and no acknowledgement. Mailboxes that record no verdict work as
before.
Otherwise, and for closed tickets, it becomes a new ticket that mentions the old one. New tickets take the client
of the contact with the sender's address (none when the address is a contact of more than one client), else the only client whose contacts share the sender's domain (never a
free mail domain), else the mailbox's `default_client_id`. Attachments are saved on the ticket (internal when the
message became an internal note); with
`add_cc_watchers` everyone on To/Cc (except our addresses) becomes a watcher. Auto-replies, bounces, list mail,
and our own messages are skipped. Every message is logged in `email_inbound`, which also prevents processing one
twice; a message that becomes a ticket or reply is logged in the same transaction, so a failure cannot file it twice. NUL bytes and invalid UTF-8 are removed, at most 50 attachments are kept, and a message that fails three times
is logged as `error` and skipped so it cannot hold up the mailbox. One poll at a time reads a mailbox. Changing a
mailbox's IMAP host, user name, port, or security without entering the password again clears the stored password.

Ticket detail adds `emails: [{id, reply_id, kind, to_addrs, cc_addrs, status (queued|sent|failed), last_error,
attempts, created_at, sent_at}]`, and replies have `via` (`web`, `email`, `portal`, `api`).

Administration (administrators only):

| Method | Path | Notes |
|---|---|---|
| GET / PUT | `/mailboxes/settings` | `{settings: {requester_created, requester_reply, requester_resolved, tech_assigned, tech_client_reply, new_ticket_to[], from_name, signature, add_cc_watchers, create_contacts}, outgoing_configured}`; `smtp_configured` is the same value, kept for older clients |
| GET / POST | `/mailboxes` | Rows: `id, name, kind (imap|graph), address, imap_host, imap_port, imap_security (tls|starttls|none), imap_username, imap_folder, has_imap_password, graph_tenant_id, graph_client_id, graph_auth (secret|certificate), has_graph_secret, graph_certificate, graph_next_certificate, send_via_graph, default_client_id, default_client_name, default_priority, default_category, enabled, last_checked_at, last_error, messages_7d`. A certificate is `{thumbprint, subject, not_before, expires_at, pem}`. POST/PATCH also take `imap_password` and `graph_secret` (write-only) |
| PATCH / DELETE | `/mailboxes/{id}` | DELETE is a 409 while outgoing email is sent through this mailbox (`/settings-mail`) |
| POST | `/mailboxes/{id}/test` | Sign in and open the folder: `{ok, error?, certificate_switched?}`. A waiting new certificate is used for the test and becomes the current one when it works |
| POST | `/mailboxes/{id}/certificate` | Creates a certificate for a Microsoft 365 mailbox: the first is used once `graph_auth` is `certificate`, a later one waits as `graph_next_certificate`. Returns the mailbox row |
| DELETE | `/mailboxes/{id}/certificate/next` | Discards the waiting certificate. Returns the mailbox row |
| POST | `/mailboxes/{id}/check` | Read new mail now: `{ok, processed, error?}` |
| GET | `/mailboxes/log?mailbox_id=` | Incoming messages: `from_addr, subject, outcome (reply|new_ticket|backup|ignored|error; backup: a backup notification a backup monitor took, see rmm.md), note, ticket_id, ticket_number, created_at` |
| GET | `/mailboxes/outbox?status=` | Outgoing messages; `POST /mailboxes/outbox/{id}/retry` sends a failed one again |

Microsoft 365: register an app with the `Mail.ReadWrite` application permission (plus `Mail.Send` to send) and
limit it to the support mailbox with an Exchange application access policy. Exchange Online does not accept
passwords over IMAP, so use the `graph` kind there.

## SLAs

A ticket gets an SLA policy when it is created: its client's (`clients.sla_policy_id`), else the default policy,
else none. Ticket fields: `sla_policy_id, sla_policy_name, response_due_at, resolve_due_at, sla_paused_at,
sla_paused_minutes, sla_response_breached, sla_resolve_breached`. First response is due the policy's target for the
ticket's priority after `created_at`, counted in the calendar's working minutes (24x7 without a calendar);
resolution likewise, plus the working time spent on hold when the policy has `pause_on_hold`. The due times are
recalculated after every change to the ticket (priority, status, policy) and when a policy or calendar is saved.
`PATCH /tickets/{id}` with `sla_policy_id` changes the policy (`null`: no SLA).

The worker checks every minute: an open ticket with no first response past `response_due_at`, or (not paused) past
`resolve_due_at`, is flagged once, gets a system note ("First response target missed ..."), and the assignee (else
the new-ticket list) is emailed, with the policy's `escalate_to` copied (kind `tech_sla_breach`). A flag clears when
the target moves into the future (a lower priority, another policy).

`GET /tickets?sla=breached|due_soon` (due soon: a target within two hours); `sort=resolve_due_at|response_due_at`.
`GET /tickets/summary` adds `sla_breached` (open tickets with a missed target).

| Method | Path | Notes |
|---|---|---|
| GET | `/sla/policies` | `id, name, description, calendar_id, calendar_name, response_{low,medium,high,critical}, resolve_{...}` (business minutes or null), `pause_on_hold, escalate_to[], is_default, clients, open_tickets` |
| POST / PATCH / DELETE | `/sla/policies`, `/sla/policies/{id}` | administrators. `is_default: true` moves the default here |
| GET | `/sla/calendars` | `id, name, timezone (IANA), hours: {"mon": [["08:00","17:00"]], ...}, holidays: ["2026-12-25"], policies` |
| POST / PATCH / DELETE | `/sla/calendars`, `/sla/calendars/{id}` | administrators. A day not in `hours` is closed; no hours at all means 24x7. 409 deleting a calendar a policy uses |

## Time

Time entries are the record of work and what billing reads. A reply with `minutes_worked` owns one entry (created,
changed, and removed with the reply's minutes; `work_type_id` may be sent with the reply); other time is logged
directly, on a ticket, for a client without a ticket, or as internal time with neither. An entry that is on an
invoice cannot change (409). Ticket rows' `minutes_total` and `minutes_unbilled` come from entries; replies add
`invoice_id`, `work_type_id`, and `work_type_name` from theirs. Time follows its ticket's client: technicians limited to
some clients can neither see nor log time on a ticket without a client (403), as on every ticket route, while internal
time stays open to them. The time and tickets reports leave those tickets out for them too.

| Method | Path | Notes |
|---|---|---|
| GET | `/time` | Filters `user_id` (or `me`), `client_id`, `ticket_id`, `work_type_id`, `from`, `to` (timestamps), `unbilled=1`, `q`. Rows: `id, user_id, user_name, ticket_id, ticket_number, ticket_subject, client_id, client_name, reply_id, work_type_id, work_type_name, started_at, minutes, notes, billable` (with the ticket's and work type's flags), `entry_billable, invoice_id, invoice_number`. Adds `minutes` (the total) |
| POST | `/time` | `{ticket_id | client_id, minutes* (1-10080), started_at?, work_type_id? (default work type), notes?, billable?, user_id? (administrators only)}` |
| PATCH / DELETE | `/time/{id}` | The technician who logged it or an administrator; not once invoiced. A reply's entry changes the reply's minutes too |
| GET | `/time/timer` | `{timer: {ticket_id, ticket_number, ticket_subject, client_id, client_name, work_type_id, work_type_name, notes, started_at, seconds} | null}` (the signed-in technician's) |
| POST | `/time/timer/start` | `{ticket_id | client_id, work_type_id?, notes?}`. A running timer is stopped and logged first (`logged_entry_id`) |
| POST | `/time/timer/stop` | `{notes?, work_type_id?, discard?}` -> `{entry}`: the elapsed time, rounded to the minute (at least one), as an entry |
| GET | `/time/timesheet?user_id=&week=YYYY-MM-DD&tz=&client_id=` | The week (Monday to Sunday, in `tz`) of a technician's entries with `day`, optionally for one client. Another technician's needs an administrator |
| GET / POST | `/work-types` | crud: `name*, description, rate` (fixed hourly rate, or null), `rate_multiplier` (times the client's rate when `rate` is null), `billable, is_default`. Writes are for administrators; `DELETE` archives |

## Canned replies

Reusable text for ticket replies and internal notes. A reply is shared (`user_id` null: offered to every technician,
changed by technicians with the `canned_replies.manage` permission) or personal (offered to and changed by its owner
only; another technician's personal reply answers 404). `client_id` limits it to one client's tickets (null: every
client); a shared reply for every client needs a technician with access to every client. The built-in Technician
role gets `canned_replies.manage` (migration 0100). Every write is in the audit log (entity type `canned reply`).

Placeholders `{{key}}` (spaces inside the braces allowed, case-insensitive) are filled when a technician inserts
the reply: `contact.name, contact.first_name, contact.last_name, contact.email` (the ticket's contact, else its
requester), `client.name`, `ticket.number` (`#42`), `ticket.subject, ticket.status, ticket.priority, ticket.category,
ticket.assignee`, `technician.name, technician.first_name, technician.email` (the technician inserting it),
`company.name, company.phone, company.email` (the `company` setting). Saving a body with any other `{{...}}` is a 400.

| Method | Path | Notes |
|---|---|---|
| GET | `/canned-replies` | Shared replies and the technician's own. `q` (name, category, text), `category`, `scope=shared|personal`, `client_id` (with `include_global=1` adds replies for every client), `global=1`, `archived=1|all`, `sort=name|category|use_count|last_used_at|updated_at`. Rows: `id, name, body, category, client_id, client_name, user_id, shared, owner_name, created_by, use_count, last_used_at, archived_at, created_at, updated_at, can_edit` |
| POST / PATCH | `/canned-replies`, `/canned-replies/{id}` | `{name* (max 200), body*, category?, client_id?, shared? (default false: personal)}` |
| DELETE | `/canned-replies/{id}` | Archives; `?permanent=1` deletes. `POST /canned-replies/{id}/restore` restores |
| GET | `/canned-replies/placeholders` | `{items: [{key, label}]}` |
| GET | `/canned-replies/categories` | `{items: ["Billing", ...]}`, the categories of the replies the technician can see |
| POST | `/canned-replies/{id}/render` | `{ticket_id*}` -> `{body, missing: ["ticket.category"]}`: the text with placeholders filled (`missing`: those the ticket has no value for, left blank). Counts a use. 400 for an archived reply or one for another client |

## Projects

A project is a client's body of work made of tickets (`tickets.project_id`), with a manager, dates, and a budget in
hours and money. Its time is the time of its tickets.

| Method | Path | Notes |
|---|---|---|
| GET | `/projects?client_id=&manager_id=&status=&q=` | `status`: `open` (not completed or canceled) or a comma list of `planned, active, on_hold, completed, canceled`. Rows: `id, client_id, client_name, name, description, status, manager_id, manager_name, starts_on, due_on, budget_hours, budget_amount, tickets, tickets_done, minutes, quote_id, quote_number, overdue, completed_at` |
| GET | `/projects/{id}` | Adds `ticket_list` (ticket rows) |
| POST / PATCH / DELETE | `/projects`, `/projects/{id}` | `client_id* (POST), name*, description, status, manager_id, starts_on, due_on, budget_hours, budget_amount`. Deleting keeps the tickets |

Tickets take `project_id` on create and update (the project must belong to the ticket's client) and filter by it.

## Client portal

Contacts with `portal_access` sign in at `/portal` with a one-time link emailed to them (`POST /contacts/{id}/portal-invite`
sends an invitation valid 48 hours; the sign-in page sends links valid 30 minutes) or a password they set in the
portal. Portal access is a grant of its own: `portal-invite`, turning `portal_access` on, changing `portal_role`, and
changing the `email` or `is_billing` of a contact who has portal access need `clients.edit` (403 otherwise; values
sent unchanged are accepted, and turning access off needs only `docs.edit`). Grants are audited as `portal_grant` with
the role and the address. When a contact's email changes, its portal sessions, unused sign-in links, and portal
password end. Portal sessions use their own cookie (`kj_portal`, 7 days) and never reach the technician API. Contacts with
`portal_role: "user"` see the tickets they asked for; `manager` sees all of the client's tickets and, with billing
contacts, its invoices and quotes. Tickets opened by monitoring alerts are not shown. Replies show only public
replies, and attachments only those that are not `internal`; a contact's reply reopens a resolved or on-hold ticket and notifies the assignee. Articles are knowledge base
documents with `portal_visible` (the client's own, or global ones). Settings: `GET/PUT /settings/portal`
`{enabled, title, welcome, new_tickets, show_invoices, show_quotes, show_articles}`.

Portal API (under `/api/v1/portal`, writes need `X-Requested-With: kajigger`): `GET /status`, `POST /auth/request
{email}` (same answer for unknown addresses), `POST /auth/token {token}`, `POST /auth/password {email, password}`,
`POST /auth/logout`, `POST /me/password`, `GET/POST /tickets`, `GET /tickets/{id}`, `POST /tickets/{id}/replies
{body}`, `POST /tickets/{id}/close`, `POST /tickets/{id}/files` (multipart, 25 MiB), `GET /files/{id}`, `GET /invoices`,
`GET /quotes`, `GET /articles?q=`, `GET /articles/{id}`.

Sign-in limits (429 when reached): link requests, 3 per address and 10 per IP in 15 minutes; password attempts, 6 per
address and IP and 60 per IP in 10 minutes, and 20 per address in an hour. A contact gets at most 10 requested links
in 24 hours, and none while a link sent in the last 5 minutes is still unused (invitations are not limited); the
answer is the same either way, and the same for unknown addresses. Addresses longer than 254 characters are refused
(400 for a link, 401 for a password). These checks run only while the portal is on: otherwise the answer is 403.

Payment method (portal managers and billing contacts, with `payment_methods` and `show_invoices` on in the portal
settings): `GET /portal/billing` returns `{enabled, methods, saved {type: card|ach, brand, last4, funding, bank_name},
autopay, fee_note, card_fee, publishable_key, test_mode}`. `POST /portal/billing/setup` starts a Stripe SetupIntent
(cards and US bank accounts as billing accepts them; bank accounts verified through Financial Connections) and returns
its `client_secret` for Stripe.js; `POST /portal/billing/method {setup_intent_id}` saves the confirmed method as the
client's saved method (the one autopay charges) and detaches the one it replaces, answering `state: saved` or
`verifying` (a bank account awaiting micro-deposits is saved by the `setup_intent.succeeded` webhook);
`DELETE /portal/billing/method` removes it and turns off autopay on the client's recurring invoices and agreements.
`fee_note` describes the card processing fee when billing passes it on and the client is not exempt; the portal shows
it on the payment method and invoice pages (`GET /portal/invoices` returns it too). Stripe errors are logged for the
MSP and shown to the client as "online payments are not available right now".
