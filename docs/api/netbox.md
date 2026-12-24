# NetBox integration API

Everything here is under `/api/v1`, requires a signed-in technician, and speaks JSON. Writes need the
`X-Requested-With: kajigger` header and a write-capable role (admin or technician). Routes marked **admin** need
the admin role.

NetBox is the source of truth. The server proxies a standard NetBox REST API (verified against 4.7.6) and stores
only the tenant mapping on the client (`netbox_tenant_id`, `netbox_tenant_slug`, `netbox_tenant_name`). Records
come back exactly as NetBox returns them: relations are nested brief objects (`{"id", "display", "name", ...}`),
choices are `{"value", "label"}`. Writes take ids and raw values (`"site": 3`, `"status": "active"`); PATCH is
partial. The `url` / `display_url` fields inside records point at the NetBox host; do not call them from the
browser.

## Errors

All errors use the standard shape `{"error": "...", "code": "...", "fields": {...}}`.

| Status | `code` | Meaning |
|---|---|---|
| 400 | `netbox_rejected` | NetBox validation failed. `fields` is NetBox's map: `{"name": ["msg"], "__all__": ["non-field msg"]}`. Also returned for an invalid list filter value. |
| 400 | `invalid` | Rejected by IT-Kajigger before reaching NetBox (missing or foreign parent, non-numeric id, a query parameter that client-scoped lists do not take: `error` and `fields` name it). Same `fields` shape. |
| 400 | (none) | Malformed request (bad JSON, array body, missing required query parameter). |
| 403 | `netbox_tenant_locked` | A client-scoped write tried to assign a different tenant. |
| 403 | `netbox_global_type` | A client-scoped write on a shared catalog type. Use the global route. |
| 403 | `forbidden` | Not an admin, read-only role, or missing CSRF header. |
| 404 | `not_found` | Unknown object type, unknown client, record missing, or record not owned by the client's tenant. |
| 405 | `netbox_read_only` | Write on a read-only type (custom fields, change log). |
| 409 | `netbox_not_configured` | No NetBox URL/token saved. |
| 409 | `netbox_not_linked` | The client has no NetBox tenant. |
| 409 | `netbox_conflict` | NetBox refused a delete because other records depend on it; `error` is NetBox's detail. |
| 409 | `netbox_already_linked`, `netbox_tenant_in_use` | Link conflicts (see Tenant mapping). |
| 502 | `netbox_forbidden` | NetBox rejected the API token or the token lacks permission. |
| 502 | `netbox_unreachable` | Connection failure, timeout, TLS failure, or redirect. `error` says which. |
| 502 | `netbox_other_tenant` | A client-scoped list came back from NetBox with a record of another tenant. Nothing of the list is returned; the server log has the record's id. |
| 502 | `netbox_too_old` | Client scope only: this NetBox cannot limit records of this type to one tenant, so they are not listed, opened, changed, deleted, or referenced. `error` names its version and the one needed. See "NetBox versions". |
| 502 | `netbox_error` | Any other NetBox failure (5xx). |

## Configuration

| Method | Path | Notes |
|---|---|---|
| GET | `/netbox/config` | `{url, has_token, verify_tls, configured, public_url}`. The token is never returned. |
| PUT | `/netbox/config` | **admin**. Body `{url, token?, verify_tls?, public_url?}`. An omitted or empty `token` keeps the stored one, but only while `url` keeps the saved scheme, host, and port: a new one without a token is refused (400 `netbox_token_required`), so the stored token is never sent to another server. `verify_tls` defaults to `true`. An empty `url` removes the configuration and the token. A trailing `/` or `/api` is stripped. Returns the same shape as GET, plus `warning` (see "NetBox versions"). 400 when a URL is not http(s). |
| POST | `/netbox/test` | Tests the saved settings: `{ok, netbox_version, error, warning}` (always 200; `error` is a readable reason when `ok` is false, `warning` says what does not work with a NetBox that is too old). Admins may send `{url?, token?, verify_tls?}` to try unsaved values (blank fields fall back to the saved ones, the token only for the saved scheme, host, and port: otherwise `ok: false` asks for it); non-admins get 403 for that. Every test is in the audit log with the host it contacted. |

`public_url` is the address browsers should use for "Open in NetBox" links when it differs from the API `url`.
The web link of a record is `<public_url or url>/<app>/<model>/<id>/`, for example `/dcim/devices/12/`.

### NetBox versions

IT-Kajigger needs NetBox 4.5 or later. An older one can be connected, but client-scoped routes answer 502 `netbox_too_old`
for the types it cannot limit to one tenant, and their summary counts are `null`:

- `tenant_filter` types (device components and virtual chassis) before NetBox 4.4.8, or when the version cannot be read. An older
  NetBox ignores the tenant filter of components and would answer with those of every tenant.
- `tenant` types whose records come without a `tenant` field (VLAN groups before NetBox 4.3).

`POST /netbox/test` and `PUT /netbox/config` check the version and return a readable `warning` (`""` when there is nothing to
say). Saving works with any version, and also when NetBox does not answer within 5 seconds; `warning` then says that the version
could not be checked. The version is read again after 10 minutes, and after 30 seconds when it was too old.

## Registry

`GET /netbox/registry` -> `{"groups": [{"name": "Organization", "items": [entry, ...]}, ...]}` in navigation order.
Only types in the registry can be used with the object routes.

Entry shape:

| Field | Example | Meaning |
|---|---|---|
| `key` | `"dcim.devices"` | Stable id. Also the key in summary counts and search hits. |
| `endpoint`, `app`, `model` | `"dcim/devices"`, `"dcim"`, `"devices"` | Path under `/netbox/o/` and `/netbox/meta/`. |
| `label`, `label_singular` | `"Devices"`, `"Device"` | |
| `group` | `"Devices"` | Navigation group. |
| `icon` | `"hard-drive"` | lucide icon name. |
| `content_type` | `"dcim.device"` | NetBox content type; the value used in generic relation fields and in audit entity types (`netbox.dcim.device`). |
| `scope` | see below | How the type is tied to a tenant. |
| `special` | `"tenant_assignment"`, `"object_scoped"` | Only when `scope` is `special`. |
| `read_only` | `false` | `true`: no create/update/delete anywhere. |
| `primary` | `true` | Shown first in navigation; included in search. |
| `columns` | `["name", "status", "site.name"]` | Default list columns as field paths into the record. Choice fields resolve to `{value, label}`; a null relation ends the path. |
| `parents` | `[{"filter": "device_id", "field": "device", "type": "dcim.devices"}]` | Parent relation: `filter` is the list filter that takes parent ids, `field` the write field that holds the parent id, `type` the registry key of the parent. `field` is absent when the parent is set through `generic` (MAC addresses, services); `filter` is absent for virtual chassis (parent field `master`). |
| `generic` | `{"type_field": "assigned_object_type", "id_field": "assigned_object_id", "content_types": ["dcim.interface"]}` | Generic relation written as a content type plus an object id. `content_types` lists the allowed targets (absent = any tenant-owned registry type, or `tenancy.tenant`). |

Scopes, and what a **client-scoped** route does with each:

| `scope` | Lists | Create | Detail / update / delete |
|---|---|---|---|
| `tenant` | Forced to the tenant, and every record in the answer is checked (502 `netbox_other_tenant`, or `netbox_too_old` when it has no `tenant` field). | `tenant` is forced to the client's tenant (whatever the body says). | 404 unless the record's tenant matches. A body with `tenant` other than the client's tenant id (number) is refused with 403. |
| `tenant_filter` | Forced to the tenant (resolved through the device). Everything in this row needs NetBox 4.4.8 or later (502 `netbox_too_old`). | The `parents[].field` (`device`; `master` for virtual chassis) is required and must be the numeric id of a record of this tenant. | 404 unless owned. Moving it to another tenant's parent is refused (400). |
| `parent` | With a `parents[].filter` in the query: each id must belong to the tenant (404 otherwise). Without: restricted to all of the tenant's parents (first 500; `parents_truncated: true` when there are more; with more than 100 parents the result is paged in parent-id blocks, so `ordering` applies within a block). | The parent (`parents[].field`, or the `generic` pair) is required and must belong to the tenant. | 404 unless the parent is owned. Re-parenting to a foreign parent is refused (400). |
| `global` | Shared catalog, same result in every context (cached about 30 s; any write through this API to the same type clears it). | 403 `netbox_global_type`. Write through the global route. | Readable; writes 403. |
| `special` / `tenant_assignment` | Contact assignments of the tenant itself (`object_type=tenancy.tenant`, `object_id=<tenant>` are forced). | The pair is forced to the tenant. | 404 unless assigned to the tenant; changing the pair is refused (403). |
| `special` / `object_scoped` | Journal entries and change log: the query must name one object with `generic.type_field` and `generic.id_field` (400 otherwise), and that object must belong to the tenant (404 otherwise). `tenancy.tenant` with the tenant's own id is allowed. | The named object must belong to the tenant (400 otherwise). | 404 unless its object is owned. |

Guarded fields (`tenant`, parent fields, generic id fields) must be plain numbers in client-scoped writes; NetBox's
`{"name": "..."}` lookup form is refused for them.

Other relations of a record (for example the `site` of a device, cable terminations, generic pairs such as
`assigned_object_type` + `assigned_object_id`) must also be numeric ids and point at a record of the tenant, a
record of a tenant-owned type with no tenant (a shared VLAN), or a catalog record (400 otherwise).

For a technician with access to selected clients, client-scoped writes are stricter, because NetBox names the
referenced record in its answer:

- A catalog record may be referenced only from the shared catalog those technicians can open (manufacturers, device
  and module types, device roles, platforms, rack roles, regions, site groups, prefix and VLAN roles, RIRs, providers,
  circuit types, cluster types and groups, tenant groups, tags, wireless LAN groups). A contact may be referenced
  only when it is already assigned to the tenant. Other catalog types (contact roles and groups, provider accounts and
  networks, IKE and IPSec policies and profiles, rack types, ...) are refused.
- A field the relation map does not name is judged from NetBox's field metadata: a nested object relation, a
  primary key relation (a number or a list of numbers in a `field`-typed field), or a list of nested objects whose
  entries hold unknown references is refused; values (text, numbers, choices, JSON objects, lists of values) pass.
  The id half of a generic pair must come with its type. Custom fields of type object or multiobject are checked
  like relations.

## Generic object routes

Client-scoped (tenant enforced) and global (no tenant forcing; for the shared catalog and cross-client views):

| Method | Client-scoped path | Global path |
|---|---|---|
| GET list | `/clients/{id}/netbox/o/{app}/{model}` | `/netbox/o/{app}/{model}` |
| POST create | `/clients/{id}/netbox/o/{app}/{model}` | `/netbox/o/{app}/{model}` |
| GET detail | `/clients/{id}/netbox/o/{app}/{model}/{nbid}` | `/netbox/o/{app}/{model}/{nbid}` |
| PATCH update | `/clients/{id}/netbox/o/{app}/{model}/{nbid}` | `/netbox/o/{app}/{model}/{nbid}` |
| DELETE | `/clients/{id}/netbox/o/{app}/{model}/{nbid}` | `/netbox/o/{app}/{model}/{nbid}` |

- **List** -> `{"items": [...], "total": n}` (plus `parents_truncated` in the case above). Query parameters are
  passed to NetBox: `q` (free text), `limit` (default 50, max 1000), `offset`, `ordering=name,-created`, `brief=true`,
  `fields=a,b`, `omit=a,b`, and field filters such as `status=active`, `site_id=3`, `name__ic=fw`. Repeating a
  parameter means OR. `sort=-name` is accepted as an alias of `ordering`. Device and virtual machine lists leave out
  `config_context` unless `fields` or `brief` is given. NetBox silently ignores filter names it does not know.
- **List in client scope**: these rules come on top.
  - `tenant`, `tenant_id`, `tenant_group`, `tenant_group_id`, and saved filters (`filter`, `filter_id`), with their
    `__n` style variants, are dropped. Send the values of a saved filter as parameters of their own instead.
  - Only the parameters named in `server/internal/netbox/listparams.go` are passed on: the ones above, the filters that
    NetBox 4.5.10 has for these types, with any lookup suffix, and `cf_<name>` for custom fields. Each of these filters
    only narrows a list. Left out are the ones that can do something else: name a tenant or a saved filter (dropped, see
    above), or replace the answer (`export`, `format`). `auth_psk` is left out because a key does not belong in an address.
  - Another name is refused with 400 `invalid`, and the answer names it. That is intended also for filters that a newer
    NetBox has and the list does not: NetBox ignores names it does not know, so passing them on unchecked could hand out
    the whole list as if it were the filtered one. A script can do without such a filter: leave it out, page through the
    list with `limit` and `offset`, and pick the records by their fields. With access to every client it can also use the
    global route, which passes every parameter on, and add `tenant_id` itself.
  - Lists of `tenant` types always hold each record's `tenant`, also with `fields` or `omit`. With `brief=true` they
    hold `id`, `url`, `display`, `description`, `tenant`, the columns of the type that are its own fields, without
    counts, and the `device` or `provider` that tells records with the same name apart.
- **Detail** -> the NetBox record (devices and VMs include `config_context`). Query parameters are ignored.
- **Create** -> 201 with the created record. Body: one JSON object (arrays / bulk are refused with 400).
- **Update** -> 200 with the updated record. Body: the fields to change.
- **Delete** -> `{"ok": true}`. 409 `netbox_conflict` when dependent records exist.
- Every write is recorded in the audit log: action `create` / `update` / `delete`, entity type
  `netbox.<content_type>`, entity id = NetBox id, and the client id on client-scoped routes.

Nested helpers (client scope only; the parent record must belong to the tenant, else 404):

| Method | Path | Notes |
|---|---|---|
| GET | `/clients/{id}/netbox/o/ipam/prefixes/{nbid}/available-ips?limit=` | `{"items": [{"family", "address", "vrf"}], "total"}`; `limit` defaults to 50. |
| POST | `/clients/{id}/netbox/o/ipam/prefixes/{nbid}/available-ips` | Allocates the next free address. Optional body with IP address fields (`description`, `dns_name`, `status`, `assigned_object_type` + `assigned_object_id`, ...); `tenant` is forced. 201 with the new IP address. 409 when the prefix is full. |
| GET | `/clients/{id}/netbox/o/dcim/racks/{nbid}/elevation?face=front` | `{"items": [unit...], "total"}`; a unit is `{id, name, face, device, occupied, display}` (half-unit steps, top first). `face` is `front` or `rear`. With `render=svg` the response is NetBox's SVG drawing (`image/svg+xml`); `unit_width`, `unit_height`, `legend_width`, `include_images` pass through. |

## Field metadata

`GET /netbox/meta/{app}/{model}` -> `{"type": <registry entry>, "fields": [field, ...]}` from NetBox `OPTIONS`,
in NetBox's field order, cached 10 minutes. `fields` is empty for types the token cannot create (and for the
change log).

| Field | Meaning |
|---|---|
| `name`, `label` | Field name and NetBox's label. |
| `type` | `string`, `integer`, `boolean`, `decimal`, `float`, `date`, `datetime`, `slug`, `email`, `url`, `choice` (has `choices`), `object` (a relation; write its id), `list` (`many: true`; write an array), `field` (anything else: generic content types, JSON, custom fields). |
| `required`, `read_only` | Skip read-only fields in forms (`id`, `display`, counters, `created`, ...). |
| `many` | `true` for list fields such as `tags`. |
| `choices` | `[{"value", "label"}]`, empty when not a choice. |
| `related` | `"<app>/<model>"` of the type this relation points at, or `null` when unknown (generic relations, users, owners). Use it to load options from `/netbox/o/<related>?q=...&brief=true`. `"tenancy/tenants"` is not a registry type: use `/netbox/tenants`, and note that in client scope the tenant is forced anyway. |
| `max_length`, `min_value`, `max_value`, `help_text` | Present when NetBox publishes them. |

Custom field values live in the record's `custom_fields` object; their definitions are listed by
`/netbox/o/extras/custom-fields` (read-only).

## Tenant mapping

| Method | Path | Notes |
|---|---|---|
| GET | `/netbox/tenants?q=` | `{"items": [tenant...], "total"}`: every NetBox tenant (full NetBox record with its counts) plus `client_id`, `client_name` (both `null` when unlinked) and `client_archived`. |
| POST | `/clients/{id}/netbox/link` | Body `{"tenant_id": n}` links an existing tenant; `{"create": true}` creates a tenant named after the client (unique slug) or adopts an unlinked tenant with the same name. -> `{"linked": true, "created": bool, "tenant": {id, name, slug, url}}`. 404 unknown tenant; 409 `netbox_already_linked` (client has another tenant: unlink first); 409 `netbox_tenant_in_use` (tenant belongs to another client). |
| DELETE | `/clients/{id}/netbox/link` | Removes the mapping only; nothing changes in NetBox. -> `{"linked": false, "tenant": null}`. |
| POST | `/netbox/sync-tenants` | **admin**. Body `{"import": bool, "export": bool}` (both optional). 1) Links unlinked active clients and unlinked tenants whose names match, ignoring case. 2) `import`: creates a client for each tenant still unlinked. 3) `export`: creates a tenant for each client still unlinked. |

Sync response:

```json
{
  "linked":          [{"client_id": 4, "client_name": "Acme", "tenant_id": 5, "tenant_name": "acme"}],
  "clients_created": [],
  "tenants_created": [],
  "refreshed": 0,
  "stale_links": [],
  "errors": [],
  "unlinked_clients": 1,
  "unlinked_tenants": 1
}
```

`refreshed` counts links whose stored tenant name/slug was updated after a rename in NetBox. `stale_links` are
clients whose tenant no longer exists in NetBox (same item shape). `errors` are readable messages for items that
could not be created. `unlinked_*` count what is left.

## Summary and search

`GET /clients/{id}/netbox/summary` (add `?refresh=1` to bypass the 60 s cache; writes through this API refresh it):

```json
{
  "configured": true,
  "linked": true,
  "tenant": {"id": 2, "name": "Bluewater Logistics", "slug": "bluewater-logistics", "url": "https://netbox.example.com/tenancy/tenants/2/"},
  "counts": {"dcim.sites": 2, "dcim.devices": 9, "ipam.prefixes": 8}
}
```

- Always 200 for an existing client: `configured: false` or `linked: false` come with `tenant: null` and empty
  `counts`. `tenant_missing: true` is added when the linked tenant was deleted in NetBox.
- `counts` has one entry per registry key with scope `tenant` or `tenant_filter`, plus
  `tenancy.contact-assignments`. A count is `null` when NetBox refused that one query.

`GET /clients/{id}/netbox/search?q=` -> top 5 matches per `primary` type within the tenant:

```json
{
  "items": [{"type": "dcim.devices", "endpoint": "dcim/devices", "label_singular": "Device", "icon": "hard-drive",
             "id": 4, "display": "BLUE-FW01", "description": "Edge firewall and VPN gateway"}],
  "total": 3,
  "totals": {"dcim.devices": 1, "ipam.ip-addresses": 2}
}
```

`total` / `totals` are the full match counts (per registry key), which can exceed the items returned. An empty
`q` returns no items. Errors: 409 `netbox_not_configured` / `netbox_not_linked`.

## Dev seed

`cd server && go run ./cmd/devseed` fills the dev NetBox with three demo clients/tenants (sites, a rack, devices
with interfaces and cabling, a cluster with virtual machines, VLANs, prefixes, IP addresses, a circuit, wireless
LANs). It uses the saved NetBox settings (falling back to `KAJIGGER_DEV_NETBOX_URL` / `KAJIGGER_DEV_NETBOX_TOKEN`
from `.env` on a fresh database) and is safe to run repeatedly.
