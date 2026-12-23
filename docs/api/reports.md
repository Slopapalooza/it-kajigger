# Reports API reference

Reports need the "Reports" permission plus the permission for their data, and cover only the clients the technician
can see. `GET /reports` lists the reports the technician can run: `key, title, description, category, groups[]
({value, label}; the first is the default), dated, needs_client`.

`GET /reports/{key}` runs one. Parameters: `from` and `to` (dates, inclusive; default the current month; at most three
years), `group`, `client_id` (required by `summary`), and `format=csv` for a CSV file with a totals row (every report
except `summary`). The answer: `key, title, from, to, group, columns[] ({key, label, kind: text|number|hours|money|percent}),
rows[], totals, notes[]`; `summary` returns `sections[] ({title, stats[] ({label, value, kind}), columns, rows})` instead
of rows.

| key | needs | groups | what |
|---|---|---|---|
| `time` | View tickets | technician, client, work_type | hours, billable and not, billable share, covered by agreements, invoiced; utilization by technician (8 hours a weekday) |
| `tickets` | View tickets | client, technician, priority, source, category | opened and resolved in the period, open now, average first response and resolution (hours), response and resolution SLA met (%) |
| `revenue` | View billing | client, month | invoices issued in the period (not drafts or voided), payments received less refunds, outstanding now (by client) |
| `aging` | View billing | | unpaid balances as of today: not yet due, 1-30, 31-60, 61-90, over 90 days past due |
| `recurring` | View billing | | active agreements' monthly and annual value (quarterly and annual spread over months; per-device and per-contact lines at today's counts) |
| `devices` | View devices | client, os, role | devices, online, offline 7+ days, unhealthy, needing attention, patch compliance (the share of devices whose last full search for Windows updates is at most 30 days old and that have no missing or failed critical or important Windows update; an unrated security update counts as important, an unrated critical update as critical, and a blocked update does not count; null when no device has such a search), updates not known (devices without such a search and with none known to be missing), patches failed, restart pending, backed up, backup problems, open alerts |
| `compliance` | View devices | device, client, check | security compliance now: per device each requirement and what is missing (exceptions with their reason; for a device that is away, the date of its antivirus answer), per client the share that complies, or per requirement the devices that meet it |
| `summary` | Reports | | one client: service desk, time, devices (with alerts in the period by severity), and billing, each section only with its permission |
