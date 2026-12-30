# Admin access (JIT admin) API reference

The server side of just-in-time admin (`docs/jit-admin.md`, the build contract). All paths are under `/api/v1`.
JSON, `snake_case`. Lists return `{ "items": [...], "total": n }` and accept `q`, `limit` (1-500, default 50),
`offset`, `sort` (`-field` for descending), and `client_id`. Errors are `{ "error": "message", "code"?: "..." }`.
Writes need `X-Requested-With: kajigger`. Timestamps are RFC 3339. Permissions (D17) are in brackets; Administrator
has all of them. Technicians limited to selected clients see and act on their clients only; anything without a
client (global rules, global settings and guardrails, blocklist writes, suspending a technician) needs every client.

The server runs contract 2 only (D31): a broker that does not register with `proto: 2` is refused with
`update_required` and issued nothing. The sections below describe the API as it was first built; the section
"Contract 2 (design v2)" at the end lists what design v2 changed, and where the two differ, that section is in force. What the product claims and does not claim is in `docs/jit-admin.md` section 9. The API keeps those lines: a
revocation is "sent", not "done", until the device reports the lease closed, and only a closed lease with
`verified: true` counts as access removed.

## Conflicts and retries

- `409` with `code`:
  - `stale_version`: the request changed since it was loaded. Reload, decide again.
  - `stale_state`: the record is no longer in a state that allows the step.
  - `not_active`, `already_active`, `no_request`, `stale_key`, `no_lease`, `archived`.
  - `grant_refused`: the decision committed but the grant issuer refused to sign (reason in `error`).
  - `admin_access_off`: "Admin access is turned off for this device in its policy." The device's effective RMM policy
    turns admin access off (`jit.enabled` false), so approving a request, starting Technician Mode, launching from a
    Technician Mode lease, and renewing a lease are refused. The endpoints answer it before deciding anything; when
    the policy turns off after that and the grant issuer refuses for it, they answer it too (QR approval included),
    with the decision recorded and the grant refused. Denying a request and asking for more information still work.
    A policy the server cannot resolve counts as on.
- `decide` takes an `idempotency_key`; the same key from the same technician on the same request returns the first
  decision's answer instead of deciding twice (a key reused on another request is a new decision).
- `422` with `code: "match_code"`: the QR match code was wrong or the challenge expired.

## Who may produce a grant

- Decisions, QR approval and denial, starting Technician Mode, Technician Mode launches, and lease renewals are for
  technicians signed in to the portal: API-key callers get `403`.
- QR approval, starting Technician Mode, confirming a Technician Mode launch, renewing a sign-in or Technician Mode
  lease, and rotating or force-retiring a server key also need a session signed in with a second factor: otherwise
  `403` "Two-factor sign-in is required". A second factor is an authenticator code, or single sign-on whose identity
  provider says the sign-in was multifactor: `amr` containing `mfa`; `amr` methods of two different kinds (something
  known such as `pwd`, something held such as `otp`, `hwk`, `sms`, or `sc`, something the user is such as `fpt` or
  `face`), since a single method such as `otp` or a security key is one factor; or an `acr` that is a standard
  multifactor value (OpenID PAPE `multi-factor`) or one listed in the single sign-on setting `mfa_acr_values`. Single
  sign-on without such a claim does not count, even when the provider enforced MFA without saying so. Setting up or enabling an authenticator (`POST /me/totp/setup`, `/me/totp/enable`)
  needs the account password in the body (`{password}`) from every technician who has one (`403 code
  password_required` otherwise); a technician with an admin access permission and no password cannot add one.
- A technician suspended from admin access gets `403` on every JIT write except `POST /jit/emergency` with
  `action: halt`, and cannot lift their own suspension.
- Right before it signs, the grant issuer checks again: the approver's permission, client access, and suspension; the
  broker key and boot; halts, isolation, and active threats; and the current policy for the operation (hard denies
  including identity blocklist entries, deny rules, blocked digests, VirusTotal detections). The current evaluation
  must be at least as permissive as what the decision relied on (it holds the device's broker row and the request while it
  signs, and re-reads halts and digest blocks inside that transaction; halts, key changes, and blocks revoke grants under
  the same lock): a rule's decision needs the same rule and revision
  still approving automatically; a technician's approval is refused when policy now denies, and needs `jit.security`
  when policy now sends the request to security review. Technician Mode launches, renewals, Technician Mode starts, and
  sign-ins go through the same check. The issuer also refuses every grant type while the device's policy turns admin
  access off (`policy_denied`; the request, if any, ends `canceled` with the user message "Admin access was turned off
  for this device.", and the portal endpoints answer `409 admin_access_off`).

## Summary and requests

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/summary` [view] | `{awaiting_approval, awaiting_security_review, active_leases, closure_unverified, disposal_open, key_changes, key_change_devices[] {device_id, device_name, client_id, client_name, pending_since} (at most 100), policy_unacknowledged, global_halt}` |
| GET | `/jit/requests` [view] | Filters `state` (comma list), `device_id`, `kind` (comma list: `app, task, techmode_launch, techmode`), `evidence=problem`, `q` (program, requester, host name, or exact SHA-256). Sort `created_at` (default, descending), `last_seen_at`, `expires_at`, `state`, `display_name`, `device_name`, `attempts`, `id`. Row below |
| GET | `/jit/requests/{id}` [view] | Row plus the full record (below) |
| POST | `/jit/requests/{id}/claim` [approve] | `{version}` → `{id, claimed_by, claimed_by_id, version}`. Coordination only: does not change `version` |
| POST | `/jit/requests/{id}/decide` [approve] | `{version, action: approve|deny|needs_info, user_note, internal_note, minutes, ticket_id, idempotency_key}` → `{request: Row + user_message, decision_id, grant_state: issued|refused|none, grant_refusal}`. `approve` is `409 admin_access_off` while the device's policy turns admin access off |
| POST | `/jit/requests/{id}/rule-draft` [policy] | Saves a draft rule from the request (device scope, exact digest and arguments, `auto_approve`, review date in 3 months) and returns it as `GET /jit/rules/{id}` does. The rule remembers the request (`source_request`, kept across revisions, never set by clients) so the editor can offer to fill the requester's SID and the device; `requester_sids` is not filled automatically. A request whose arguments are not empty needs `jit.security` (the arguments may hold secrets) |

**Request row**: `id, client_id, client_name, device_id, device_name, device_online, requester_name, requester_sid,
kind, display_name, state, version, attempts, created_at, last_seen_at, expires_at, claimed_by` (technician name),
`claimed_by_id, flags[], reason_code, needs_security, sha256, item_id, evaluation` (the evaluated action:
`deny|support_approval|security_review|user_confirm|auto_approve`), `approve_needs_security`.

**`approve_needs_security`** (on the list, the record, and a decision's answer; the same for every reader) is true
when approving the request needs a technician with `jit.security` for any reason recorded with it: it is marked
`needs_security`; or it is a native prompt that is `unidentified` (whatever its `class_reason`, `details_not_read`
included; `docs/jit-admin.md` delegation item 107), whose command line was not read (`observation.arguments` null),
or whose command line is cut, redacted, or displayed differently from the exact text (D21), or whose stored record
cannot be read. These native cases need not set `needs_security` (a request recorded before `needs_security` covered
native prompts has it false), so a technician without `jit.security` can still deny such a request. The approval
itself and the grant built from it refuse on the same rule. One thing it cannot show:
when the grant is built, current policy is evaluated again, and a request it now sends to security review needs
`jit.security` too. Technician Mode requests cannot be approved here at all, whatever this says (below).

`state`: `captured, evaluating, awaiting_approval, awaiting_confirmation, authorized, starting, active, closing,
closed, cleanup_pending, denied, canceled, expired, superseded, failed, revoked`. `revoked`: the server took back an
authorization (its grant was revoked by a halt, key change, block, or technician suspension) or a device's local
approval it no longer allows; the endpoint is told `expired`.

**Turning admin access off** (`docs/jit-admin.md` section 4.1). While a device's effective RMM policy turns admin
access off, a worker pass (every 30 seconds, at most 200 devices per pass, continuing where the last one stopped)
covers every device with waiting requests or unredeemed grants. It cancels the device's requests that are waiting
(`captured, evaluating, awaiting_approval, awaiting_confirmation`) or `authorized` with an unredeemed grant: they end
`canceled` with `reason_code: policy_denied` and the user message "Admin access was turned off for this device.", each
with an event `request.canceled`. A Technician Mode lease started for such a request ends, and the device gets
`request_state` for each. Every unredeemed grant of the device is revoked, renewals and sign-ins included (an urgent
`revoke` with `scope: grant` goes to the device for each). A request (or Technician Mode request) that arrives from
such a device is answered `canceled` the same way, with `request_id: null`, and is not recorded as a request; the
event `request.canceled` names its `local_id`. The exception is a request the device already approved locally from
its signed policy (`local_decision` `approve` or `auto_approve`), which may be running: it is recorded, as `revoked`
with `reason_code: policy_denied`, the same user message, and the flag `local_decision_revoked`, and the device gets an
urgent `revoke` with `scope: request`, so its lease is linked to it and taken back. A user confirming a request on such
a device cancels it at once. Leases already in use are left to the module, which ends them before it is removed. The
policy is the device's `jit.enabled`; when the server cannot resolve it, nothing is canceled.

Requests with `local_decision` (the device decided from its signed policy): `{action: "deny"}` is recorded as `denied`
and nothing is revoked. `{action: "approve", rule_id, rule_revision}` is judged as of the envelope's `at` (evidence age
and rule windows at that time), so a delayed or offline report is not undone by transport delay; it stays `authorized`
when that evaluation still approves automatically, or when it does not deny and the named rule revision is still
published. Otherwise the server revokes it (`revoke` with `scope: request`) and records `revoked` with the flag
`local_decision_revoked`. A device's `request_update` with `state: denied` records a denial. A `request_update` for a
pending request whose `attempts` is higher than the stored count (the broker joined an identical request on the
device) stores that count (at most 10000; it never goes down) and sets `last_seen_at`; the expiry does not move and
nobody is notified again.

`flags`: `detected, scan_unavailable, unsigned, user_writable, stale_evidence, rule_conflict, auto_blocked,
security_review, local_decision, local_decision_revoked, convenience, techmode, needs_info, reputation_flagged,
arguments_redacted`. `evidence=problem` returns rows with any of `detected, scan_unavailable, unsigned, stale_evidence,
rule_conflict, local_decision_revoked, reputation_flagged, arguments_redacted`.

`arguments_redacted`: the displayed arguments are not the whole command line: the broker reported values replaced
(`redacted`) or a shortened display (`truncated`), or the display differs from the exact string with nothing redacted,
or the server had to shorten it (it keeps up to 4096 bytes, the broker's limit); the server then sets
`evidence.arguments.truncated`. `exact_length` gives the full length. Such a request is never approved automatically,
is marked `needs_security`, and only a technician with `jit.security` (who sees `arguments.exact`) can approve it.

**Request detail** adds: `local_id, logon_id, session_id, manifest_digest, params, reason, ticket_ref` (what the user
typed), `ticket_id, ticket_number, ticket_subject` (number and subject null without `tickets.view`), `evidence`
(`docs/jit-admin.md` section 5.1; without `jit.security`,
`arguments.exact` is removed and `arguments.exact_hidden: true` is set), `trace` (below), `eval_result`
(`{action, reason_code, user_message, rule_id, rule_revision, max_seconds, child_policy, required_enforcement, flags}`),
`local_decision, user_message, decision_id, cooldown_until, linked_from, updated_at, device_serial, device_folder_id,
device_folder_name` (null at the client root), `source` (`context_menu, session_ui, techmode_palette, portal, catalog,
credential_provider`, or null: the broker's value when it sends a known one other than `portal`, which only the server
sets for portal launches, otherwise `techmode_palette` for
`techmode_launch`, `catalog` for `task`, null for `app`),
and:

- `decisions[]`: `id, kind, actor_type (technician|rule|system), user_id, user_name, action, rule_id, rule_revision,
  minutes, request_version, user_note, internal_note, grant_state, grant_refusal, created_at`.
- `grants[]`: `id, decision_id, type, state (issued|redeemed|expired|revoked), execution_seconds, redeem_by,
  redeemed_at, lease_uid, technician_id, aud, boot_id, created_at`. The signed statement is never returned.
- `leases[]`: `id, lease_uid, kind, state, started_at, deadline, account, verified, outcome, no_record,
  revoke_requested_at, presence_lost_at, created_at, updated_at`.
- `events[]`: `id, device_id, seq, kind, body, created_at` (the JIT events of this request recorded for its own device, the
  newest 1,000, oldest first; `body` as in `/jit/audit`). A refused attempt whose envelope named a request of another
  device is recorded with no request, the number it named in `data.claimed_request_id`.
  Task change receipts (broker `event` with `category: change_receipt`) appear as kind `task.change_receipt` with the
  receipt in `body.data.data`, linked by the `lease_id` or `local_id` the broker puts in the event's `data`.

**Trace** (`trace[]`, in evaluation order): `{step, subject, result, detail}`. `step`: `identity, halt, hard_deny,
guardrail, exception, rule, default, result`. `result`: `pass, deny, match, no_match, skipped, waived, conflict,
downgraded, info` (the last step's `result` is the action). `subject` names what was checked: a rule as
`r-<id>@<revision>`, a blocklist entry as `bl-<id>`, an emergency block as `bd-<id>`, a guardrail by name.

Decisions: `approve` needs `minutes` between 1 and the evaluated maximum (default: that maximum). `deny` and
`needs_info` need `user_note` (shown to the user, plain text); `internal_note` stays in the portal. `deny` starts the
denial cooldown for the same fingerprint (`denial_cooldown_s`). `needs_info` keeps the request waiting and sends the
note to the user. Requests marked `needs_security` need `jit.security` for any decision; approving one whose
`approve_needs_security` is true needs it too. `ticket_id` links a ticket of the same client and needs `tickets.edit`;
approvals, denials, and lease outcomes are added to it as internal notes (no arguments, credentials, or grants).
Technician Mode requests (`techmode`, `techmode_launch`) can only be denied here (`action: deny`); they are started or
confirmed from the device page (see Technician Mode).

## Leases

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/leases` [view] | Filters `state` (comma list), `active=true` (starting, active, closing), `access=unverified` (`closure_unverified`: what the summary's `closure_unverified` counts), `disposal=open` (disposal neither `complete` nor `not_required`), `kind` (`app, task, login, techmode`), `device_id`, `q` (host or device name, program, requester, technician, or exact lease ID). Sort `created_at` (default), `deadline`, `state`, `updated_at` |
| GET | `/jit/leases/{id}` [view] | Row plus `process, children[]` (from lease reports and `child_process` events: `{pid, image, at}`), `outcome, revoke_reason, local_id, session_id, temp_account[] {sid, name, state, updated_at}, grants[] {id, type, state, execution_seconds, redeem_by, redeemed_at, created_at}, events[] {id, device_id, seq, kind, body, created_at}` (the lease's own events and its request's, the newest 1,000, oldest first) |
| POST | `/jit/leases/{id}/revoke` [approve] | `{reason, urgent}` → `{id, lease_uid, revoke_sent, note}`. For a lease that is `starting`, `active`, `closing`, or `closure_unverified`; a lease that is `access_closed`, or that was settled by the device's no-record answer, is `409 not_active`. The lease closes when the device reports it; offline devices get the revocation when they reconnect or their broker registers again. Revoking a `closure_unverified` lease asks the device again: it answers with the lease's current closure, or, when it has no record of the lease, with the short `no_record` report that closes it (below). A reconnect repeats that revocation only until the device next reports the lease. A revoke never softens or restarts one already asked (review W1GR-L1): an urgent one stays urgent (the device is sent `urgent: true` again), and the lease keeps its first `revoke_requested_at`, which the closure grace and the in-use count below run from; only a `closure_unverified` lease is asked from now. Audit `jit.revoke` and event `lease.revoke_requested` (with `data.state`, the lease's state when revoked, `data.urgent` as stored, and `data.asked_urgent` as asked) as for any revoke |
| POST | `/jit/leases/{id}/renew` [approve for app and native leases; technician for sign-in and Technician Mode leases] | `{minutes}` (1-60) → `{id, decision_id, grant_state, requested_deadline}`. A task lease cannot be renewed (`409 grant_refused`): the broker renews no task run. The lease's `deadline` changes when the device reports it applied the renewal. Refused with `409 grant_refused` when it would end earlier than the current deadline, when the cumulative length (counted from when the server first heard of the lease, or started the Technician Mode lease) would pass the maximum (the lease row's `renew_max_deadline`: `app_max_s` for app and native leases, `login_max_s`, or `techmode_max_s`, each lowered to what the device acknowledged, and never past the original: for app and native leases the original decision's maximum, for a Technician Mode lease the maximum its Technician Mode lease was given when it started, `max_deadline`), when that original maximum cannot be read or a Technician Mode lease has no Technician Mode lease behind it, when current policy denies the program, or when the device lost presence. `409 admin_access_off` while the device's policy turns admin access off |

**Lease row**: `id, lease_uid, client_id, client_name, device_id, device_name, kind, state (starting|active|closing|
access_closed|closure_unverified), started_at, deadline, verified, account {sid, name, state}, request_id, display_name,
requester_name, technician_id, technician_name, techmode_id, grant_id, revoke_requested_at, presence_lost_at,
renewed_seconds, created_at, updated_at, device_online, closed_at` (when the lease closed: the close time in the first
report that said it closed, on the device's clock and never later than when the server stored it, or when the server
stored it if the report gave none; review W1T3d3-N4; never before the lease's start (the closing report's
`started_at`, else the one stored), or before the server first stored the lease when no start is known, and never
later than now whatever start the device reports; review W1T3d4c-N4),
`no_record` (true when the device closed it saying it has no record of the lease; see below), `renew_max_deadline`
(the latest deadline a renewal may set, or null; below).

**`renew_max_deadline`** is the lease's renewal start plus the most it may run in all: the limit that
`POST /jit/leases/{id}/renew` enforces, read through the same code. The start is when the server started the lease's
Technician Mode lease, or else when the server first stored the lease; never a time the device reports. The limit is
the maximum for the lease's kind in its device's client's current settings (`app_max_s` for app and native leases,
`login_max_s` for a sign-in, `techmode_max_s` for Technician Mode), lowered to the value of the bundle the device
acknowledged, and never past the original. For app and native leases that is the maximum of the decision that first
allowed the access; for a Technician Mode lease it is what its Technician Mode lease was given when it started (its
`max_deadline`, in whole seconds from its start). So a maximum raised after the start extends nothing, and one
lowered still tightens. It is null when the lease cannot be renewed (a task run, a lease that is not `active`, a
native lease whose work ended, a lease on another route than its kind's, a Technician Mode lease with no Technician
Mode lease behind it) and when the limit cannot be read (the client's settings or that decision's maximum). It is a
ceiling, not a promise: a renewal that ends by it can still be refused for the other reasons above, such as ending
before the current deadline, a device that lost presence, or current policy denying the program. The renewal counts
whole seconds used, so one that ends exactly at `renew_max_deadline` is allowed.

**A lease the device has no record of.** When the broker gets a `revoke` for a lease its journal does not hold (the
journal was lost, for example by an uninstall), it answers with a `lease` envelope whose body is exactly
`{lease_id, state: "closure_unverified", no_record: true, details}` (`details` a list of strings), with no other field
(`docs/jit-admin.md` C5). The server reads this form before its strict parse of a lease, and accepts it only for a
lease of the reporting device that is not `access_closed`, was not settled this way before, and that the server asked
to revoke (`revoke_requested_at` set), since the form only answers a revoke. It closes the lease as
`closure_unverified` (`verified: false`, `no_record: true`, `outcome {verified: false, no_record: true, details}`,
disposal `intervention`), ends the lease's Technician Mode lease (end reason "the device has no record of it"), adds a
ticket note, records the event `lease.closure_unverified` with `data.no_record: true` and an audit entry
`jit.lease_no_record` (by the system), and sends one `major` notification ("Admin access lease closed without a device
record"). It raises no per-lease closure alert, but the lease counts in `access=unverified` and the summary's
`closure_unverified`, since nobody verified the access was removed. The form is refused as malformed when it carries
any other field that is not null (`grant_id`, `local_id`, `attempt_id`, `logon_id`, `account`, `process`, `exchange`,
`workload`, `started_at`; `children` may be null or empty) or another `state`, and ignored (logged only) for a lease
that is closed, settled, never revoked, or another device's. Once a lease is settled this way, every later report for
it is ignored: it cannot mark the lease verified, record an account, or resolve an alert.

**A lease in use after the server took it back.** When the device reports a lease `starting`, `active`, or `closing`
whose grant was revoked, whose Technician Mode lease (its own, or the one its grant was issued under) has ended, or
that names no grant and belongs to a local approval the server took back (its request has the flag
`local_decision_revoked`; review W1T3d-L1), the revocation may have been lost. The server sets `revoke_requested_at` (urgent, with the reason) if it was not set, sends
the lease an urgent `revoke` with every such report, and records `lease.revoke_requested` the first time. The exception is
the closure grace of a non-urgent end (review W5GR2-L1). A report up to 90 seconds (the longest `closure_grace_s`, 60
seconds, and 30 for the close to arrive) after the server took the lease back without `urgent` is not use after the
revocation: nothing is sent, `revoke_urgent` is not set, and no alert is raised. The server took a lease back without
`urgent` when its own revoke was not urgent, or when its Technician Mode lease ended by a revoke that was not urgent or
reached its deadline (its time was up, or the device closed it for lost presence and reported the earlier deadline), or
was ended by a move of the device to another client. The
grace counts from the earliest of these, by the server's clock, and any urgent end (the lease's own revoke marked
urgent, a Technician Mode lease revoked urgently, even after its deadline (review W1GR-N1), or one ended any other way)
means no grace. When the server first asks urgently after a non-urgent take-back (a report after the grace, or the
worker pass below), it records `lease.revoke_requested` again with `escalated: true` (review W1GR-N2). The take-back is still recorded inside the
grace, not urgent and dated when the grace began, so the worker pass and the connect resends below cover the lease
after it. A Technician Mode lease still ends on the server at once on a revoke, and at its reported deadline, so nothing
more is issued under it; its broker ends every program launched under it when it closes. It raises a
major alert "Admin access in use after it was revoked" (key `jit:lease-revoked:<lease_id>`, a security alert under
the per-device cap of 50; review W1T3d3-L2) only for use after the device's agent has been demonstrably connected to this server process for 3
minutes since the server first asked for the lease's end (`revoke_requested_at`; review W1T3d4c-L1, W1T3d4c3-L1, L2),
by the server's clock alone. Over every connection since that ask, the server adds up the time from the later of the
connect and the ask to the last frame it read on that connection (any frame: the agent's heartbeats, every 60
seconds, keep a live connection counting while the broker says nothing). A reconnect resets nothing, and a connection
that went silent stops counting at its last frame, though the gateway notices a silent agent only after 210 seconds.
A frame read on an old connection after a new one opened counts up to the new connect, not past it (review W1AT-N1).
Past 256 remembered connections the oldest is dropped and its time is carried into the oldest one kept (review
W1AT-L2), so many short connections still add up.
A broker ends a lease at once on an urgent revoke and within `closure_grace_s` (at most 60 seconds) on another. The
times a device puts in its reports play no part (review W1T3d4c-N1), so a device's clock can neither raise the alert
nor hide it; and a device whose agent has not connected since the server started is not counted until it does (its
revoke is sent again at that connect). After a reconnect the broker sends what it queued while away, then its
`state` with `online: true`; until that state, and for at most 90 seconds after the connect however much the broker
sends (review W1AT-L1), a lease shown in use may have its close further back in the queue, so neither its report nor
the worker pass raises the alert (review W1T3d4c3-N1). A `state` that says offline, read after one that says online on
the same connection, was queued while the agent was away (an online one sent just before the drop was replayed
first), so the catch-up goes on (review W1AT-N2). Catching up holds one lease's alert for at most 3 minutes in all,
from the first time it would have been raised, so a broker that reconnects every minute or never sends its state
still raises it (review W1AT-L1). A broker that sends nothing on the connection is not catching up, so one that
stopped answering still raises it. A report of the lease `starting` or `active` past that point raises the alert at once; an
ordinary take-back (the lease's first report after the server took it back) never does. Because a broker reports a lease only
when its state changes, a worker pass also runs every minute over every lease that is `starting` or `active` (a
native lease can show `starting` for its whole life) with `revoke_requested_at` set, on the devices whose agent
connected since the server started (no other device can count) and whose broker is not catching up, reading all of them page by page so that leases
left open on devices long gone cannot crowd out a current one: for each one past that point it
makes the revoke urgent (it is past any closure grace), sends it again while the device is connected, and raises the
alert, at most once every 10 minutes per lease. Any revoked lease counts, including one a technician ended. The alert
is resolved when the lease reports `access_closed` or `closure_unverified`. Marked so, the lease's `revoke` is also
repeated at every connect and register while it is open.
For a local approval that is what ends the lease; the request revoke is only an early signal, for a lease the server
has not seen yet. A broker can open leases under a local approval the server took back without anything from the
server, so these are bounded (review W1T3d3-L2): while 16 such leases are open on the device, a new one is sent its
`revoke` at each report but is not recorded (no row, no event, no repeat at connect), and the device gets one major
alert, `jit:stale-local-leases`. A local approval is one program run, and a working broker ends a revoked lease within
seconds, so 16 at once is a broker that does not end them; 16 repeated revokes stay far inside the device's send
buffer. The alert is resolved when one of those leases closes, or ends by a `no_record` report, and fewer than 16 stay
open, and when the module is removed (`retire`) (review W1T3d4c-N2, W1T3d4c3-N2). A lease past the bound is never stored, so the worker pass above has nothing
to resend for it; the device gets its `revoke` again each time it reports it.

## Rules

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/rules` [view] | Filters `state` (comma list), `action` (comma list), `global=true`, `q`. Sort `updated_at` (default), `name`, `created_at`, `state`. Row below |
| GET | `/jit/rules/{id}` [view] | Row plus `revisions[]` (newest first: `revision, state, scope_type, scope_id, action, kind, body, author_id, author_name, submitted_at, approved_by, approved_by_name, approved_at, published_by, published_by_name, published_at, created_at`) and `needs_second_person`, `content_hash` (SHA-256 hex of the working revision's canonical body; when the rule names catalog items, of that and the items' current content hashes), `editor_ids[]` (everyone who edited a revision since the last publication), `source_request` (`{id, requester_sid, requester_name, device_id, device_name, client_id}` of the request the rule was drafted from, when the caller can see that request's client; otherwise null), `named_items[]` (what a reviewer approves: each catalog item the working revision names, in its order, `{id, title, kind, adapter, category, client_id, techmode_only, allowed, revision, updated_at, content_hash, changed_since_approval}` with `allowed` as stored, `content_hash` the item's current content hash, and `changed_since_approval` true when it differs from the hash the revision recorded at approval, false when not, null when the revision recorded none. Only items of the rule's client and global ones are listed; for a global rule, also items of clients the caller may see), and `missing_item_ids[]` (items the working revision names that no longer exist; the rule must be edited before it can be approved or published). Every rule step (submit, approve, publish, archive) returns the rule this way |
| POST | `/jit/rules` [policy] | A Rule (below) → the new rule as GET returns it (state `draft`) |
| PUT | `/jit/rules/{id}` [policy] | A Rule. Every edit makes a new working revision in `draft` (an unpublished revision it replaces becomes `superseded`; a published one stays in force until the new one is published). A rule cannot move to another client |
| POST | `/jit/rules/{id}/submit` [policy] | `draft` → `in_review` |
| POST | `/jit/rules/{id}/approve` [publish] | `{revision, content_hash}` (from GET) → `in_review` → approved. Anyone in `editor_ids` cannot approve. A different revision or hash is `409 stale_version`. Every item the rule names must exist (`409 missing_item`) and be one the reviewer can see, as `named_items` lists them (`409 hidden_item`); the same holds for publishing |
| POST | `/jit/rules/{id}/publish` [publish] | `{revision, content_hash}` → puts the working revision in force (the previous one becomes `superseded`); `409 stale_version` as above. Automatic approval (`auto_approve`, `user_confirm`) for anything beyond one device (folder, client, global), a device rule whose `match` is already published as an automatic device rule, without a second person, on 2 other devices of the client, and any rule with `overrides_rule_id`, must be approved by a second person (not in `editor_ids`) first. Approving and publishing are refused for API keys (`403`), like accepting a changed key, lifting a halt or suspension (`resume`, `resume_technician`), creating an exception, and changing guardrails or settings; halting, suspending, and blocking a digest stay open to them. Approval and publication record the content hash (kind, adapter, `allowed`, client, and `techmode_only`) of every catalog item the rule names. For rules that grant automatically (`auto_approve`, `user_confirm`), editing such an item takes the published rule out of force (evaluation and bundles) until a revision is approved and published against the new content. Restrictive rules (`deny`, `security_review`, `support_approval`) keep matching by item ID whatever the item holds; editing an item they name records `rule.items_changed` and sends a `moderate` notification. `409 stale_version` when an item changed between approval and publication |
| POST | `/jit/rules/{id}/archive` [policy; publish when it is published] | Takes the rule out of force |
| POST | `/jit/rules/simulate` [policy] | `{rule: Rule}` (with `id` to replace that rule's published revision) → `{rule, devices[] {id, name, client_id, client_name, folder_id, jit_registered}, device_count, requests[] {request_id, device_id, client_id, display_name, state, created_at, original_result, effective_result, reason_code, changed, trace}, request_count, changed_count, needs_second_person, in_bundle}` over the last 90 days (at most 500 requests), evaluated with today's policy and fresh evidence. `403` for a scope the technician may not write rules for, as when saving the rule |

Every step returns the rule as GET does. **Rule row**: `id, client_id, client_name, name, state (draft|in_review|
published|archived), revision` (working), `published_revision, revision_state (draft|in_review|approved|published|
superseded), scope_type, scope_id, scope_name` ("All clients", the client, folder, or device name), `action, kind, body` (the Rule), `author_id, author_name, submitted_at, approved_by,
approved_by_name, approved_at, published_at, created_at, updated_at, items_changed`. `items_changed` is true when a
published rule that grants automatically (`auto_approve`, `user_confirm`) names catalog items and one of them now has
content other than what was approved (or no item content was recorded): the rule is out of force until a revision is
approved and published against the current items. It is false for restrictive rules (they stay in force), for rules
that were never published or name no items, and items deleted since approval do not count.

Item content hashes are versioned: `v2:` and the hex SHA-256 of the item's kind, adapter, `allowed`, client, and
`techmode_only`. Two one-time upgrades run at the first start after their migration, and only on the revisions the
migration marked:

- Revisions approved or published before the server recorded item bindings (migration 0155) have none; 0157 marks
  them. A published one is bound to its items' current content (event `rule.items_bound`) only when no named item was
  changed after the revision was reviewed (approved, or published without approval). Otherwise, and for revisions
  approved but never published, it stays unbound (event `rule.items_unbound` with the reason): a granting rule is out
  of force until it is reviewed and published again.
- Revisions holding version 1 hashes (kind, adapter, `allowed` only) are marked by 0158. A version 1 hash that still
  matches its item becomes the version 2 hash (event `rule.items_rehashed`) only when the item was not changed after
  the revision was reviewed, the same test as 0157: a version 1 hash cannot see a client or `techmode_only` change.
  Otherwise, and when the hash does not match, it is left, so the rule stays out of force; an item changed after
  review records `rule.items_unbound` with the items in `changed_items`.

Either upgrade leaving a published granting rule out of force sends a `moderate` notification ("An admin access rule is
out of force until it is reviewed again").

Changed bundles are sent afterwards. Revisions without a binding that no migration marked stay out of force.

**Rule** (design 8.4):

```json
{ "id": 40, "revision": 2, "client_id": 7, "name": "Contoso tool", "purpose": "Monthly reports", "owner_id": 5,
  "scope_type": "global | client | folder | device", "scope_id": 7,
  "kind": "app | task | techmode_launch",
  "match": { "sha256": ["<hex>"], "signer_subject": ["CN=..."], "signer_thumbprint": ["<hex>"], "item_ids": ["c-3"],
             "arguments_exact": "" },
  "requester_sids": ["S-1-5-21-..."], "privilege_mode": "elevated_app | task",
  "action": "deny | support_approval | user_confirm | auto_approve | security_review",
  "child_policy": "none | each_needs_rule | manifest", "require_scan": false, "require_strict_descendants": false,
  "offline": false, "max_seconds": 900, "persistence": "none | allowed",
  "effective_from": null, "effective_until": null, "review_date": "2027-03-06", "overrides_rule_id": null,
  "rollout_ring": "all", "user_message": "" }
```

`client_id` is set by the server from the scope. `max_seconds`: 0 (the client's maximum) or 60-3600.
`arguments_exact`: `null` matches any arguments, `""` only none. Publisher matches (`signer_subject`,
`signer_thumbprint`) count only for trusted signatures. Automatic approval (`auto_approve`, `user_confirm`) needs an
exact match: SHA-256 digests with `arguments_exact` set, or catalog `item_ids`; a publisher or path never approves
automatically. `offline` needs exact automatic approval and `max_seconds` of at most 1800. `overrides_rule_id` lets a
narrower rule replace a broader allow rule it names (never a deny or a security review), limits included: the
override's limits hold even where they are wider than the replaced rule's, and still intersect with those of every
other rule that applies (D29). Only exact automatic rules without requester conditions or strict-descendant
requirements go into device policy bundles; everything else is decided by the server.

## Evaluation order

Identity and enrollment (device approved, broker registered, key approved) → halt → hard denies (isolation, active
threats, scan detection, deny-elevation entries, emergency blocks, unknown or Technician-Mode-only catalog items) →
guardrails and capabilities (platform refusals D18, strict descendants required but unavailable, scan and signature
requirements, evidence age; exceptions waive configurable ones) → rules (deny wins; then security review; allow rules
that disagree resolve to support approval, or denial when `conflict_result` is `deny`) → default: support approval.
Automatic approval is downgraded to support approval when a guardrail or the rule's `require_scan` is not met.

## Guardrails, settings, exceptions

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/guardrails` [view] | `{items[] {id, scope_type, scope_id, client_id, client_name, scope_name, guardrails, updated_by, updated_at}, total, defaults, effective?}`; `?device_id=` adds `effective` for that device |
| PUT | `/jit/guardrails` [security] | `{scope_type: global|client|folder|device, scope_id, guardrails: {require_scan?, deny_on_scan_unavailable?, deny_unsigned_auto?, require_strict_descendants?, offline_allow_vm?}}` (unset inherits) → as GET. Only administrators may loosen: turn a restriction off (globally, compared with the effective values including defaults; elsewhere, one that was on at that level) or turn `offline_allow_vm` on |
| GET | `/jit/settings` [view] | `?client_id=` → `{global, client (or null), effective, defaults, limits {key: {min, max, stricter: lower|higher}}}` |
| PUT | `/jit/settings` [admin or security] | `{client_id (null = global), settings: {...}}` merges the keys sent into that level's stored values (a key sent as `null` is removed and inherits again; keys not sent are kept) → as GET. For non-administrators the effective settings after the change are compared with those before, key by key: nothing may get looser (longer, more frequent, `qr_login`/`techmode`/`techmode_convenience_ok` turned on, `conflict_result` away from `deny`) |
| GET | `/jit/exceptions` [view] | `active=true`. Rows: `id, scope_type, scope_id, client_id, client_name, scope_name (folder or device name), restriction, sha256[], justification, owner_id, owner_name, created_by, expires_at, revoked_at, created_at, active` |
| POST | `/jit/exceptions` [security] | `{scope_type, scope_id, restriction: require_scan|deny_unsigned_auto|deny_on_scan_unavailable|reputation_malicious, sha256[] (empty = any; required for reputation_malicious), justification, owner_id?, expires_at (within 90 days)}` → `{id}`. Scan detections, quarantine, and blocklist denies cannot be excepted |
| DELETE | `/jit/exceptions/{id}` [security] | Revokes |

Settings keys (defaults of design 17): `pending_lifetime_s` 1800, `redeem_s` 300, `qr_challenge_s` 60 (30-60), `qr_logon_s`
60, `app_max_s` 1800, `techmode_default_s` 900, `techmode_max_s` 3600, `login_default_s` 1800, `login_max_s` 3600,
`inactivity_s` 300, `denial_cooldown_s` 300, `closure_grace_s` 60, `warn_before_s` [300, 60], `qr_login` true,
`techmode` true, `techmode_hotkey`, `request_rate_per_hour` 10, `offline_max_policy_age_s` 86400,
`offline_max_lease_s` 1800; server only: `conflict_result` (`support_approval`|`deny`), `evidence_max_age_s` 900,
`techmode_convenience_ok` false, `notify_new_requests` true; branding texts `company_name` (default: the client's
name), `support_phone`, `support_email`, `request_text`, `denied_text`, `approved_text`.

Notifications go to the alert notification channels (docs/api/rmm.md) whose `min_severity` they meet. A request that
starts waiting for a technician sends one `moderate` notification, when `notify_new_requests` is on.

QR sign-in is turned on by the device's RMM policy (`jit.qr_login`, which installs the sign-in tile). The `qr_login`
setting defaults to true, so it is allowed wherever that policy puts the tile; a global or client setting of false
turns it off there. The server refuses sign-in challenges and login grants unless both are on.

## Catalog and blocklist

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/catalog` [view] | Filters `kind`, `category` (one or a comma list), `q` (title, adapter, path, exact digest or item ID); with `client_id`, `include_global=1` adds the global items. Rows: `id, item_id (c-<id>), client_id, client_name, kind, title, adapter, allowed, auto (always false), techmode_only, enabled, revision, created_by, created_at, updated_at, scope (global|client), category` |
| GET | `/jit/catalog/{id}` [view] | Row |
| POST / PUT | `/jit/catalog`, `/jit/catalog/{id}` [policy] | `{client_id (null = every client), kind: task|app, title, adapter (task), allowed, techmode_only, enabled}` → Row. `auto` is accepted but ignored and always `false`: an item approves nothing by itself; running it without a technician needs a published rule naming it (`match.item_ids`, or the exact digest and arguments for an application) |
| DELETE | `/jit/catalog/{id}` [policy] | |

The title is display text: it is not part of the content hash, so retitling an item does not unbind rules or end
Technician Mode leases, and a rule review does not flag it.

**Items restrictive rules name.** Restrictive rules match by item ID, so these catalog changes need the publish
permission (`jit.publish`) as well, and are refused with `403` and a message naming the rule otherwise:

- changing the content of (kind, adapter, `allowed`, client, `techmode_only`), disabling, or deleting an item that a
  published `deny`, `security_review`, or `support_approval` rule names;
- creating an item, or changing one's content, so that it holds the same thing as an item a published `deny` or
  `security_review` rule names whose scope overlaps it (global, or the same client): the same kind, adapter, and
  `allowed`, or for an application the same `sha256` or the same `path` (ignoring case). A copy under a new ID would
  otherwise fall to support approval.

Either way each rule concerned gets the event `rule.items_changed` (`data.made` false for a refused change, true for
one made, with `changed_item_id`), and a change made sends a `moderate` notification. The checks, the save, and what the
change did are one transaction; the effects below follow from it.

When a save changes an item's content (kind, adapter, `allowed`, client, `techmode_only`), disables it, or deletes it,
every Technician Mode lease that lists the item ends at once: its unredeemed launch grants are revoked, the device gets
an urgent `revoke` for the lease (and its child leases) with the reason "a listed catalog item changed", and each
lease gets an audit entry (`jit.techmode_revoke`) and the event `techmode.revoked`. A title change alone does not. An
enabled item with a digest is queued for a VirusTotal lookup in the normal lane.
| GET | `/jit/blocklist` [view] | With `client_id`, `include_global=1` adds the global profiles and blocked digests. `{items[] (profiles: id, client_id, client_name, name, description, enforcement: deny_elevation, enabled, builtin, scope (global|client), entries[] {id, revision, category, match, user_message, note, placeholder, enabled}), total, blocked_digests[] {id, client_id, sha256, reason, created_by, created_by_name, created_at, scope}, note}` |
| POST / PUT | `/jit/blocklist/profiles`, `/jit/blocklist/profiles/{id}` [security, every client] | `{client_id, name, description, enabled}` → as GET |
| POST | `/jit/blocklist/profiles/{id}/entries` or `/jit/blocklist/entries` [security, every client] | `{profile_id (second form), category, match, user_message, note, enabled}` → as GET |
| PUT / DELETE | `/jit/blocklist/entries/{id}` [security, every client] | PUT as POST; editing clears `placeholder` |

Catalog `allowed` shapes are the broker's (contract section 6 "Catalog allowed shapes"); the server refuses anything
else, and migration 0154 disabled stored items in older shapes:

| Item | `allowed` | `params` (portal launches) |
| --- | --- | --- |
| app | `{path, sha256?, arguments, display_name?}`: `path` a local `C:\...` path to an `.exe` or `.msi`, `arguments` the exact string (`""` for none). Without `sha256` the item runs only with a technician's confirmation of a palette proposal (a portal launch of it is refused, review C13): an automatic rule naming it cannot be published (`409 digestless_item`), evaluation never approves it automatically, it is never in a bundle's automatic rules, and a convenience Technician Mode lease cannot include it | none |
| `service.restart` | `{services: [...]}` (1-64 names, `[A-Za-z0-9_.-]`, never a protected service such as `WinDefend`, `EventLog`, `ITKJEndpointAgent`, the JIT services) | `{service}`: one of them |
| `print.clear_queue` | `{printers: [...]}` (1-64 local printer names) | `{printer}`: one of them |
| `print.restart_spooler`, `network.flush_dns`, `diagnostics.collect` | `{}` | none |
| `network.renew_dhcp` | `{}` or `{adapters: [...]}` (`"*"` means all) | `{adapter}`: one of them, or with `"*"` listed any valid adapter name; none or `"*"` for all, when the item allows all |
| `software.install` | `{path, sha256, type: msi|exe, properties?: ["NAME=value"] (msi), switches?: ["/S"] (exe), timeout_s?: 60-7200}`; the package is already on the device at `path` | none |
| `network.set_dns` | `{adapters: [...], server_sets: [{name, servers: [...]}]}`: adapter names as for `network.renew_dhcp` (`"*"` for all); both required; 1-16 sets with unique names of 1-64 characters (no leading or trailing space) and at most 4 plain IPv4 or IPv6 addresses each, with no address repeated and no unspecified (`0.0.0.0`, `::`), broadcast, or multicast address (an empty list means "obtain automatically") | `{adapter, server_set}`: a listed adapter (or with `"*"` listed any valid adapter name, never `"*"` itself) and a set name |

Choices in `params` (service, printer, adapter, set name) are compared ignoring case, as the broker compares them;
server set names that differ only in case are duplicates.

`category` is fixed by kind and adapter (never sent by clients): `applications` (app items), `software`
(`software.install`), `settings` (`network.set_dns`), `diagnostics` (`diagnostics.collect`), `tasks` (the other
adapters).

Blocklist `match`: `{sha256: [...]}` or `{original_filename: [...], signer_subject_sha256: [...]}` (both lists
required: the original file name from the version resource together with the SHA-256 of the signer subject text,
never the on-disk name alone). The seeded "Default deny elevation" profile holds placeholder entries for mshta.exe,
wscript.exe, cscript.exe, regsvr32.exe, and rundll32.exe with the subject
`CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US`; review them before relying on them.
Deny elevation is not execution blocking.

## Devices, Technician Mode, QR sign-in

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/devices/{id}` [view] | `{device_id, client_id, device_name, registered, key_id, key_state (approved|changed_pending|revoked|retired), pending_key_id, pending_since, broker_version, os, capabilities, pins, policy_revision_sent, policy_revision_acked, policy_status, policy_current, last_state, last_state_at, last_envelope_at, boot_id, key_approved_by, key_approved_at, registered_at, retired_at` (when the module retired its key because the device's policy turned admin access off; it stays set while a new key that arrived with the policy off waits for approval, and when the retired key is revoked on its return because it pins a server key retired meanwhile), `first_use_after_retire` (a retired record trusts the next new key on first use while the policy turns admin access on; false after a technician rejected a key held on it), `platform_refused, halted, module` (the agent's inventory section `jit`: `{installed, version, broker, supervisor, credential_provider, error}`, or null), `module_reported_at, rmm_policy {jit_enabled, qr_login}` (the device's effective RMM policy `jit` key, or null), `settings {qr_login, techmode, techmode_convenience_ok, techmode_default_minutes, techmode_max_minutes}, qr_login {effective, rmm_policy, setting, device_offers, off_because}` (QR sign-in as it applies to this device: `rmm_policy` is the RMM policy `jit.qr_login` with the module enabled, which installs the sign-in tile; `setting` is the JIT setting `qr_login`; `device_offers` is an accepted broker that reports the `qr_login` capability on a supported platform; `effective` needs all three, and `off_because` names the first one missing: `rmm_policy`, `setting`, or `device`, else null), `leases[] (Lease rows), techmode[], temp_accounts[], pending_requests[]}` |
| POST | `/jit/devices/{id}/approve-key` [security] | `{key_id}` (must name the pending key) → as GET. Clears `retired_at` and `first_use_after_retire` |
| POST | `/jit/devices/{id}/revoke-key` [security] | `{reason}` → as GET. Stops trusting the module's key; a new registration then waits for approve-key |
| POST | `/jit/devices/{id}/reject-key` [security] | `{key_id}` (must name the pending key) → as GET. Refuses a changed key: the registered key is trusted again (`approved`, unless it was revoked; `retired` when the module had retired its key before the new one arrived), and the rejected key never becomes pending again. It clears `first_use_after_retire`: after a rejected key, the next new key on a retired record waits for approval too |
| POST | `/jit/devices/{id}/native-hold/clear` [security] | `{note}` (required) → as GET. Clears the hold a `native_mismatch` put on the device's native route (contract 2, "Native route hold" below). `409` when no hold is set. Audited (`jit.native_hold_clear`, with the note) and recorded as the event `native.hold_cleared` |
| POST | `/jit/devices/{id}/techmode` [technician] | `{minutes, request_id?, items[], convenience}` → `{lease, grant_state, grant_refusal}`. Needs a waiting Technician Mode request (the user pressed the hotkey; default: the newest); `409 no_request` otherwise. `convenience` needs the client's `techmode_convenience_ok`. `409 admin_access_off` while the device's policy turns admin access off |
| POST | `/jit/techmode/{lease_id}/launch` [technician] | `{item_id, params?}` (chosen in the portal; `params` validated against the item) or `{request_id}` (a palette proposal, kind `techmode_launch`) → `{decision_id, grant_state, grant_refusal}`. Only the technician who started the Technician Mode lease may launch in it (`403` otherwise); a technician with `jit.security` may take it over, which the audit entry and the `techmode.launch_confirmed` event (`takeover: true`) record. A portal launch becomes a request of its own (kind `techmode_launch`, `source: portal`) with a server-minted UUID `local_id`; its grant names that `local_id`, the lease, `operation.item_id` and `params`, and carries no `manifest_digest` (the broker binds it to the item). For an application item the grant names what the catalog holds: the item's pinned `sha256`, its exact `arguments`, and no `working_dir` (review C13). An application item without a pinned digest is refused at launch (`grant_state: refused`): the server has no digest to sign, so it is proposed from the palette instead. When the item's digest changed, or the item was turned off, between the launch and the broker's attempt, no grant is signed (`attempt_state` with `reason_code` `changed_artifact` or `policy_denied`). `409 admin_access_off` while the device's policy turns admin access off |
| GET | `/jit/qr/{challenge_id}` [technician] | `{challenge_id, client_id, client_name, device_id, device_name, hostname, asset, manufacturer, model, surface (logon|unlock), state (pending|approved|denied|expired|failed|canceled|account_created|credential_released|signed_in), expires_at, expires_in_s, created_at, match_code_length, match_code_required, attempts, attempts_left, default_minutes, max_minutes}`. Never the match code |
| POST | `/jit/qr/{challenge_id}/approve` [technician] | `{match_code, minutes}` → `{challenge_id, state, grant_state, grant_refusal}`. Wrong code: 422; five wrong codes fail the challenge. Unlock: only the technician the temporary sign-in belongs to, or a technician with `jit.security` (recorded as `jit.qr_unlock_takeover` in the audit log); the unlock grant names the approving technician and carries `login.takeover: true` in that case. The audit entry is written once the grant issuer has answered: `jit.qr_approve`, or `jit.qr_approve_refused` with the reason when no grant was issued (renewals, `jit.renew`, and Technician Mode starts, `jit.techmode_start`, are recorded the same way) |
| POST | `/jit/qr/{challenge_id}/deny` [technician] | → `{challenge_id, state: denied}` |

A challenge the device gave up is `canceled`: the device reports `login_state` `failed` only when the tile canceled it,
asked for a new code, or closed. `failed` is kept for challenges the server could not complete (five wrong match codes,
or the grant issuer refused the approval). A device report never changes a challenge that already ended (`denied`,
`expired`, `failed`, `canceled`, `signed_in`), and only moves a challenge on from the state the server last recorded, so
a report racing an approval or denial changes nothing. A challenge given up after approval has its unredeemed login
grant revoked (an urgent `revoke` with `scope: grant`). Approving a challenge that is no longer pending is
`409 stale_state` with a message saying why. Renewing a sign-in lease, like issuing one, needs both the `qr_login`
setting and the device's RMM policy.

Technician Mode lease (`lease` and `techmode[]`): `id, lease_uid, client_id, device_id, technician_id,
technician_name, request_id, items[], convenience, state (starting|active|ended), started_at, deadline,
max_deadline, presence_lost_at, ended_at, end_reason`. A device with Technician Mode or a temporary sign-in that sends
no `state` for 2 minutes gets `presence_lost_at`; launches, renewals, and unlocks are refused until it reports again.

## VirusTotal hash reputation

Optional (`docs/jit-admin.md` section 10). Without an API key, or with `enabled: false`, nothing is sent anywhere and
every result is `not_configured`. With one, only the validated 64-character lowercase hex SHA-256 is sent, as
`GET https://www.virustotal.com/api/v3/files/{sha256}` with the key in `x-apikey` (no redirects followed, 10-second
timeout, at most 1 MiB read, only `last_analysis_stats` and `last_analysis_date` used). Never a file, file name, path,
signer, device, user, or customer name.

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/virustotal` [admin] | `{enabled, has_api_key, tier: public|premium, per_minute, per_day, deny_at_malicious, review_at_malicious, review_at_suspicious, revoke_on_detection, deny_on_reputation_unavailable, usage: {today, minute, last_error, last_error_at, key_invalid}}`. Never the key |
| PUT | `/jit/virustotal` [admin] | The same fields (any left out keep their values) plus `api_key` (replaces it) or `clear_api_key: true` → as GET. Thresholds 1-100, quotas positive. A new key clears `key_invalid` and the back-off |
| POST | `/jit/virustotal/test` [admin] | Looks up the EICAR test file (counts against the quota) → `{ok, message}`. Without a lookup, `message` says what is missing: lookups turned off, or no API key saved |
| GET | `/jit/reputation/{sha256}` [view] | The cached Reputation (no lookup); `unavailable` with reason `not_looked_up` when there is none |
| POST | `/jit/requests/{id}/reputation/refresh` [approve] | Looks the request's digest up now (within the quota) → `{request_id, reputation}`, and updates the request's evidence |

Defaults: `enabled` true (lookups need a key as well), `tier` public, `per_minute` 4, `per_day` 500,
`deny_at_malicious` 3, `review_at_malicious` 1, `review_at_suspicious` 1, `revoke_on_detection` true,
`deny_on_reputation_unavailable` false.

**Reputation** (the evidence field `reputation`, beside `scan` and `signature`; the server fills it and ignores any
value the endpoint sends):

```json
{ "source": "virustotal", "state": "not_configured | pending | found | not_found | unavailable",
  "reason": null, "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 62,
  "last_analysis_at": "...", "fetched_at": "...", "link": "https://www.virustotal.com/gui/file/<sha256>" }
```

`reason` for `unavailable`: `rate_limited` (quota used up or VirusTotal answered 429; retried by the worker, oldest
request first), `invalid_key` (401/403; lookups stop and administrators are notified once until the key is replaced or
a lookup succeeds), `timeout`, `error`, `not_looked_up`. When a newer lookup fails, the previous `found` or
`not_found` answer stays (its `fetched_at` shows its age). `not_found` means VirusTotal has never seen the file: not
clean. `found` with no detections is not "safe".

Cache: 24 hours for `found`, 6 hours for `not_found`, 5 minutes after an error (a failed lookup is not repeated within
them). The quota counts lookups sent from
every server on the database over the last minute and the current UTC day. Within it, one client may use a quarter of
the day's lookups (at least 10) and one device a twentieth (at least 5); the last lookup of each minute is kept for
digests that published rules and enabled catalog items name (and the connection test), which the retry worker also
takes first; draft rules are not looked up. A technician's own lookups (refresh) are capped per day at a twentieth of
the day's lookups (at least 10). A request that policy already denies is not looked up.

Effects:

- At `deny_at_malicious` or more malicious verdicts the digest is a hard deny: requests are denied with
  `malware_detected` and the message "This program was flagged as malicious and cannot be run with administrator
  rights.", the digest goes into `hard_denies` of every policy bundle (`id: vt-<first 16 hex>`, `category:
  reputation_malicious`), and the grant issuer refuses it. Only an exception with `restriction: reputation_malicious`
  naming the exact digest lifts it (`POST /jit/exceptions`, jit.security). When a digest reaches the threshold, open
  requests for it are denied, unredeemed grants revoked, and with `revoke_on_detection` running leases are revoked with
  `urgent: true` and a critical alert on the device.
- At `review_at_malicious` malicious or `review_at_suspicious` suspicious verdicts (below the deny threshold): never
  automatic; support approval with the flag `reputation_flagged` (a request waiting for user confirmation moves to
  support approval, and technicians are notified of it like any new request).
- `pending` and `unavailable` change nothing unless `deny_on_reputation_unavailable` is on (then `scan_unavailable`).
- An automatic rule (`auto_approve`, `user_confirm`) naming a digest at the deny threshold cannot be published, and an
  automatic catalog item cannot be saved with one: `409` with `code: reputation_malicious`.

Lookups happen on each new request (the decision waits at most 5 seconds, then proceeds with `pending` and the
evidence is updated when the answer arrives), when rules or catalog items with digests are saved or published
(queued), daily for digests in published automatic rules and enabled catalog items, and on demand.

## Emergency controls, audit, mobile

| Method | Path | Notes |
|---|---|---|
| POST | `/jit/emergency` [security] | `{action, client_id?, device_id?, technician_id?, sha256?, reason}`. `halt`/`resume`: the device's scope if `device_id`, else the client's, else global (every client) → `{action, scope_type, scope_id, devices, delivered}`; halting sends the `halt` frame and revokes unredeemed grants; both sign a new policy revision for every affected connected device (the broker lifts a halt only from a newer signed policy with `halt: false`; offline devices get it when they report). `suspend_technician`/`resume_technician` (every client): refuses that technician's decisions and use, revokes their unredeemed grants and Technician Mode → `{action, technician_id, devices_notified}`. `block_digest`: everywhere or for `client_id`; denies pending and authorized requests for it and revokes its leases → `{action, sha256, requests_denied, leases_revoked, over_limit?, warning?}`. A block is never refused for size: when it may leave a client's policy over the 2 MiB a device can take, `over_limit` names those clients and `warning` says what follows (review W1T3-L2). The check measures the widest policy any device of the client could get, an upper bound, so the policy may still fit (review W1T3d-N3) |
| GET | `/jit/keys` [admin] | `{items[] {key_id, purpose: policy|grant, state: active|retiring|retired, replaces_key_id, created_at, retired_at, devices_pinning}, total}`, newest first. `devices_pinning` counts approved brokers that pin the key (for a retiring key, the devices holding back its retirement). No key material is returned |
| POST | `/jit/keys/{key_id}/retire` [admin, second factor] | Retires a retiring key now → `{key_id, purpose, devices_revoked}`. Brokers still pinning it can verify nothing the server signs any more: their keys are revoked (reinstall the module and accept the new registration) |
| POST | `/jit/keys/rotate` [admin, second factor] | `{purpose: policy|grant}` → `{purpose, old_key_id, new_key_id, sent}`. Creates a new key, sends every broker that pins the old one a `rotate` statement signed with the old key (again on reconnect), and keeps signing for each device with the key it pinned until it re-registers naming the new one; the old key is retired when no approved broker pins it. `409 rotation_in_progress` while an earlier rotation of that purpose is still retiring |
| GET | `/jit/audit` [view] | Filters `device_id, request_id, kind` (prefix); `full=1` verifies the chains on the page from their start and needs `jit.security` (or admin). Newest first; `limit` default 100. `{items[] {id, device_id, seq, client_id, request_id, kind, body, prev_hash, hash, created_at, device_name, chain_ok}, total, chains {device_id: ok}, full_verification {device_id: {verified_at, ok} or null}}` |
| POST | `/jit/mobile/enroll`, `/jit/mobile/push-test` | `501 {"error": "the mobile app is not available yet"}` |

Audit `body`: `{device_id, seq, at, kind, client_id?, request_id?, lease_id?, actor_type (technician|broker|system|rule),
actor_id?, actor_name?, data?}`. Broker `event` envelopes are kind `broker.event`, `task.change_receipt`, or
`lease.child_process` with `data {category, severity, message, pending_key, data}`. Each device has its own chain (device 0 for events without a device): `hash` =
SHA-256 of `prev_hash`, a newline, and the stored body. `chain_ok` is false when a row is missing, reordered, or
altered, or when a row's `client_id`, `request_id`, `lease_uid`, or `kind` column disagrees with its hashed body
(tamper-evident, not tamper-proof). Verification continues from the last verified point of each chain (re-checking
that row) instead of reading the whole chain each time; a worker verifies every chain in full at least daily (a failed
full verification is an `audit.chain_broken` event and a critical alert), and `full=1` does it on demand. Verification
records are append-only too. The rows cannot be updated, deleted, or truncated, and
decisions and grants are kept when their device or client is deleted. Technician actions are also in `/audit` with actions `jit.*`.

Event `kind` values (the `kind` filter matches a prefix, such as `lease` or `qr.`):

- `request.created, request.updated, request.confirmed, request.expired, request.canceled` (admin access turned off
  in the device's policy), `request.malformed, request.rate_limited, request.denied_digest`; `decision.recorded`;
  `grant.issued, grant.refused, grant.expired`
- `lease.starting, lease.active, lease.closing, lease.closed` (with `data.no_record: true` for a lease the device has
  no record of, `data.retired: true` for one the server closed when the module retired its key), `lease.cleanup_pending, lease.child_process, lease.presence_lost, lease.renew_requested,
  lease.revoke_requested`; `task.change_receipt`
- `techmode.requested, techmode.started, techmode.launch_confirmed, techmode.revoked`
- `qr.challenge, qr.refused, qr.approved, qr.denied, qr.wrong_code, qr.expired, qr.failed, qr.canceled, qr.account_created,
  qr.credential_released, qr.signed_in`
- `broker.registered` (with `data.after_retire: true` for a new key trusted after a retire), `broker.key_changed,
  broker.key_approved, broker.key_rejected, broker.key_revoked, broker.retired, broker.retire_refused` (with
  `data.reason`), `broker.unretired, broker.clock_rollback, broker.clock_behind` (the broker's `clock_behind` event: a policy arrived
  issued more than 5 minutes ahead of its clock, `data.data.behind_s`), `broker.rate_dropped, broker.event`; `policy.issued`; `keys.rotated, keys.retired`
- `rule.drafted, rule.changed, rule.submit, rule.approve, rule.publish, rule.archive, rule.items_bound, rule.items_unbound,
  rule.items_rehashed` (the upgrades under Rules), `rule.items_changed` (an item a restrictive rule names changed, or a catalog change touching it was refused or made); `catalog.saved,
  catalog.deleted`; `blocklist.profile_saved, blocklist.entry_saved, blocklist.entry_deleted`; `guardrails.changed`;
  `settings.changed`; `exception.created, exception.revoked`
- `emergency.halt, emergency.resume, emergency.suspend_technician, emergency.resume_technician,
  emergency.block_digest`
- `reputation.settings, reputation.malicious, reputation.key_invalid`

## Agent gateway (server side of `docs/jit-admin.md` sections 4.3 and 4.4)

- Envelopes signed by a changed key that is not accepted yet: only `register` and `state` are processed; anything else
  is acknowledged and dropped (a `retire` is also recorded as refused).
- Each device has a rate per envelope kind (per minute: `register` 10, `state` 30, `request` 60, `request_update` 120,
  `lease` 120, `login_challenge` 10, `login_state` 30, `techmode_request` 6, `event` 60, `retire` 6; unknown kinds share one
  `other` bucket of 30). Over it, an envelope that records work the server granted or the module's own lifecycle
  (`register`, `retire`, `lease`, `login_state`, `attempt`, `attempt_update`, `grant_state`, and a `request` the broker
  decided from signed policy) is neither stored nor acknowledged, so the broker resends it later; grants bound how many
  of those a device sends. Any other kind over its rate (what a user of the device can drive: a `request`,
  `techmode_request`, `login_challenge`, `request_update`, `native_attempt`, `event`, or `state`) is taken as seen,
  acknowledged, and dropped, so it cannot hold up the ordered stream behind it (review B-29): a dropped `request` or
  `techmode_request` is answered `request_state` `denied` `rate_limited`, a dropped `login_challenge`
  `login_challenge_state` `refused` `rate_limited`, and the first drop of a device in 10 minutes is recorded as
  `broker.rate_dropped` (`data.kind`, `data.seq`). A `register` signed by a key the server does not know takes from the
  same `register` bucket.
- What one device can make the server store is bounded, and what is over a bound is acknowledged and dropped, so the
  broker's outbox moves on: at most 10,000 broker `event` envelopes (and 32 MiB of them) a day (UTC; counted in memory,
  so a server restart starts the day over), then one warning alert for the day; at most 32 new leases a day that no
  grant, request, or Technician Mode lease accounts for, and at most 128 open leases at once, past which a new lease is
  told to end when open, not recorded, and raises the alert `jit:lease-cap`; Technician Mode requests at most
  `request_rate_per_hour` per requester and 3 times that per device an hour, counted apart from other requests and
  answered `denied` `rate_limited` past it. Device text that reaches an event is clipped first: the `data` of a broker
  event is decoded and each string cut to 1,000 bytes, lease IDs, grant IDs, and timestamps that are not what the
  contract says are cut to 64 and 40 bytes. An event whose stored body would hold a NUL character or an unpaired
  surrogate (text JSON allows and PostgreSQL's `jsonb` refuses) has them removed first; event lists read the stored
  text, so a row stored before that check cannot break them.
  Alerts raised from broker events use a fixed set of categories (`journal, cleanup, persistence, child_process,
  supervisor, service, integrity, clock, policy, rotation_refused, staging, account, native_process_watch_stopped, closure_mismatch, closure_unverified,
  journal_repaired, pipe_squatted, native_mismatch, envelope_too_large`,
  anything else `other`). A device has at most 20 open alerts caused by what it sends (event and lease alerts); past that one "too many alerts from this
  device" alert opens instead. Alerts the server raises on its own (key changes, presence, reputation) always open.

- `jit_up` frames from approved devices go to the jit package. A `register` from a new device is trusted on first use;
  a different key for a registered device is held as `changed_pending` (alert, no grants, unredeemed grants revoked)
  until `approve-key`. Envelopes are taken strictly in order: only the next `seq` is processed and acknowledged, so
  `ack` always means "everything up to here is stored". A repeated or older `seq` is acknowledged with the highest
  stored and ignored; one after a gap waits unacknowledged for the broker's in-order resend. A gap still open after 10
  minutes (a database restore lost envelopes the broker was told were stored) is skipped, with a `broker.seq_gap`
  event. An envelope whose processing fails is not acknowledged.
- `register` from the registered key (every broker start) updates version, OS, and capabilities and answers with
  `pins`, `key_status`, `halt` (only when halted), and the policy.
- `retire` (contract 4.3) is accepted only from the registered key of an `approved` broker with no pending key, with
  `reason: uninstall`, with an envelope `at` (RFC 3339) within 10 minutes of the server's clock (otherwise refused as
  "the retire is not recent": the key is deleted right after, so a withheld retire must not stay acceptable), and only
  while the device's policy is known to turn admin access off. Accepting it: the broker record becomes `retired`
  (`retired_at` set, `first_use_after_retire` true); waiting requests are canceled as under Turning admin access off;
  every issued grant is revoked; leases the server still shows `starting`, `active`, or `closing` are closed as
  unverified with `outcome.details` "The admin access module was removed while the server still showed this lease
  open." (event `lease.closed` with `data.retired: true` each; their requests close; one `major` notification names
  how many); open Technician Mode leases end; the `jit:supervisor` and `jit:presence` alerts resolve; event
  `broker.retired`; and the server sends `key_status` `retired` before the `ack`. A refused `retire` is acknowledged
  and recorded (`broker.retire_refused` with the reason); nothing changes. A repeated `retire` from a retired broker is
  acknowledged and ignored. A retire from a revoked key is refused like every envelope from a revoked key (not
  acknowledged).
- A retired record changes only through `register`. A new key, while the device's policy turns admin access on, the
  record has `first_use_after_retire`, and the key is not one a technician rejected, is trusted on first use: the
  record takes the new key (`approved`, `highest_seq` from the envelope, `retired_at`, `first_use_after_retire`, and
  the pending fields cleared, and what the server knew about the old installation reset: acknowledged policy, state
  reports, key approval), the event is `broker.registered` with `after_retire: true`, and the envelope is
  acknowledged. Otherwise (the policy turns admin access off or cannot be resolved, or a technician rejected a key
  held on the record since it retired) the new key is held as `changed_pending`, like any key change. The retired
  key's own `register` updates the record only while it still holds that key: a register from a key replaced
  meanwhile changes nothing and is not acknowledged (the broker resends it). The retired key itself registering again
  returns the record to `approved` (event `broker.unretired`; a pending rotation is sent with the answer) when every
  server key its `pins` name is `active` or `retiring` (an empty pin names none). When a pin names a key that is
  neither (retired while the module was removed, since a retired broker does not hold a key's retirement back, or
  unknown), the broker could verify nothing the server signs: its key is revoked instead, as for brokers that still
  pin a force-retired key (`revoked`, unredeemed grants revoked, `key_status` `revoked`, event `broker.key_revoked`
  with `reason` "still pinned a server key retired while the module was removed" and `key_ids`), and `retired_at`
  stays as it was. Other envelopes from a retired key are processed as
  from an approved one, but evaluation denies at the identity step ("The admin access module was removed from this
  device."), and its state reports no longer raise the supervisor alert.
- Grants echo the broker's `request` exactly: `operation.manifest_digest`, `sha256`, `arguments`, `working_dir`,
  `item_id`, `params` (the raw JSON as sent), and `requester` (`logon_id` as sent). A request whose digests are not
  lowercase hex, whose arguments exceed 8 KiB, or whose working directory exceeds 4 KiB or holds control characters is
  refused (`request_state` `failed`, `reason_code: bad_request`) rather than altered. A native request's command line
  has one limit instead, in its observation and its file evidence alike: Windows' 32,767 UTF-16 units, which the
  broker's parser takes whole (review C15).
- `evidence.scan.sha256` and `evidence.scan.file_id` (the content the scan covered) are kept as sent; a scan digest
  that is not lowercase hex is refused as above. A scan of other content than the evidence's `sha256`, or one that names no
  `scan.sha256` at all (review W1T3-N4, as the broker reads it), counts as no scan (`require_scan`, `deny_on_scan_unavailable`, a rule's clean-scan condition, and the `scan_unavailable` flag), except a
  detection, which still denies.
- `request_state.user_message` is null when the request has no message of its own, so the device keeps its own text.
- Device clock (review B-32): a `state` the approved broker sent online whose `clock.wall` is more than 5 minutes
  behind the server's time raises the moderate alert `jit:clock_behind` (`data.behind_s`), and an online `state`
  within 5 minutes resolves it. While the clock is that far behind, or the report was queued offline (`online` false;
  an online one follows), a reported clock rollback gets no automatic revision: the rollback block stays until the
  clock is right. A revision signed for any other reason still goes out, and the broker gives a policy issued more
  than 5 minutes ahead of its clock no offline age.
- The `halt` frame is only ever sent with `on: true`. A device that reports `halted` while no halt applies gets a new
  policy revision (at most once a minute).
- Policy bundles are rebuilt when anything that applies changes, re-signed with a new revision at least every 8 hours,
  after a clock rollback reported online by a device whose clock is not far behind (below), and when a `state` reports a revision above the last one sent (a database restore),
  and resent when a `state` reports an older revision (at most once a minute). A `state` that reports a revision above
  the last one sent marks the bundle in the same update that raises the revision sent, so if the pass that signs the
  new revision fails, the device is not counted current (review W1T3d4-N1). The worker marks a bundle signed 8 hours
  ago, and a pass signs again a bundle at most a minute short of that, so each such mark signs (review W1T3d4-N5).
- A change that lands while a bundle is being built is never lost, and never signed as the newest revision (Tier
  3d-4). Every change that marks a bundle for rebuilding bumps a generation of the device's configuration, in the
  change's own transaction where it has one. A pass reads the generation before the configuration; when the generation
  moved by the time it would sign, it signs, stores, and sends nothing and builds again (up to three times; then the
  bundle stays marked for the next pass, and the event `policy.build_deferred` is recorded with a warning in the
  server log, review W1T3d4-N3). A device holds a current policy only when it acknowledged exactly the
  revision the server last signed for it, that bundle was built from the current generation, and no rebuild is
  pending; until then grants wait as for any rebuild. A device that reports a newer revision than the server sent (a
  restored database) is not current, and gets a new revision.
- A change saved through the API whose bundles cannot be marked answers with an error, although the change itself is
  saved. Any change that cannot mark them, from the API or in the background, marks every bundle on the next worker
  run, until that succeeds (review W1T3d4-N2).
- Rules and guardrails can be scoped to a folder, so moving devices between folders marks their bundles: a move of
  one or more devices, a placement by the folder template, a folder moved to another parent (every device under it),
  a folder deleted with its devices moved up, and a device update (`PATCH /rmm/devices/{id}`) that sets `folder_id` or
  `client_id` (review W1T3d4-L1), each in the change's own transaction. An inventory report that changes the device's
  `is_virtual` marks it too: whether a rule works offline depends on it (review W1T3d4-N4).
- A device update that moves the device to another client also ends what it holds under the old client, in the same
  transaction (contract section 6, "Device moves"). Its open requests are canceled and its unused approvals revoked
  (`reason_code: device_client_changed`, `user_message` saying the device moved, and the request flag
  `device_client_changed`). Its unredeemed grants are invalidated and revoked, its open Technician Mode leases end
  (`end_reason: device_client_changed`), and its open leases are asked to end (not urgent, with the `revoke_reason`
  "this device was moved to another organization", the phrase the device shows the user). A lease first reported
  after the move from an approval of the old client is asked to end the same way (review W1P3-N1), and a request or
  approval of the old client stored while the move committed is ended by the worker pass within a minute, with the
  same reason and flag (review W1P3-N2), and a lease of the old client stored then is asked to end by it (review
  W1M-N1). The event `device.client_changed` records the old and new client and how
  much ended. A `PATCH` that names the client the device already has, or only another folder of it, only marks the
  device. Frames the device sends on a connection opened before the move are recorded under its new client. The
  folder is checked against the device's client under its row lock (review W1P3-N4).
- A register by the approved key stores its capability report in the same transaction as its version, OS, and
  contract, so nothing reads the new build with the old build's report. A key trusted on first use after a retire
  starts from a report that certifies nothing until its own is stored, as an accepted key does (review W1B1-N1).
- While the server cannot load a device's configuration (a rule, guardrail, blocklist entry, or setting it cannot read,
  a stored route override naming a route the server does not know included, or a failed query), it cannot build that device's bundle, and its own evaluation and grant issuing fail. The device
  then gets the bundle it holds with no automatic rules, offline rules included, signed as a new revision
  (`policy.issued` with `data.fail_safe: true`): it keeps its hard denies and settings and approves nothing by itself.
  Its `halt` is `true` when a halt applies now, even when the bundle it held said otherwise (review W1T3-L1), and when
  whether a halt applies cannot be read either (review W1T3d-N2).
  A local approval that reaches the server meanwhile is taken back (`revoke`, `scope: request`). The device's alert
  `jit:policy_config` (major) opens, and the bundle stays marked for rebuilding, so the full bundle follows on the next
  pass once the configuration loads, and the alert is resolved (WS2 security review N5). When not even the fail-safe
  bundle can be built (the device was never sent a bundle, or signing fails), the bundle stays marked as well, so the
  next pass tries again (review W1T3-N2). While stored settings cannot be read, only an administrator can save
  settings (`409 settings_unreadable` for anyone else), so the fix stays possible. A stored level that is not a JSON
  object is answered the same way, and an administrator's save replaces it with the keys sent (review W1T3-N8).
- A device's signed policy statement is at most 2 MiB (base64 makes it 2.67 MiB inside frames and files that every
  hop after the server caps at 4 MiB). A change may leave a client's bundle at most 1.80 MiB (90% of that), so what
  only a build adds still fits. A change that would leave it larger is refused with `400` and a message naming the
  client and the size: saving a catalog item or a blocklist entry, enabling a blocklist profile, and publishing a rule.
  A change that makes a bundle already over 1.80 MiB smaller is accepted, so the fix stays possible (review W1T3-N1).
  The check builds the bundle of the client's widest device in the change's own transaction, before and after the
  change, as an upper bound of every device's (review W1T3-L2): every rule of the client in scope whatever folder or
  device it names, rules whose `effective_from` is still ahead, rules a conflict keeps out of the bundle, rules that
  need a scan counted as if scans were required, digests VirusTotal flags kept in, and each deny rule's message
  counted with the client's `denied_text`. A global change checks every client that has a module, twice. A
  configuration that does not load is left to the fail-safe bundle rather than refused. What no save the server checks
  can catch (a digest VirusTotal flags as malicious, which joins every bundle's hard denies; an emergency digest block,
  never refused; a settings change; two saves at once that each fit alone) is caught when the bundle is built: it is
  not sent, the device gets its current policy without automatic or offline rules, signed as a new revision
  (`policy.issued` with `data.fail_safe: true`), or when even that is too large, the bundle it holds without them, with
  `halt` set from the halts that apply now (review W1T3-L1). The alert `jit:policy_size` (major, with `bytes` and
  `limit`) opens, grants wait for a current bundle meanwhile, and the alert is resolved once a bundle within the limit
  is sent. While a device's bundle is too large, its `state` reports rebuild it at most every 5 minutes; a change, a
  connect, or a register rebuilds it at once (review W1T3-N7). Meanwhile a device whose `state` shows it behind gets
  the bundle it was last sent again, at most once a minute, without a build (review W1T3d-N1).
- A device whose approved module reports a `policy_status` other than `ok` for more than 2 minutes in a row opens the
  alert `jit:policy` (major): from its next `state`, or from the server's own check when the device has gone quiet. The
  alert quotes the status when it is a reason code (lowercase letters, digits, `_`, `.`, `-`) and says `not ok`
  otherwise. An `ok` report resolves it. A device that refused an authentic newer bundle reports its revision as
  `policy_refused_revision` (kept in `last_state`; delegation item 103) and keeps `policy_status` at the refusal, so
  this alert covers it. Reports signed by a key still waiting for approval change nothing; a module
  that needs an update is sent no policy, so its report resolves the alert and raises none; a retired module raises none,
  and retiring it resolves the alert (review W1T2-N1). The 2 minutes start again when a new key is accepted or a retired
  record is approved again: a streak counted under the old key never opens the alert at once.
- An automatic rule goes into a device's bundle only when the server would decide the same way there: exact identity,
  no requester or strict-descendant condition, task rules only with `match.item_id` (never by digest alone), no digest
  VirusTotal flags at the review threshold or worse (such digests are left out of the rule), and no other rule in force
  that could match the same artifact (same digest or item, or any publisher rule) and is a deny, a security review, an
  automatic rule with a different outcome, or an override of it. Deny rules naming exact digests for everyone (no
  requester or argument condition) also put those digests into `hard_denies` (`id: r-<rule id>`, `category:
  rule_deny`).
- Bundle automatic rules carry the rule's `working_dir` (null when the rule names none; review C19). They
  carry `until` (RFC 3339) when the rule has `effective_until`, and bundles are rebuilt within seconds of a rule's
  `effective_from` or `effective_until`.
- A grant is queued to the device while the issuer still holds the device's broker row, so a revocation of it is
  always sent after it.
- Grants never exceed the settings of the bundle the device acknowledged (`app_max_s`, `login_max_s`,
  `techmode_max_s`, `redeem_s`, `qr_logon_s`, `closure_grace_s`), so a maximum raised since then cannot produce a
  grant the device refuses.
- Revocations resent at reconnect keep their `urgent` flag. Every connect and every register sends again everything
  that takes access away (review W4T3-L1), whatever the state of the broker's key (review W1T3d-N4: a broker applies a
  revoke whatever its key status, and one whose changed key is held keeps running the leases it holds): the revokes of leases not yet answered, of grants the server took back that
  are still valid (not those the device reported void), and of local approvals the server took back in the last day
  (`scope: request`; at the settings' maximums a lease can outlast that day by an hour, and a lease the device
  reports under such a request gets its own lease revoke, repeated without a cap, review W1T3d-L1). They go first, then key rotations and the policy, then unredeemed grants and the questions about
  grants past `redeem_by`, and last where open approvals stand (review W1T3-N5), so a queue that overflows drops what
  grants rather than what takes away. Agents from WS4's b716b99 on queue 4096 frames or 16 MiB for the broker and
  reconnect when that overflows; older agents queue 64 frames and drop past them. Until the lab devices run the new
  agent, the resends keep the caps chosen for 64 frames: at most 32 grant revokes (the latest valid first), 8 local
  approvals taken back (the newest), and the 16 newest open approvals. Lease revokes are not capped.
- On agent connect (`hello.capabilities` includes `jit`): `key_status`, `pins`, `halt`, the revocations, key rotations,
  the policy, unredeemed grants, grant questions, and open approvals, in that order. Not sent again: `revoke` with
  `scope: technician` (a suspension also marks the technician's leases for revoking, takes back their grants, and
  revokes their open approvals; those lease and grant revokes are sent again, and an attempt on a revoked approval is
  refused), `revoke` with `scope: all` (revoking the module's key also sends `key_status: revoked`, sent again at
  every connect, on which the broker closes every lease and refuses everything), and `request_state`,
  `attempt_state`, and the sign-in challenge frames, which only end something that grants nothing by itself.
- `login_challenge_state` ends a sign-in challenge on the device: `refused` (with `challenge_id: null`) when the
  server will not serve a `login_challenge` (reason codes `policy_denied` for QR sign-in off in the JIT settings or the device's RMM policy, or an unhealthy device,
  `enforcement_unavailable` for a device without QR sign-in or a refused platform, `halted`, `malware_detected`,
  `authentication_required` for an unaccepted key, `bad_request`) or when the grant issuer refuses an approved
  challenge (its refusal code); `denied` when a technician denies it (`policy_denied`) or after five wrong match codes
  (`authentication_required`); `expired` (`expired_grant`) when it runs out unapproved. A repeated `login_challenge`
  for an ended challenge gets its state again. Each is also an event (`qr.refused`, `qr.denied`, `qr.expired`).

## Contract 2 (design v2)

What design v2 changed (`docs/jit-admin.md` D22 to D31 and sections 5.2, 7, 11, and 12); the server runs nothing
else. Field values come from `server/internal/jit/wire` and `web/src/pages/jit/contract.ts`. Records written by
earlier builds keep the values they were written with.

**Requests.**

- Rows gain `route`, `decision_state` (null before a decision), `redeem_until`, `next_action`, and for the native
  route `evidence_class`. A native approval is used by a prompt, never by Run now: while one of the request's attempts
  is open (`observed`, `verified`, `waiting`, `ready`), `next_action` is `wait`; once none is open and the approval is
  still redeemable (its prompt closed), it is `restart_program` (contract 11.6). A lab run read `run_now` there. `state` uses the contract 2 request states: `approved` replaces `authorized`, and the
  execution states (`starting`, `active`, `closing`, `closed`, `cleanup_pending`, `failed`) move to attempts and
  leases. A decision taken back is `decision_state: revoked`; the flag `local_decision_revoked` stays.
- Rows' and records' `attempts` (before design v2: how many times the user asked; the broker joins identical requests) is
  renamed `ask_count`, and so is the sort key, so `attempts` names only the record's list of attempts below.
- `source` gains `elevation_provider` for a native request; the server sets it from the route. A hand-off request
  (section 11.9 of `docs/jit-admin.md`) keeps `session_ui`.
- The record gains `decisions[]` with `state`, `redeem_until`, `slot_id`, `route`, and `limits`; `attempts[]`
  `{attempt_id, decision_id, route, state, manifest_digest, intent_id, grant_id, lease_uid, reason_code, created_at,
  expires_at}` (a local automatic approval's own attempt is `local:<local_id>`, with no decision and no grant; an
  `attempt_update` whose `local_id` names no request is recorded only as the event `attempt.update_unknown`); and for the native route `native {prompt_id, evidence_class, class_reason, observation, host,
  requester_basis, initiator, sent_by_user, continuation_if_approved}`. `continuation_if_approved` (`auto` or
  `user_yes`) is what the grant would say if the request were approved now: `auto` only while the client's
  `native_auto_continue` is `on`, the device reports `continuation: auto` for the route, and `sent_by_user` is true.
  `observation` is what the prompt showed: `{read_at, reader, kind, program_name, publisher, publisher_verified,
  origin, path, arguments, clsid, details_opened}`, with `kind` the prompt kind (`program`, `installer_package`,
  `com_class`, `packaged_app`, `unknown`) and `arguments` in the evidence's shape (`exact`, the command line exactly as
  read, only with `jit.security`; a character in it that does not show is displayed as its code point,
  `docs/jit-admin.md` section 11.3). A native `evidence_class` is `displayed` or `unidentified`, never `identified`.
  `class_reason` is never null for a native request: `path_not_shown`, `path_unparsed`, `file_unreadable`,
  `location_user_writable`, `publisher_inconsistent`, `command_line_incomplete`, `not_a_program`, `not_a_file`,
  `layout_unknown`, or `details_not_read` (the first check that failed), or `location_from_requester` (the file the
  prompt's location line names passed every check; the requesting program supplied that line, so it does not say
  which file Windows starts). `details_not_read` (class `unidentified`, `docs/jit-admin.md` delegation item 107): the
  broker read no details line from the prompt, for any reason, so `evidence` is null, `observation.kind` is `unknown`,
  `path`, `arguments`, and `clsid` are null, and the name, publisher, publisher marker, and origin are as read
  (`docs/jit-samples/up-request-native-details-not-read.json`). The server also treats as `details_not_read` a native
  request with no evidence, no path, no class ID, and `details_opened` false, whatever class and reason it names, and
  so a prompt reported `displayed` with no location read (`observation.path` null or blank, whatever `details_opened`
  says) or with the reason `details_not_read`. An `unidentified` prompt with `layout_unknown` keeps it (it comes
  first), and so does a `com_class` prompt (its kind refuses it). The server records the request so, and its trace
  says what was reported; a broker that still reports such a prompt `displayed` has its attempt refused as
  `evidence_changed` when it redeems an approval, because the approval was for an `unidentified` prompt.
  The server checks a `location_from_requester` again and records the first check that fails instead. It reads
  `command_line_incomplete` whenever the displayed arguments are not the exact ones, a run of spaces between arguments
  included, which is stricter than the broker (the class decides only who may approve).
  A native request's `evidence` is the file the broker opened, whatever the class, and null when it opened none; hard
  denies, the blocklist, and the scan apply to every request that has it, and the class and `class_reason` decide only
  who may approve (`docs/jit-admin.md` D28). `evidence.location.owner_allowance` (absent never counts as `false`) is
  true when `protected` holds only because the file's own trusted owner may write it; `location_from_requester` needs
  it false. The evidence keeps what the broker sent: `signature.revocation` `revoked` stays `revoked` (an unknown value
  reads as `not_checked`), and `posture.quarantined` stays null when the broker could not tell (only `true` denies).
  `grants[]` gain `attempt_id`,
  `slot_id`, and `route`, with states `issued`, `consumed`, `invalidated`, and `expired` (earlier builds' `redeemed`
  and `revoked`).
- `decide` with `approve` records the decision and answers `{request, decision_id, decision {state, redeem_until,
  slot_id, route}, grant_state: "none"}`: the grant is issued when the device sends an attempt after the decision (Run
  now, or for the native route the broker's attempt for the prompt that is still open), not at approval. An
  `unidentified` native request, whatever its `class_reason`, can be approved only while the `native_unidentified`
  setting is `technician`, only by a technician with `jit.security` (its `approve_needs_security` is true), and only
  with `acknowledge_unidentified: true` in the body (its evaluation's `notices`, in `eval_result.notices`, include
  "Any other Windows prompt on this device that Admin Access cannot read either, for this user in the same sign-in,
  can use this approval until it expires: nothing was read from this prompt to tell them apart.", or for
  `details_not_read` "Any other Windows prompt on this device that shows this name and publisher, and whose details
  Admin Access does not read either, for this user in the same sign-in, can use this approval until it expires.", and
  always "Admin Access does not know what kind of prompt this is (it may elevate a COM object or run an installer),
  which file Windows will start, or its command line. No blocklist or scan ran, and the program Windows starts cannot
  be compared with anything read from this prompt."; the decision's internal note records them as acknowledged;
  `docs/jit-admin.md` section 8 and delegation item 107); a `displayed` one only while `native_displayed` is
  `technician`, or its `class_reason` is `location_from_requester`. Two more acknowledgments are required in the body, each refused
  with `400` when missing: `acknowledge_no_verified_publisher: true` for a `displayed` prompt whose
  `observation.publisher_verified` is not true (a null, the marker not read, included), and
  `acknowledge_publisher_inconsistent: true` when `class_reason` is `publisher_inconsistent`, which a null
  `publisher_verified` never causes on its own (`docs/jit-admin.md` delegation item 88; its section 8 has the
  sentences the technician acknowledges). A `com_class` prompt cannot be approved on the native route, and no native
  request can be approved while its device's native route is held (`409 native_route_held`, below). Automatic rules
  do not approve native prompts: such a request waits for a technician, its `trace` has a `rule` step with result
  `downgraded` and detail `native_auto_rules_off`, and the request page shows that reason. A native approval sends
  `continuation` (`auto` or `user_yes`), the value of `continuation_if_approved` the dialog showed; the grant says
  `auto` only when that and the current value are both `auto`, and a missing value counts as `user_yes`. The
  answer's `continuation` says which one the grant carries.
- While a decision is redeemable, the same request again (same fingerprint, route included) attaches to it: no new
  row, no new notification, the same ticket.

**Leases.** `state` is `starting`, `active`, `closing`, `access_closed`, or `closure_unverified`. Rows gain `route`,
`renew_max_deadline` (see the lease row above), `access {checks[], closed_at}`, `disposal {state, steps[], updated_at}`,
`nothing_compared`, and for the native route `exchange` and `workload` (`docs/jit-admin.md` section 4.3).
`nothing_compared` (null for other routes) is true for a native lease whose first process is compared with nothing,
so no `native_mismatch` can come from it: the prompt is not a `program` prompt, or the broker held no file for it (the
request carries no opened file: `sha256` empty, as for every `unidentified` prompt), or the broker's warning
`native_first_process_not_compared` names the lease. A native lease that reports
`exchange: null` ended before its exchange
was prepared (making the account failed, or a close, revoke, halt, or route change came first), so no credential left
the broker: it is recorded with its account and its closure, `closure_unverified` included, like any other lease. Such a
lease never reached `active` and never ran a workload, so one reported `active`, or with a `workload`, while `exchange`
is null is malformed (review T2N1). A lease on any other route that reports an exchange is malformed. `GET /jit/leases` takes `access=unverified` (leases in
`closure_unverified`) and `disposal=open` (disposal neither `complete` nor `not_required`); the `cleanup=1` alias is gone.
`GET /jit/summary` returns `closure_unverified` and `disposal_open`; `cleanup_pending` is gone. `POST /jit/leases/{id}/renew` works on a native lease under the same rules as an app lease
(`approve`, `app_max_s`, and the decision's maximum). It extends only the deadline of the work already running, never
re-enables the account or releases a credential, and is refused with `409 grant_refused` once the lease is closing or
its workload has ended, and with `409 native_route_held` while the device's native route is held. Alerts:
`closure_unverified` is major, and critical when a check failed or the account is `enabled` or `unknown`
(`account.state` adds `unknown`, stored as the device sent it: the device could not confirm the account is disabled; a
value outside the list is stored as `unknown`, on the lease and in the temporary account list); an admin access
alert open for the same device and key at a lower severity, a lease's included, is replaced when a later report is
more severe, so the new text shows and someone is notified (review W1T3a-L2): it is resolved and the new one opened in
one transaction, which keeps its ticket link (review W1T3d2-L2). A raise that finds nothing open, or an open alert
that is not less severe, is one statement with no transaction (review W1T3d3-N3). While the device is in maintenance mode or not
approved nothing is replaced or opened, so the open alert stays; a less severe report leaves it as it is; a disposal backlog is minor and becomes major after 7 days; `native_mismatch` is
critical; `sign_in_failed`, `credential_unused`, `credential_dropped`, and `sign_in_unobserved` are events. Only a 4625
whose caller process is the verified host marks a release `failed`; a 4625 for the account from any other caller is the
event `native_foreign_sign_in_failure` (warning) and changes nothing, and a sign-in seen after `failed` makes the
exchange `authenticated` with the event `native_sign_in_after_failure` (warning). The 4625 of logon type 11 with status
`0xC000010B` that every good native release logs is normal and is never counted as a failed sign-in. The outcome comes
from the account's logon session; security-log events only confirm it, because audit policy can turn them off.
`exchange` adds the states `dropped` and `unconfirmed`, and `workload` adds `no_process` (completion unknown);
`workload.first_process.matches` compares the first process with the file the broker held for any program prompt,
whatever its class. It is null where no file was held: nothing is compared, and when the lease's first process is
recorded the broker raises the event `native_first_process_not_compared` (warning; details `lease_id`, `pid`,
`prompt_kind`, `evidence_class`, `class_reason`: no image path), at most 10 in 10 minutes, every one in its log. It is also null where the first
process ended before the broker could open it while nothing of the account still ran, which raises the event
`native_first_process_unseen` (warning); with something of the account still running, that is a mismatch. At lease close
the broker also raises `native_first_process_unseen` once for a `program` prompt whose file was held, when no process of
the account was ever seen and its sign-in was seen or could not be ruled out (a lease a watch gap closed in a round that
could not read the sessions); `workload` stays `no_process`, or is `terminated` with `reason_code:
enforcement_unavailable` when a watch gap closed the lease (`docs/jit-admin.md` delegation items 80 and 90). It is never
raised for `installer_package`, `com_class`, or other prompt kinds. `native_mismatch` applies to every program prompt
whose file was held. On a mismatch the broker ends the account's processes at once, the lease's `workload` is
`terminated` with `reason_code: native_mismatch`, the lease and the alert say "A different program ran as administrator
on this device before it was ended. Check the device.", the alert's data carries the path and SHA-256 of what ran, and
the decision is spent (`docs/jit-admin.md` section 11.5). `workload` gains `reason_code` (optional, a reason code saying
why the workload reached its state, for example `native_mismatch` with `terminated`). `workload.first_process` is `{pid,
image, created_at, matches, sha256?}`: `sha256` is the hash of the image that ran, filled by the broker whenever it can
read the image. When it is absent the server accepts the lease report and the page shows the hash as not reported.

**Native route hold.** A `native_mismatch` holds the device's native route: the server answers every native request from
that device with `request_state` `denied` and `reason_code: native_route_held`, issues no `native_release` grant to it,
refuses to approve its waiting native requests (`409 native_route_held`), and refuses to renew any native lease on it
(`409 native_route_held`), until a technician with `jit.security` clears the hold. When the hold is set, it also ends
what is already open on the device's native route: each open native approval is revoked (a `decision` frame with
`state: revoked` and `reason_code: native_route_held`), a grant already issued for one is taken back (`revoke`), and
the device's waiting attempts end with that reason (`attempt_state` `canceled`). Each `native_first_process_unseen` on
a program prompt raises a major alert (`jit:native-unseen:<device>`), and a second one on the same device within 7 days
holds the native route too (a watch gap that closes a lease right after its release counts the same way,
`docs/jit-admin.md` delegation item 86) and raises the critical alert `jit:native-unseen-repeated:<device>`. Each lease
counts once, and a warning the server cannot place (a lease it does not know, or a prompt of kind `unknown`) counts as
one on a program prompt. `GET /jit/devices/{id}` returns `native_hold`: null, or `{since, reason, request_id?,
lease_id?, image?, sha256?, alert_id?}`, where `reason` is `native_mismatch` or `first_process_unseen_repeated`, `image`
and `sha256` are what ran, and `alert_id` is the alert that set it. Clearing needs a note, is audited
(`jit.native_hold_clear`), and records the event `native.hold_cleared`; the alert stays open until it is resolved as
usual. Decided by the coordinating session under delegation (`docs/jit-admin.md` delegation items 68, 75, 85 and 86).

**Rules.**

- A rule gains `routes`, the routes it covers (an empty list covers none). Existing rules get the routes their kind
  covers today (`app` and `techmode_launch`: `managed_launch`; `task`: `fixed_task`) and never `native_uac`, which
  only an editor adds; that revision then needs approval and publication like any other. The list governs only the
  actions that can lead to approval (`support_approval`, `user_confirm`, `auto_approve`): `deny` and `security_review`
  rules apply to every route their kind can take (`app`: `managed_launch` and `native_uac`), whatever they list,
  because a deny beats everything (D29).
- `match.signer_thumbprint` takes SHA-256 thumbprints (64 hex characters) only on rules that can approve.
- An automatic approval (`auto_approve`, `user_confirm`) whose match rests on the publisher (a signer match) needs
  `evidence.signature.revocation` `good`. With `offline` or `not_checked` the request waits for a technician with the
  flags `auto_blocked` and `revocation_unconfirmed`, and its `trace` has a `rule` step `downgraded` that says why. A
  match on the SHA-256 digest alone does not depend on revocation (`docs/jit-admin.md` D28). Automatic rules do not
  apply to the native route.
- `working_dir` (string; review C19) is the working folder an `app` or `techmode_launch` rule that can approve allows
  besides the program's own. A rule that names none has no `working_dir` key in the record (an empty string or null on
  save means none), so its content hash is unchanged. On save the server normalizes it like `match.path` and refuses
  (`400`) anything that is not then a full drive-letter folder path, and refuses it on `deny` and `security_review`
  rules and on task rules. The device also refuses a folder its user can write to or one on a removable disk. A rule
  allows a request without a working folder (it runs in the program's own folder) and a request that names the same
  folder as the rule (ASCII case ignored), as the device compares them (review W1T3a-L3). So a rule without
  `working_dir` allows only the program's own folder. The folder is not part of matching (review W1T3d2-L1): every
  rule that matches the program applies with its action and its limits, whatever folder the request names. An
  `auto_approve` or `user_confirm` rule that does not allow the requested folder counts as `support_approval` (the
  trace says why), as one that does not match by exact identity does. So a request that names a folder is approved
  without a technician by the server's combined online evaluation only when every matched rule that can approve allows
  that folder: two automatic rules for one program, only one naming the folder, send it to a technician there. Both
  rules go into the bundle, so the device can approve such a request by itself under the rule that names the folder,
  and the server lets that approval stand (review W1T3d3-N2); no limit is lost, since the two rules have the same
  outcome. A local approval stands only when the rule it names allows the folder. `deny` and `security_review` are not affected by folders. It goes into the bundle as the
  automatic rule's `working_dir` (null when the rule names none).
- Restricting rules match broadly: a `deny` or `security_review` rule that names a signer, by `signer_subject` or
  `signer_thumbprint`, matches `evidence.signature` whenever the signature carries that signer, whatever its `state`
  and `revocation` (`trusted` with any revocation, `invalid` with a revoked certificate included, `untrusted_root`). A
  revoked certificate is when such a rule matters most. Rules that can approve keep the test above
  (`docs/jit-admin.md` D28, delegation item 77).
- `match.path` (string or null, default null; D29) is the file's exact full path. On save the server normalizes it
  (forward slashes become backslashes; a `\\?\` prefix and a trailing separator are removed) and refuses (`400`)
  anything that is then not a full drive-letter path (`C:\...`), has a `.` or `..` component, or contains `*` or `?`.
  Evaluation compares it with the evidence's `path_final`, ignoring case; it narrows a rule and never matches alone.
  `deny` and `security_review` rules refuse it, so a restriction never narrows to one location. An automatic rule
  (`auto_approve`, `user_confirm`) that lists `native_uac` must set it (D28, gate review H24): the server refuses to
  save one without it, and neither the server nor the broker approves a native prompt on a rule without it. It goes
  into the bundle as `match.path`. Automatic rules do not apply to the native route (gate condition C1, permanent
  while the prompt is the only source of the program's identity), so it decides nothing there now.
- A rule drafted from a request gets `pilot_until`, `pilot_rule_days` after it was drafted; past that it is out of
  force unless a later revision was approved and published (event `rule.pilot_expired`). `pilot_until` is a field of
  the rule row and record, never of `body`: only the server sets it, when it drafts the rule, and clears it when a
  later revision is approved and published. Editors cannot set it. No bundle entry's `start_by` is later than it.
- Offline rules gain `offline_max_launches` (default 10). Their bundle entries carry `start_by` (the earlier of the
  rule's `effective_until` and the bundle's issue time plus `offline_max_policy_age_s`), `finish_by` (`start_by` plus
  `offline_max_lease_s`), and `max_launches`.
- Evaluation follows `docs/jit-admin.md` D29: the `conflict` result and the `conflict_result` setting are retired.
  The settings document no longer has `conflict_result`: `GET /jit/settings` does not return it, stored values are
  dropped, and `PUT` refuses it like any unknown key (`400 unknown setting`).

**Settings.** New keys, with the defaults in `docs/jit-admin.md` section 7.2: `attempt_grant_s` (1-60; the `redeem_by` of a
grant that redeems an attempt (a launch, a task, or a native release) never exceeds the value in the bundle the device
acknowledged, which it enforces; sign-in, unlock, Technician Mode, and renewal grants use `redeem_s` and `qr_logon_s`),
`native_wait_s` (30-105, default 100; more is refused, because Windows closes the prompt about 122 seconds after it
opens, or after the last input (pointer movement included); the wait is advice, never a safety control), `native_auth_s`, `native_quiet_s`,
`native_unidentified` (`deny` or `technician`), `native_displayed` (`technician` or `deny`; `deny` refuses a
`displayed` prompt unless its `class_reason` is `location_from_requester`, which makes sure the blocklist and the
scan ran on the named file but does not stop a program that names one file and starts another),
`native_auto_continue` (`off` or `on`), `native_other_providers` (default `false`; `true` allows the UAC prompt route on
devices with other products' credential providers that are validly signed and that only administrators can change, and
only an administrator can turn it on), `presence_loss_close_techmode_s` and
`presence_loss_close_login_s` (0 is off), and the server-only `pilot_rule_days`. For non-administrators,
`native_unidentified: technician`, `native_displayed: technician`, `native_auto_continue: on`, a presence-loss value
of 0, and any longer time count as looser. The settings page says plainly that with `native_auto_continue` on,
approved work starts without a second Yes.

**Capabilities.**

| Method | Path | Notes |
|---|---|---|
| GET | `/jit/capabilities` [view] | Filters `route`, `state`, `reason`, `client_id`. `{items[] {device_id, device_name, client_id, client_name, matrix_rev, proto, module_update_required, module_refusal, routes {<route>: {state, reason, adapter_rev, auto_rules, acceptance_tested, automatic {available, reason}}}, updated_at}, total, inactive_rules[] {rule_id, name, route, devices, reasons[]}}`. For a technician limited to selected clients, a rule for every client is named only "A rule for all clients". `acceptance_tested` is a boolean for `native_uac` where it is `certified`, else null; anything but `true` means the acceptance tests have not run on that Windows release. `501` until the capability work lands |

`automatic` is derived by the server, so a later contract that changes it needs no web release: `available` is true
when the route is `certified` and automatic rules can approve on it, which is never for `technician_login` or
`native_uac`. When it is false, `reason` is the route's own reason, `native_auto_rules_off`, or `not_applicable`
(`technician_login`). The server reads the native route's `auto_rules` as `off` whatever the device reports.

`GET /jit/devices/{id}` returns the capability report v2 as `capabilities`, with `automatic` added to each route as
above, adds `capabilities_history[]`, `proto`, `module_update_required` (true while the broker has not registered
with `proto: 2`, or is a lab build the server refuses), `module_refusal` (why the device is issued nothing whatever its
policy: `update_required`, `lab_build`, or null), `lab_build` (the stored report is a lab build's), and
`lab_builds_allowed`, and `module` gains `elevation_provider`. `rmm_policy` gains `native_uac`.

**Agent gateway.** New envelope kinds and their rates are in `docs/jit-admin.md` section 4.3. A broker that registers
without `proto: 2` needs an update (D31): it is issued no bundle, grant, or decision, and its capability report is not
read (every route shows reason `update_required`). Its key is kept as for any broker, it is sent `halt` while
approved, its waiting requests and open approvals end with `reason_code: update_required`, a request or attempt it
sends is answered `update_required`, and a lease it reports as open is revoked (event `lease.update_required`). Every
lease the server holds open for the device (`starting`, `active`, `closing`), and every lease whose closure is
unverified that closed in the last 6 days and is not settled as no-record (review W1T3d-L3: the broker keeps a
closure it verified for 7 days from its own close, and a settled one has nothing left to report; the close is the one
the device reported, review W1T3d3-N4, with a day in hand for the clocks), is asked to end when the broker turns
and at each register while it needs an update (`revoke`, urgent,
event `lease.revoke_requested` the first time; a lease already asked to end keeps the reason it was asked with, and is
made urgent). The revoke is repeated at every connect and register until the updated broker reports the lease, so its
answer settles the row (reviews W1C-L2, W1T3-N6). A failure to end the waiting requests does not hold back the
revokes, and the next register tries again. What it is still sent is unsigned (`key_status`, `halt`,
`revoke`, `request_state`, and the server's pins at connect and at key acceptance), plus a key rotation made while it
pins the retiring key: signed by the key it already pins, granting nothing, and needed before that key can retire. The
event `broker.update_required` is recorded when such a broker first registers, when it was on contract 2 before, and
when its version changes; the device's tab shows `module_update_required: true`. A different key held for the device
keeps the contract and the capability report of its last register: each register of the held key refreshes them, and
accepting the key adopts them, never the old installation's (reviews W1C-L1, B1). A key held before the server kept
its report certifies nothing until it registers again.

**Lab builds (review B1).** A broker built with the `lab-certification` feature certifies the capability matrix's
candidate rows, and its capability report says so: its `matrix_rev` carries `-lab` (for example `2026.12.2-lab`). The
server refuses such a broker unless it runs with `KAJIGGER_JIT_ALLOW_LAB_BROKERS=1`, which only the lab server sets
(`1` or `true` is on; empty, `0`, or `false` is off; any other value stops the server at startup). A refused lab build is
handled like a broker that needs an update: its report is stored and shown with its `matrix_rev`, but every route
shows reason `lab_build`; it is issued no bundle, grant, or decision; its waiting requests and open approvals end with
`reason_code: update_required`, the code the broker is sent, since a release build replaces it; its grants are
revoked, its leases are asked to end, and an approved one is sent `halt`. This happens at each register, when a
technician accepts its key, and at each connect, so a broker refused since it last registered (the setting turned off
and the server restarted) loses what it holds when its agent reconnects. The major alert `jit:broker-lab-build` is
raised, and the event `broker.lab_build_refused` is recorded when the device turns into a refused lab build. The alert
resolves at the next register as a release build, or once lab builds are allowed, when a technician accepts a new
key whose stored report shows a release build (a key held with no readable report is a build the server does not
know, and resolves nothing; review W1T3d4c2-N2), and when the module is removed (`retire`) (review W1B1-L1). The test for
"-lab" runs before `matrix_rev` is cut to 64 characters, and a lab build whose `matrix_rev` is longer keeps "-lab" at
the end of the stored value (review W1B1-N2). With lab builds allowed, a lab build
is used like a release build; the event `broker.lab_build_allowed` is recorded when the device's report turns into a
lab build's, the device shows `lab_build: true`, and the server logs a warning at startup.

The server sends `decision` when a decision is made or changes, `attempt_state` when it ends an attempt, and
`grant_query` for each reserved slot whose grant has passed `redeem_by` without a `grant_state` (again on every reconnect). The first
`grant_state` for a grant is final, and it frees a slot only if its grant holds that slot's reservation. Evidence of use
spends the decision whichever grant holds the slot: a `consumed` after a recorded `void`, or a lease from a grant that
no longer holds the slot, ends the decision `spent` with `grant_reused`, invalidates and revokes the grant holding the
slot, and raises the event `grant.used_out_of_turn` and the major alert `jit:grant-reuse:<grant>`. A `revoke` of a grant
may reach the broker before or after the grant itself; the broker keeps it (in its journal, or in memory until the
journal can be written) and refuses that grant when it arrives later. After every broker `register`, the server sends
`revoke` again for every unexpired revoked grant of the device. A second grant for the same attempt is issued only after
the first is recorded void. A refused elevation pipe client arrives as an `event` with category
`native_consumer_refused`, and a prompt refused because its session belongs to one of the module's temporary accounts
with category `native_requester_refused`; the broker sends at most 10 of each category in 10 minutes, counted apart
(every refusal is in its log). New event kinds: `attempt.created`, `attempt.ended`, `grant.consumed`, `grant.void`,
`grant.used_out_of_turn`, `decision.unconfirmed`, `native.attempt`, `native.released`, `native.mismatch`,
`native.exchange_conflict` (a lease report took back a credential use or release reported before; the earlier state stays),
`native.first_process_unseen`, `native.first_process_not_compared` (the broker's warning event with category
`native_first_process_not_compared`, on the lease it names: no file was held, so the first process is not compared),
`native.foreign_sign_in_failure`, `native.sign_in_after_failure`, `native.hold_cleared`,
`lease.access_closed`, `lease.closure_unverified`, `lease.disposal`, `capabilities.changed`, `rule.pilot_expired`,
`broker.lab_build_refused`, `broker.lab_build_allowed`. The broker's warning events (`native.first_process_unseen`,
`native.first_process_not_compared`, `native.foreign_sign_in_failure`, `native.sign_in_after_failure`) keep what the
broker sent in `body.data` (`category`, `severity`, `message`) and its details in `body.data.data` (for
`native.first_process_not_compared`: `lease_id`, `pid`, `prompt_kind`, `evidence_class`, `class_reason`, no image
path). The lease the server matched is the body's `lease_id` (and the event's lease); it is absent when the broker's
`lease_id` named no lease of the device when the event arrived.
