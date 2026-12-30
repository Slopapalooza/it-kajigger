# Admin access pages (JIT admin web UI)

The pages for docs/jit-admin.md section 8. Every API type and path is in `api.ts`, so a change to the server's shapes
is a change to that one file.

## Server alignment

The types follow the server's reference, `docs/api/jit.md` on the server branch (flat rules with `body`, trace steps
`{step, subject, result, detail}`, settings `{global, client, effective, defaults, limits}`, guardrail rows, blocklist
profiles with nested entries, flat device records, raw audit bodies). The UI uses the server's extensions as well:
exceptions (on the blocklist page), revoking a broker key (on the device tab), and creating and deleting blocklist
profiles and entries.

## Words on screen

The code keeps the server's names (lease, broker, grant, attempt, disposal, evidence class); the pages use plain
words for them. The full list is in the UX glossary; the common ones: a lease is an "admin session", the broker is
"Admin Access" on the device, the native route is the "UAC prompt", disposal is "cleanup", `closure_unverified` is
"end not confirmed", `displayed` is "Name only, not verified", and `unidentified` is "Unknown program". The labels
live in `shared.tsx` and `native.tsx`; the flag table there (`FLAGS`) gives each flag a label, a risk sentence and a
rank, and the request page shows the three worst risks above the buttons, with every required warning always shown.

- A `409` with `stale_version` or `stale_state` (or no code) means "reload": the request page says so and never
  resends. Other `409` codes (`grant_refused`, `no_request`, `reputation_malicious`, `stale_key`) are shown as errors.
- The QR page never shows the match code; its length comes from `match_code_length`.
- Guardrails (`guardrails.tsx`): the value for all clients is the baseline; a client, device folder, or device can only add
  restrictions (the server ignores "off" below the global level), so those levels offer "inherit" or "on". Folder and
  device overrides are on Settings › Safety limits and the device tab.
- Starting Technician Mode needs a waiting Technician Mode request (the user pressed the hotkey), because the lease is
  tied to that Windows session (D11).

## VirusTotal reputation (contract section 10)

`reputation.tsx` shows the evidence field on its own (never merged with scan or signature); `VirusTotalTab.tsx` is the
VirusTotal tab of both Administration › Settings and Admin access › Settings. The "View on VirusTotal" link is built from the validated hex digest, never
from the server's `link`. The queue shows the `reputation_flagged` flag.

## Development mock

`devMock.ts` answers the Admin access API with canned data so the pages can be viewed before the server has the
endpoints. It runs only in `npm run dev` (the production build drops it) and only after
`localStorage.setItem("kj-jit-mock", "1")` in the browser; remove that key to talk to the real server again.
Request #102 answers `409` to decisions, to show the conflict handling. Leases 501 to 504 are the other routes: 501
has reported nothing yet ("Still open"), 502 and 504 have an end that is not confirmed (504 with no device record), and 503 is closed.
UAC prompt requests carry the flags the server adds (`native`, the class, and `native_<class>`), and the queue's
"Only requests with file problems" filter matches the server's own problem flags.
Setting `kj-jit-mock-signedout` to `1` as well starts signed out, to try the sign-in round trip from the QR page.
On the QR page, a challenge ID starting with `canceled` loads as canceled by the device, and one starting with
`stale` answers Approve and Deny with the server's `409 stale_state` sentence.

The Windows elevation prompt route: requests #110 to #126 are native prompts. No native prompt is
`identified` (rerun ruling of 2026-12-08); every displayed one has a class reason.
- #110 is `displayed` with no file opened and no verified publisher, so approving needs that acknowledgment.
- #111 is `displayed` with its file checked but user-writable, and a rule downgraded because automatic rules are off.
  Contoso continues without a second Yes.
- #112 is `unidentified` on Fabrikam, where a technician may review it with an acknowledgement. Its evaluation's
  notices include how far an approval reaches (shown once). #132 is the same prompt approved, waiting for the user to
  start the program again (`restart_program`); its evaluation has no notices, so the page adds the reach, with "Until".
- #113 is a COM prompt that cannot be approved.
- #114 is approved and waiting for the user to start the program again (`location_from_requester`).
- #115 is used, with its lease (`location_from_requester`).
- #116 is an installer package (`not_a_program`), protected only through the trusted-owner allowance.
- #117 is on the native route but its prompt block is missing, so it cannot be approved.
- #118 is `displayed` with `location_from_requester` and a verified publisher: the three source lines, the file's
  checks, and no acknowledgment.
- #121 is `displayed` (`location_user_writable`) with a location protected only through the owner allowance.
- #122 is `displayed` with its file checked but `file_unreadable`; its exact command line holds a tab and a tag character.
- #123 is `displayed` with its file checked but `path_not_shown` (a configuration not certified to read the path); its
  certificate revocation is `offline`, so it is flagged `revocation_unconfirmed`.
- #124 is `displayed` (`location_user_writable`) with two Persian folders in a row in its path and command line. Paths
  and command lines keep each segment in its own isolate, so the folders show in the order they are read.
- #125 is `displayed` with `publisher_inconsistent` (the file is signed by another publisher), so approving needs that
  acknowledgment.
- #126 is an invalid record that says `identified`: it shows as invalid and cannot be approved.
- #127 is on device 48, whose native route is held: the approve dialog refuses at once and links to the device.
- #128's device shows no hold, but the server answers `409 native_route_held` (the hold came after the page loaded).
- #129 is on device 50, held after the first process went unseen twice within 7 days (`first_process_unseen_repeated`): the dialog names that reason, and the device page names no program.
- #130 has `publisher_verified` null (the marker was not read, delegation item 88): the publisher is "Not checked", and the acknowledgment has its own sentence.
- #133 is `unidentified` with class reason `details_not_read` (the prompt's details were not opened, assessment ND-H1)
  on Fabrikam (delegation item 107): kind, location, and command line read "Not read", approving needs jit.security
  (`approve_needs_security`), and the dialog shows the name and publisher, its own reach, each unknown, and the one
  acknowledgment every unidentified prompt has (`acknowledge_unidentified`). Its evaluation has no notices, so the
  page adds the reach and the unknowns.
- #134 is the lab case as a broker without that reason sends it: `displayed`, `path_not_shown`, details not opened, no
  file held. It reads "Not read" too (ND-M1), not "showed none". Its lease 520 compared nothing: the lease lines and the
  lease drawer flag it from the lease's own `nothing_compared` (WS1 29bbe30; the mock sets it on every native lease),
  and the request has the broker's warning event (`native.first_process_not_compared`).
- Broker warnings (`native.first_process_unseen`, `native.foreign_sign_in_failure`, `native.sign_in_after_failure`,
  `native.first_process_not_compared`) are stored as the server stores them: the matched lease in the body's
  `lease_id`, and the broker's details in `data.data` beside its category, severity and message.
- #131's lease 518 has no `authenticated_at`: the broker could not rule out a sign-in (`sign_in: not_ruled_out`), saw no first process, and the device ended the lease. It reads "not seen" from the recorded warning.

The audit page has one event for every native event kind the server emits (`native.attempt` to `native.mismatch`,
with the server's exact dotted kinds), plus `decision.unconfirmed` and `lease.grant_mismatch`; #115 shows the events
of a used approval.

The mock refuses an approval of #110 or #125 without its acknowledgment (fields
`acknowledge_no_verified_publisher` and `acknowledge_publisher_inconsistent`).

Only #111 has `continuation_if_approved: auto`; its approval sends `continuation` back, and the mock answers `auto` only
when it does.

Leases 510 to 518 cover the exchange states, ends that are not confirmed, unfinished cleanup, (515) a program prompt's sign-in
whose first process was never seen, (516) a `native_mismatch` with the path and hash of what ran, (517, on #116)
an installer package that ends `no_process`, which reads as "completion unknown", never "not seen" (contract item 80),
whose `sessions_logged_off` check passes with a detail (Windows still holds the released logon until a restart),
and (518, on #131) a lease with no seen sign-in that the recorded warning marks "not seen" and the device ended. Device 48's native route
is held after that mismatch until someone with jit.security clears it with a note (endpoint
`POST /jit/devices/48/native-hold/clear`; clearing lasts until the page reloads). Device 42 reports
its capabilities with automatic rules off, and a global route override turns technician sign-in off on its build; it
also refused the newer policy revision it was sent (`policy_refused_revision`, reason "malformed"), so its Policy row
says every request goes to a technician;
device 43's module is too old to register, so every route reads unsupported with "needs an update"; device 48 sends
a partial report. Rule 42 adds the
native route to an automatic rule (with its exact path) whose pilot expired. Settings for Contoso add a client route override to the global
one.

Renewing: lease 510 sends `renew_max_deadline`, so its Renew dialog grays out the lengths that end before the current
deadline or run past the maximum and offers only 30 minutes. Lease 515 has no maximum, so the dialog grays out only the
short lengths, and the mock refuses its renewal with the server's own policy sentence. Lease 501's refusal names a
route with a hidden direction character, which shows marked. Lease 519 already runs past an hour from now: nothing
fits, so the dialog says so and keeps 60 minutes sendable. The dialog reads the time from the server's Date header:
`localStorage.setItem("kj-jit-mock-skew-s", "900")` puts the mock server 15 minutes ahead of the browser, and the
dialog offers the same lengths as without it.

Request #140 starts waiting 20 seconds after the page loads, so the next poll of the waiting toast (every 30 seconds)
announces it on whatever page is open. Requests already waiting at load are not announced.

## Tests

`leaseFacts.ts` (lease facts), `publisherFacts.ts` (the publisher line's state), `eventFacts.ts` (the reported
process name's label), `renewFacts.ts` (the renewal lengths the server can accept), `waitingFacts.ts` (which waiting
requests are new), `detailsFacts.ts` (whether a prompt's details were read) and `decisionFacts.ts` (what the page says
after a decision) need no React. Their tests use Node's own runner (no test framework); from `web/`:

```powershell
node --test src/pages/jit/*.test.mjs
```
