# HTTPS without a reverse proxy

IT-Kajigger can handle HTTPS itself: it gets a certificate from Let's Encrypt (or another ACME CA), renews it on
its own, and moves browsers and agents to the https address. Uploading a certificate you already have works too.
Setups with a reverse proxy in front keep working as they are and do not need any of this.

Decisions (maintainer, 2026-12-08): the server terminates TLS itself on an opt-in listener; the DNS check supports
Cloudflare only in the first release; agents move to the https address on their own.

## 1. What you need

- A host name that points to the server, such as `rmm.example.com`. Public CAs do not issue certificates for IP
  addresses or single-label names.
- One way for the CA to check that the name is yours:

| Check | Needs | Use it when |
|---|---|---|
| Web (`http-01`) | Port 80 on the name reaches the server | The default. |
| TLS (`tls-alpn-01`) | Port 443 on the name reaches the server | Port 80 is closed. |
| DNS (`dns-01`) | The name's zone is on Cloudflare, and an API token for it | The server is not reachable from the internet, or you want `*.example.com`. |

- Port 443 on the host forwarded to the server. `deploy/docker-compose.yml` does this by default
  (`KAJIGGER_HTTPS_PORT` in `.env`, 443 when unset). For the web check, also publish port 80: set `KAJIGGER_PORT=80`
  in `.env` and run `docker compose up -d`. The install script's `--https builtin` sets both up this way.
- A `docker-compose.yml` copied from release 0.1.0 or earlier has the HTTPS line commented out. The updater never
  changes that file, so do it once by hand: remove the `#` in front of `- "${KAJIGGER_HTTPS_PORT:-443}:8443"`, set
  `KAJIGGER_HTTPS_PORT=443` in `.env`, and run `docker compose up -d`.

The container always listens for HTTPS on port 8443 (`KAJIGGER_TLS_LISTEN`; `off` turns it off). Until a
certificate exists it answers with a self-signed stand-in, so browsers warn but nothing breaks.

With a reverse proxy on the same host that uses port 443 itself, set `KAJIGGER_HTTPS_PORT=127.0.0.1:8443` in `.env`.
Otherwise Docker cannot give the port to both, and the server does not start.

Without a reverse proxy, set `KAJIGGER_TRUSTED_PROXIES=none` in `.env` (the install script does for `--https builtin`
and `http`). Left empty, the server believes `X-Forwarded-For` and `X-Forwarded-Proto` from every private address, and
Docker hands some clients to the container from its bridge gateway, a private address: IPv6 clients of a host with an
AAAA record when the container network has no IPv6, and connections from the host itself. Such a client could then
choose the address the audit log and the sign-in limits see, and make a plain http request count as https. With
`none` they cannot; they still all share the gateway's address, so a host with an AAAA record is better served by
IPv6 on the Docker network, or no AAAA record. The server logs a warning the first time it believes a forwarding header
while the setting is empty. Behind a proxy, see the README ("After installing") for the headers it must send.

For the DNS check, create a Cloudflare API token from the "Edit zone DNS" template and limit it to the zone that
holds the names. IT-Kajigger stores it encrypted, adds a TXT record for each name, and removes it when the CA is done.

## 2. Getting the certificate

Administration > HTTPS:

1. Enter the host name (and any other names), choose the check, agree to the CA's terms, and run **Check setup**. It
   looks up the names, checks the published ports, tests the Cloudflare token, and tries to reach the server from
   the outside the way the CA will. A warning there does not stop you; a failure explains what to fix.
2. **Test run** goes through the whole order against Let's Encrypt's staging service and keeps nothing. Staging has
   its own limits, so failed attempts there do not use up the limits on real certificates: start here.
3. **Get certificate** orders the real one. The log shows each step; when it succeeds, the server uses the new
   certificate within seconds.

Only one order runs at a time. An order that fails leaves the certificate in use untouched. If you upload a
certificate or make an earlier one active while an order (or a renewal) is running, yours stays in use: the ordered
certificate is saved under earlier certificates without being activated, and the order log says so.

**Another ACME CA** (under Advanced): enter its directory URL and, if it requires External Account Binding, the key
ID and MAC key it gave you (stored encrypted). **Profile** asks the CA for a certificate profile it offers, such as
Let's Encrypt's `shortlived` (about six days).

**Uploading**: PEM text (certificate chain and an unencrypted private key) or a PFX file with its password. The
certificate must be valid now, must not be a CA certificate, must allow server authentication, and must cover every
name browsers and agents connect to. An uploaded certificate is used at once and is not renewed: upload the next one
before it expires (the page warns 14 days ahead).

Include the intermediate certificates. A chain that does not lead to a root this server trusts (intermediates
missing, or a private CA) needs a confirmation, because browsers and agents refuse it unless that root is installed
on every device. With HSTS on, such a certificate is refused: browsers give no way past the warning.

**Self-signed**: for a lab or an internal network with no CA, **Create self-signed** makes a certificate for the
names entered above (and any name agents still use), valid for 825 days, and uses it at once. Nothing trusts it
until it is installed: **Download .crt** in the list gives the certificate without its key, to install as a trusted
root on each computer that connects (on Windows, in Local Computer > Trusted Root Certification Authorities, which
the agent reads too). Until then browsers warn, and agents stay on plain http, because they move only over a
connection the computer trusts. It is not renewed: create a new one before it expires (the page warns 14 days
ahead) and install that one too. Like an untrusted upload, it needs a confirmation and is refused while HSTS is on.

## 3. Switching to https

Once a certificate covers the host name, the page offers the switch. Open the https address it links to and switch
from there: that shows your browser reaches the server over https, so the switch does not lock you out.

Everyone else signed in, technicians and portal users, signs in again after the switch. Their sign-ins began over
plain http, where they could be read on the way. You stay signed in.

After the switch:

- The server address is the https URL. It overrides `KAJIGGER_PUBLIC_URL` everywhere the server gives out its address:
  emails, portal links, install commands, webhooks, and the address agents use.
- Browsers that open the old http address are redirected. Plain http keeps serving agents, the API, and webhooks, so
  nothing that still uses the old address breaks.
- Agents 0.1.26 and later move to the new address on their own within minutes. Each first checks that the
  address reaches this server and knows the device, and goes back if the new address does not work
  (`docs/agent-protocol.md` section 2.5). Older agents stay on the old address until they are updated.
- ITKJ Remote's rendezvous server moves too, at its next key fetch (within 5 minutes), if it fetches its session key
  over plain http. The answer names the https address, and it moves there after checking that it gets the same key
  (`remote/server/README.md`, patch 0028). The page shows how it fetches. One built before that patch stays on plain
  http until it is rebuilt.
- The page lists what outside IT-Kajigger still has the old address: the single sign-on redirect URI, the Stripe
  webhook, the accounting connection, and backup webhooks. Change those yourself.

Two more settings, for when everything has moved:

- **HTTPS only** refuses plain http for agents, the API, and remote access as well. Agents still on the old address
  lose contact until they are updated, so wait until the page shows them all on https. A rendezvous server that still
  fetches over plain http keeps the key it has, but once it restarts it has none and refuses every remote session: the
  page asks before turning HTTPS only on, and its banner says so if it happens. A current rendezvous server moves to
  https even then, because the refusal names the address. It cannot be turned on while
  an isolated device still uses the old address: isolation lets it reach only that address, so it could neither move
  nor be released.
- **HSTS** tells browsers to use only https for this name for a year. Turn it on once https works well: switching back
  to http later fails in every browser that saw it.

**Switch back to http** returns to `KAJIGGER_PUBLIC_URL` and turns both settings off. Agents that moved keep using
https, which works as long as a certificate is in use. Until they are reinstalled, the names they use must stay
on the certificate: the page refuses names, uploads, and certificates that would leave them out.

**Locked out?** On the Docker host, in the deployment folder:

```sh
docker compose exec kajigger /app/kajigger https off
```

It returns the server address to `KAJIGGER_PUBLIC_URL` and turns off the redirect, HTTPS only, and HSTS. The running
server picks it up within 15 seconds. Browsers that already saw HSTS keep insisting on https for that name.

It does not bring back agents that moved to https: they keep using the https address. If the certificate expired,
they stay offline until a valid one is in use again, so renew or upload one rather than relying on this command.

## 4. Renewal

Certificates from a CA renew on their own. IT-Kajigger asks the CA when to renew (ACME Renewal Information) and
otherwise renews after two thirds of the lifetime: about 60 days into a 90-day certificate. That keeps working as
Let's Encrypt shortens lifetimes (64 days from February 2027, 45 days from February 2028).

Renewal waits while the server is in maintenance mode (an update or a restore), so a certificate is never ordered
after the update's backup and lost by a rollback.

A failed renewal is retried with growing pauses (1 hour, doubling to 12 hours; at most 2 hours apart in the last
three days). Administrators see a banner and get an alert through the notification channels; the certificate in use
keeps working until it expires. Alerts also go out 14 and 3 days before expiry if no renewal has succeeded by then.

## 5. Where things live

| Piece | Where |
|---|---|
| Orders, renewal, upload, API | `server/internal/tlscert` |
| Server address setting (`server.address`) | `server/internal/app/address.go` |
| HTTPS listener, redirect, HSTS | `server/cmd/kajigger/main.go`, `tlscert/middleware.go` |
| Recovery command | `server/cmd/kajigger/https_cmd.go` |
| Agent move | `server/internal/rmm/server_address.go`, `agent/crates/agent/src/relocate.rs` |
| Page | `web/src/pages/automation/admin/Https.tsx` |

Stored: the ACME account key, certificate private keys, the Cloudflare token, and the EAB MAC key are sealed with the
master key. Challenge answers live in the database, so any server instance can answer the CA. Everything is
audited (settings changes, orders, uploads, switches), and order logs are kept with each order.

The API is under `/api/v1/system/https` (administrators only): `GET` the status, `PUT /config`, `POST /preflight`,
`POST /orders` (`{ "test": true }` for a test run), `GET /orders/{id}` and `POST /orders/{id}/cancel`, `POST /upload`,
`POST /self-signed` (`{ "allow_untrusted": true }`), `GET /certificates/{id}/download` (the chain as PEM, no key),
`POST /certificates/{id}/activate`, `DELETE /certificates/{id}`, and `POST /switch` (`{ "to": "https" | "http" }`).
