# ITKJ Remote rendezvous and relay servers

The two server programs behind ITKJ Remote, IT-Kajigger's remote control module:

- **hbbs**, the rendezvous server. Devices register with it; a viewer asks it to be put in touch with a device.
- **hbbr**, the relay server. It carries a session when the viewer and the device cannot connect directly.

They are [RustDesk Server](https://github.com/rustdesk/rustdesk-server) with a small set of patches. The one change
that matters: **hbbs only acts on a connection request that carries a valid, short-lived session token issued by the
IT-Kajigger server.** Knowing a device's ID and the server's key is no longer enough to ask for a connection.

RustDesk Server is copyright Purslane Ltd. and the RustDesk contributors and is licensed under the
[GNU Affero General Public License v3.0](https://github.com/rustdesk/rustdesk-server/blob/master/LICENSE). This build
is a modified version under the same license. The binaries keep their names (`hbbs`, `hbbr`), and the image carries
the license text, the patches, and the upstream commit they apply to in `/usr/share/doc/itkj-remote-server/`.

Nothing here is published: the image is built on the host that runs it and must not be pushed to a registry. The
patched source tree is kept as branch `itkj` of the private repository
`https://github.com/Slopapalooza/itkj-remote-server` (its branch `upstream` is the pinned upstream commit). That
repository must stay private. The build does not use it: it clones upstream and applies the patch files in this folder.

## What is in this folder

| File | Purpose |
|---|---|
| `patches/*.patch` | `git format-patch` output against upstream commit `680b60395ecf99a76f74a1d934e453bb6e5e0aa2` (2026-11-08, version 1.1.17; its `libs/hbb_common` submodule is at `69cea8d`). |
| `Dockerfile` | Clones upstream at that commit, applies the patches, builds static `hbbs`, `hbbr`, and `itkj-probe`, and puts them in a small Alpine image. |
| `docker-compose.yml` | Compose project `itkj-remote`: services `hbbs` and `hbbr`. |
| `.env.example` | The settings for the Compose file. |
| `test.sh` | End-to-end check of a running stack. |
| `test-strict.sh` | The checks for a stack started with `ITKJ_REQUIRE_KEY_EXCHANGE=1` and `ITKJ_RELAY_REQUIRE_TICKET=1`: with a test key, or with a token from IT-Kajigger (`--kajigger`). |

## What the patches change, and why

### 0001: require a session token

New file `src/itkj.rs` (token verification, key loading, the failure lockout, and their unit tests) and about 60 lines
in `src/rendezvous_server.rs`. The protocol definitions are not changed.

**The token** (the contract is in `docs/api/rmm.md`, "Session tokens") is `base64url(payload) + "." +
base64url(signature)`, base64url without padding. The payload is the JSON
`{"v":1,"sid":"<session id>","id":"<device ID, digits>","exp":<unix seconds>,"perm":{...},"name":"..."}` and the
signature is
Ed25519 over the ASCII bytes of the first part. hbbs accepts a request when:

- the signature verifies against the token key (checked before anything in the payload is read),
- `v` is 1,
- `exp` is not more than 30 seconds in the past (clock skew allowance),
- `id` equals the ID being requested. Both are compared as digits with spaces removed; an ID containing anything else
  never matches.

A token is not single-use. A viewer sends the same request up to three times on a connection, may open a second
connection, and follows a failed direct attempt with a relay request, all with the same token. What limits a token is
its short life and the one ID it is good for.

**Where the token is required.** Every message hbbs accepts, and how it is treated:

| Port | Message | Sent by | Token | Why |
|---|---|---|---|---|
| 21116/tcp, 21118 (WebSocket) | `PunchHoleRequest` | viewer | **required** (field `token`) | It makes hbbs tell the device the viewer's address and send the device's address back. Checked in `handle_punch_hole_request`, right after the server key check, which every transport goes through. |
| 21116/tcp, 21118 | `RequestRelay` | viewer | **required** (field `token`) | It makes the device connect out to a relay and wait for the viewer. Upstream forwarded it with no check at all, not even the key. |
| 21116/tcp, 21118 | `PunchHoleSent`, `LocalAddr`, `RelayResponse` | device | no | They are the device's answers. hbbs delivers them only to a viewer connection that is waiting for one, and a refused request's connection stops waiting the moment the refusal is sent. They disclose the sender's own address, plus the public key of the ID the sender names, signed by the server. |
| 21116/tcp, 21118 | `TestNatRequest` | anyone | no | Answers with the caller's own port number. |
| 21116/tcp, 21118 | `RegisterPk` | device | no | Answered with "not supported" as upstream does; registration is UDP only. |
| 21116/udp | `RegisterPeer`, `RegisterPk` | device | no | Registration and heartbeat. Protected by upstream's UUID and key binding and its own rate limit. |
| 21116/udp | `PunchHoleRequest`, `PunchHoleSent`, `LocalAddr` | - | - | Ignored by upstream (no reply, nothing forwarded), so there is nothing to protect. If upstream ever turns the UDP request back on, it runs through the same checked function. |
| 21116/udp | `ConfigureUpdate`, `SoftwareUpdate` | - | no | Only acted on from the loopback address, or not configured. |
| 21115/tcp | `TestNatRequest` | anyone | no | Caller's own port number. |
| 21115/tcp | `OnlineRequest` | anyone | no | Answered with every listed ID offline (patch 0012), unless `ITKJ_ONLINE_STATUS=1`. Nothing in IT-Kajigger or the module asks it. |
| 21115/tcp from 127.0.0.1 | console commands | operator | no | Reachable only from inside the container. |
| any | everything else (`KeyExchange`, `HealthCheck`, `HttpProxyRequest`, ...) | - | - | Not handled. |

**What a refused viewer sees.** hbbs answers on the same connection with `PunchHoleResponse.other_failure` (and
`failure = LICENSE_MISMATCH` for clients that do not know `other_failure`; they say "Key mismatch"), or with
`RelayResponse.refuse_reason`. The viewer shows the text as is in its "Connection Error" box:

- "Connection not allowed: this session is not authorized. Start it again from IT-Kajigger." (no token, malformed,
  bad signature, other key, other ID, unknown version)
- "Connection not allowed: this session has expired. Start it again from IT-Kajigger."
- "Connection not allowed: too many unauthorized requests from this address. Try again in a minute."
- "Connection not allowed: the server cannot check IT-Kajigger sessions yet. Try again shortly." (no token key
  obtained yet)

Every text contains "not allowed" on purpose: the viewer retries a failed connection by itself unless the message
contains one of a few phrases, and that is one of them. The server log gets the precise reason, the source address,
and the requested ID, never the token.

**What the device receives.** The device obeys two fields in the messages hbbs sends it (`PunchHole`,
`FetchLocalAddr`, and the forwarded `RequestRelay`), so hbbs sets them from the verified token and from nothing else:

- `controlled_context.conn_audit_ref` = the token's `sid`. The device reports the connection to IT-Kajigger under it.
  When the token has a `name`, the value is `<sid>|<name>` (patch 0004).
- `control_permissions` from the token's `perm` object: two bits per permission at bit `index * 2`, 1 = disable,
  2 = enable, 0 = the device's own setting applies. `keyboard` (0), `clipboard` (2), `file_transfer` (3), and
  `audio` (4) stay 0 when the token does not name them. Every other permission (`remote_printer`, `camera`,
  `terminal`, `tunnel`, `restart`, `recording`, `block_input`, `remote_modify`, `privacy_mode`) is disabled
  unless the token enables it, also when the token has no `perm` at all (patch 0006).

Upstream forwards a viewer's `RequestRelay` as it arrived, so a viewer could force-enable permissions on the device.
hbbs now clears the viewer's `token`, `licence_key`, `control_permissions`, and `controlled_context` before
forwarding and then stamps the two fields as above.

**Lockout.** Upstream has no rate limit on connection requests. Failed token checks are counted per source address
(an IPv6 /64 counts as one source). More than `ITKJ_TOKEN_FAIL_LIMIT` failures (default 10) inside one minute lock the
address out until that minute ends: every request from it with a token that does not verify is refused as throttled.
A valid token is accepted even then (patch 0005), so someone who shares a technician's address cannot lock the
technician out.

**The server key is still enforced.** hbbs runs with `-k _`, so a `PunchHoleRequest` must also carry the server's
public key in `licence_key`, as upstream. A viewer's `RequestRelay` to hbbs carries no key (the stock client does not
set it), so there the token is the only gate.

### 0002: `itkj-probe`

A test client, built into the image, that speaks the real protocol. `punch` and `relay` play the viewer and print
what hbbs answers; `peer` registers an ID like a device and prints what hbbs forwards to it, including the audit
reference and permissions; `keygen` and `token` issue test tokens when the IT-Kajigger server is not there to do it.
`itkj-probe help` lists the options. It changes nothing in hbbs or hbbr.

### 0003: naming and the upstream version check

`--help` and a startup log line say "ITKJ Remote rendezvous server" / "relay server, based on RustDesk Server
(AGPL-3.0)". hbbs no longer asks `api.rustdesk.com` for the latest version once a day: that request reports the
host's OS and a device fingerprint, and the version it would announce is not one this fork can be upgraded to.

### 0004: the technician's name

The token's optional `name` is the display name of the technician who opened the session in IT-Kajigger. hbbs
reduces it to one line of at most 64 characters and sends it to the device after the session reference:
`conn_audit_ref` = `<sid>|<name>`. The protocol has no field for a name, and packing it there leaves the shared
protocol definitions (`libs/hbb_common`) unpatched. The ITKJ Remote module splits the value, reports the reference
alone, and shows "`<name>` (IT-Kajigger)" in its connection window and Accept prompt in place of what the viewer
says about itself. Without a `name` the reference is sent alone, as before. A token whose `sid` contains `|` is
refused as malformed. A module older than release itkj.2 shows nothing new and echoes the whole value in its
report, which the IT-Kajigger server accepts.

### 0005: lockout order, plain http, and a changed key

- The token is checked before the lockout, as described above.
- `ITKJ_SERVER_URL` over plain `http://` is refused unless its host is on the local network (a name without dots such
  as a container name, `host.docker.internal`, `localhost`, or a loopback, private, or link-local address), or
  `ITKJ_ALLOW_HTTP_KEY_URL=1` is set. Over the internet, whoever is on the way could hand hbbs a key of their own.
- The first token key hbbs obtains is kept until it restarts. A refresh that brings a different key is refused and
  logged each time ("keeping ... until hbbs is restarted"). Restart hbbs if the IT-Kajigger server's key really
  changed (it changes only when the server's database is replaced).

### 0006: every permission outside the policy is off unless granted

The token used to name three permissions and leave the rest to the device, whose own setting is on while unset, so
every session could open a TCP tunnel to any address the device can reach and use its terminal. `perm` now accepts
every permission the module knows, and only the four the policy decides are ever left to the device (see "What the
device receives"). This holds for tokens from an IT-Kajigger server that does not list the new keys yet. The server
now spells out all of them, and the module and agent turn the same ones off on the device (client patch 0028,
`docs/agent-protocol.md` section 9.1), so each layer closes this on its own.

### 0007 to 0014: review pass 1 (2026-12-05)

- **0007: reqwest 0.12 and rustls 0.23.48.** Backport of upstream `691a45e`. The token-key fetch runs on a TLS stack
  without the published advisories of upstream's reqwest fork (rustls 0.21, h2 0.3). It changes `Cargo.lock`.
- **0008: session reference required, longer tokens.** A token with an empty `sid` is refused as malformed; tokens
  may be up to 2048 characters.
- **0009: token key fetch.** No redirects, so `ITKJ_SERVER_URL` must answer `GET <url>/remote/v1/token-key` with 200
  itself (an http-to-https redirect fails; since 0028 the server's answer names its https address instead, and hbbs
  moves there itself). The body is read up to 4 KiB.
- **0010: connection limits.** hbbs: at most `ITKJ_MAX_CONNS_PER_IP` open connections per address on 21115, 21116,
  and 21118 together; hbbr: at most `ITKJ_MAX_RELAY_WAITING_PER_IP` connections per address that are not paired yet.
  An IPv6 /64 counts as one address. Behind a reverse proxy the proxy's address is what counts.
- **0011: forwarded-for headers.** On the WebSocket ports, `X-Real-IP` and `X-Forwarded-For` count only when the
  connection comes from loopback or a private, link-local, or unique local address.
- **0012: online status.** `OnlineRequest` is answered with every ID offline unless `ITKJ_ONLINE_STATUS=1`, so nobody
  can map which device IDs exist and when they are up.
- **0013: key exchange on 21116.** hbbs offers the client's key exchange (version 1, signed with the server key) as
  the first message of every TCP connection. A client that answers gets an encrypted connection to the real server;
  one that does not works in clear text as before. `itkj-probe --secure` uses it.
- **0014: name characters.** Direction-changing characters and line or paragraph separators are dropped from the
  technician's name, as IT-Kajigger does.

### 0015 to 0023: review pass 2 (2026-12-06)

- **0015: only 32-byte device keys are signed.** A registration with a device key of another length is ignored, and
  hbbs never signs one; such a signed message could pass for the server's key exchange offer.
- **0016: key exchange framing.** On an encrypted connection a frame of one byte or less closes the connection like
  one that does not decrypt; nonce counters never wrap. `itkj-probe --secure` refuses an offer without signed
  parameters.
- **0017: device answers go only where they are expected.** A viewer's connection waits for the device its token was
  checked for, and only an answer naming that device reaches it (a relay go-ahead may name none).
- **0018: the device gets the token.** hbbs passes the session token it verified to the device in field 1001 of every
  `PunchHole`, `FetchLocalAddr`, and forwarded `RequestRelay`, so a module with `itkj-token-key` checks it itself.
  Must be live before IT-Kajigger's **Devices check session tokens** is turned on (below).
- **0019: relay pair tickets.** hbbs hands an authorized viewer a short-lived ticket for its relay pair (field 1002 of
  `RelayResponse`); the viewer presents it to hbbr. With `ITKJ_RELAY_REQUIRE_TICKET=1` hbbr pairs only connections
  where one side has a valid ticket, once per ticket; without it hbbr pairs as before and logs whether a pair had a
  ticket ("got paired with a valid pair ticket" / "without a pair ticket"). Turn it on when no pair is logged without
  one. hbbr refuses to start with the switch on and no `-k`.
- **0020: registration table.** Registration limits count an IPv6 /64 as one source; the table drops stale entries
  and holds at most 100,000 sources (since 0034, a source that finds it full registers without counts of its own).
- **0021: new device IDs.** At most `ITKJ_MAX_NEW_IDS_PER_MINUTE` IDs register for the first time per minute; a new
  device beyond that registers on a later try.
- **0022: live registrations stay put.** A device's registration moves to another address or port only after 30 s
  without a refresh, so a neighbor behind the same NAT cannot take it over. A device whose own address changes is
  reachable again within about 30 s. `ITKJ_KEEP_LIVE_REGISTRATION=0` restores the old behavior.
- **0023: require the key exchange.** With `ITKJ_REQUIRE_KEY_EXCHANGE=1`, a token sent on 21116 without the key
  exchange is refused ("Update ITKJ Remote Viewer"). Turn it on once every viewer runs client patch 0053.

### 0024 to 0027: review pass 3 (2026-12-06) and its lab run (2026-12-07)

- **0024: every request gets its answer.** A viewer repeats its punch request on one connection; each repeat can now
  be answered, not only the first. Before, one lost device answer made the repeats unanswerable and the session
  failed with nothing in hbbs's log (the lab's intermittent relay failure under lockdown). hbbs now logs where each
  device answer went ("passed ... to the viewer at ..." at info; "no viewer is waiting at ..." at warn, at most once
  a minute).
- **0025: relay go-aheads go only where they were asked for.** A device answer that names no device reaches only a
  viewer that sent its own relay request on that connection. Before, any waiting viewer could be sent to a relay and
  pair ID of someone else's choosing.
- **0026: requests to one device are limited.** hbbs forwards at most `ITKJ_MAX_FORWARDS_PER_DEVICE` requests a
  minute to one device (default 30, about five connection attempts). Over it, the viewer is told "Connection not
  allowed: too many connection requests for this device. Try again in a minute." A leaked token can no longer keep a
  device busy with outbound connections until it expires. Only requests with a valid session token count, so
  requests without one cannot block a device. The allowance refills one request every two seconds and is shared by
  all viewers of the device; since 0027 one session can use at most half of it.
- **0027: each session gets its own share.** One session (one token's `sid`) may have at most half the device's
  allowance forwarded a minute (15 of the default 30), and a session over its share does not draw on the device's.
  Before, one token holder who kept sending kept every other technician's new session to that device out until that
  token expired (lab run of review pass 3, finding 7); now the other half always stays for the device's other
  sessions. A normal session (connecting, file transfer, a retry) stays well under its share. Two tokens sending
  together can still use up the device's allowance. No new setting; the viewer's text is the same.

### 0028: following the IT-Kajigger server to https (2026-12-12)

When the IT-Kajigger server's address is https, hbbs moves its key fetch from a plain `http://` `ITKJ_SERVER_URL` to
that address on its own. Switching the server to https no longer needs a change here. Before, hbbs kept fetching over
plain http, and once the server's HTTPS only refused that, an hbbs that restarted had no key and refused every
connection request.

- The server names its https address (`server_url`) in the key it answers over plain http, and in its HTTPS only
  refusal (`403`, `{"code":"https_only"}`), so an hbbs that starts after HTTPS only was turned on moves as well.
- hbbs tries the address as DNS here resolves it, then through the host the plain http URL reached: that host's
  address on the https port, then on each port the server named (`https_ports`: the one Docker publishes on the
  server's host, and the server's own https listener inside its container). Inside a container the server's name can
  resolve to the container itself (Linux hosts often map their own name to 127.0.1.1, and the container's lookups
  can see that). TLS checks the certificate for the server's name on every route, against the image's trusted roots.
- A route counts only when it answers with the key hbbs already holds, or, while it holds none, with a key over that
  TLS. The log says where it went: `ITKJ token key source moved from <old> to <new>`.
- A failed move is logged with each route's error and tried again after an hour (after a minute while hbbs has no
  key). Until then hbbs keeps the key it has and keeps fetching over plain http.
- The move is not saved. After a restart hbbs starts from `ITKJ_SERVER_URL` again, and the server's first answer moves
  it again.
- hbbs names itself in these requests (`User-Agent: itkj-hbbs/<version>`). The server's HTTPS page shows whether hbbs
  fetches over https, moves at its next fetch, or cannot move, and asks before HTTPS only would cut off one that
  cannot.

An `https://` `ITKJ_SERVER_URL` is never moved. Over plain http, the address hbbs moves to is as trustworthy as the key
itself: both come from whoever answers that URL.

### 0029 to 0033: code review of 2026-12-18

Written and tested (`cargo test`) on 2026-12-18; no lab run yet. Nothing to set: no new variable, and existing
devices, viewers, and databases keep working.

- **0029: UUID_MISMATCH only where it can be a real clone.** UUID_MISMATCH makes a device pick a new random ID, and
  hbbs sent it to the source address of a RegisterPk, which a datagram can forge. An ID of the wrong length now gets
  no answer; another uuid for an ID from the very address that ID is registered at gets none either (a clone
  registers from its own address); every other UUID_MISMATCH counts against its destination, at most 4 an hour per
  address (an IPv6 /64 is one address). Client patch 0112 makes the module ignore one it did not ask for.
- **0030: network text reaches the log only in printable form, and rate-limited.** IDs, uuids, and keys a caller
  sent are logged shortened and with nothing that can break a line; the lines any caller can cause (a wrong server
  key, mismatches, bad relay requests) are written at most once a minute. hbbr drops a relay request whose pair ID
  breaks hbbs's rule (1 to 128 letters, digits, `-`, `_`) before logging or storing it. The Compose file caps each
  container's log at `ITKJ_LOG_MAX_SIZE` (default `20m`) times `ITKJ_LOG_MAX_FILES` (default 5).
- **0031: registrations are bounded in size and in time.** A RegisterPk whose uuid is longer than 128 bytes is
  dropped. Once an hour hbbs removes the entries it created more than a day before whose device was not heard
  from again (since 0037: a refresh from the address it registered from, or another accepted registration), from
  memory and from the database. Entries loaded from the database at startup are never removed this way.
- **0032: every answer hbbs writes has a time limit.** A write that does not finish within 10 seconds closes that
  connection's sending half, so a viewer that stops reading cannot hold sockets and tasks open. The relay address in
  a device's answers must be a host and port (at most 262 characters), and a local address at most 32 bytes;
  anything else is dropped.
- **0033: one datagram cannot cost the UDP socket.** A datagram from port 0 is ignored, and an error while answering
  one datagram is logged (at most once a minute) instead of reopening the socket, which dropped device
  registrations queued on the old one.

### 0034 to 0037: registrations under load

- **0034: a full registration table.** Devices register while the table is full, and it is searched for stale sources
  at most once a minute.
- **0035: the database beside the loop.** hbbs keeps the registered IDs in memory (up to 1,000,000, some 20 MB) and
  looks up only those; registrations are written to the file by a task of their own. With more IDs it looks up each
  one, and logs that.
- **0036: bounded memory, and writes that are tried again.** The registration table keeps hashes instead of IDs, at
  most 1,000,000 for all sources (some 40 MB). A registration that cannot be written is tried again, at least once a
  minute, and logged.
- **0037: a new registration is kept only when its device is heard from again.** A refresh from another address no
  longer keeps a registration that nobody uses. A device that was removed is asked to register again and keeps its ID.

### The containers

The base images are pinned by digest in the `Dockerfile`. Both services run with a read-only root file system, no
Linux capabilities, and `no-new-privileges`. hbbs writes only to `/data` (its key pair and database). hbbr is given
the server's public key alone, read from `data/id_ed25519.pub`, which is the only file mounted into it; the private
key stays with hbbs.

### What hbbr does and does not check

hbbr's changes are the limit on connections that wait for their other half (patch 0010), the forwarded-for rule on
its WebSocket port (patch 0011), and pair tickets (patch 0019, below).

How hbbr pairs two sides: each side opens a TCP connection to 21117 and sends one `RequestRelay` naming a pair ID
(`uuid`) and, because hbbr runs with `-k <public key>`, the server's public key. The first connection with a given pair ID waits
up to 30 seconds; when a second connection names the same pair ID, hbbr joins the two and from then on copies bytes
both ways without looking at them. hbbr never talks to hbbs and has no list of devices.

What stops someone from using it to reach a device without going through hbbs: nothing in hbbr, and nothing needs to.
A device connects to the relay only when hbbs tells it to, with a pair ID that comes either from the viewer's
authorized `RequestRelay` or from the device's own answer to an authorized `PunchHoleRequest`. Someone who connects
to hbbr directly finds no device waiting there. To take the viewer's place they would have to learn the pair ID (a
random UUID that crosses the network once) and reach hbbr first, and they would then face the device's own
end-to-end handshake and the one-session password or approval prompt.

What hbbr does allow: two parties who both know the server's public key can agree on a pair ID and use the relay for
their own traffic. That is bandwidth misuse, not access to anything, and upstream's limits apply (`SINGLE_BANDWIDTH`,
`TOTAL_BANDWIDTH`, `LIMIT_SPEED`, the `blacklist.txt` / `blocklist.txt` files; see `hbbr --help` and the console on
127.0.0.1:21117). With `ITKJ_RELAY_REQUIRE_TICKET=1` (patch 0019) that is closed too: hbbr pairs two connections
only when one of them presents a pair ticket that hbbs signed for that pair ID after checking a session token, and
each ticket pairs once.

**hbbr checks the key only when started with `-k`.** Without it, anyone can use the relay. The Compose file passes
`-k` with the server's public key; keep it.

## Settings

Compose reads them from `.env` (copy `.env.example`).

| Variable | Used by | Meaning |
|---|---|---|
| `ITKJ_PUBLIC_HOST` | Compose | The name or IP address viewers and devices use to reach this host. Required. |
| `ITKJ_RELAY_ADDRESS` | Compose | `host[:port]` of the relay that hbbs hands out (`hbbs -r`). Default `<ITKJ_PUBLIC_HOST>:21117`. Viewers and devices learn the relay only from hbbs's answers. |
| `ITKJ_SERVER_URL` | hbbs | The IT-Kajigger server's URL. The token key is fetched from `<url>/remote/v1/token-key` (JSON `{"public_key":"<base64>","algorithm":"ed25519"}`): once at startup, every 15 seconds until a key has been obtained, then every 5 minutes. A failed refresh keeps the last good key. While no key has ever been obtained, every request is refused. A plain `http://` URL moves to the server's https address on its own once the server has one (patch 0028). |
| `ITKJ_TOKEN_PUBLIC_KEY` | hbbs | The token key itself: base64 of the 32-byte Ed25519 public key (standard or URL-safe, padding optional). Takes precedence; `ITKJ_SERVER_URL` is then not used. |
| `ITKJ_ALLOW_NO_TOKEN` | hbbs | `1` starts hbbs with no token check when neither variable above is set, and logs a loud warning. Development only. Ignored when a key source is set. |
| `ITKJ_TOKEN_FAIL_LIMIT` | hbbs | Failed token checks per source address per minute before the lockout. Default 10; 0 turns the lockout off. |
| `ITKJ_MAX_CONNS_PER_IP` | hbbs | Open TCP and WebSocket connections per source address (IPv6 /64) on 21115, 21116, and 21118 together. Default 64; 0 turns the limit off. |
| `ITKJ_MAX_RELAY_WAITING_PER_IP` | hbbr | Connections per source address that are not paired yet. Default 32; 0 turns the limit off. Paired connections do not count. |
| `ITKJ_ONLINE_STATUS` | hbbs | `1` answers online-status queries truthfully. Default off: every ID reads as offline. |
| `ITKJ_REQUIRE_KEY_EXCHANGE` | hbbs | `1`: refuse a session token sent on TCP 21116 without the key exchange. Default off. Turn on once every viewer runs client patch 0053. |
| `ITKJ_RELAY_REQUIRE_TICKET` | hbbr | `1`: pair only connections where one side presents a valid pair ticket from hbbs. Default off. Needs `-k` (the Compose file passes it). Turn on once hbbr logs no pair "without a pair ticket". |
| `ITKJ_KEEP_LIVE_REGISTRATION` | hbbs | `0`: let a registration move to another address at once (upstream behavior). Default on. |
| `ITKJ_MAX_NEW_IDS_PER_MINUTE` | hbbs | Device IDs registered for the first time per minute, all sources together. Default 120; 0 turns the limit off. |
| `ITKJ_MAX_FORWARDS_PER_DEVICE` | hbbs | Requests forwarded to one device ID per minute (punch, local address, and relay requests), all viewers together. Default 30, about five connection attempts; 0 turns the limit off. One session (one session token) may use at most half of it (patch 0027). A viewer over the limit is told "Connection not allowed: too many connection requests for this device. Try again in a minute." Images before server pass 3 ignore it. |
| `ITKJ_ALLOW_HTTP_KEY_URL` | hbbs | `1` accepts an `http://` `ITKJ_SERVER_URL` whose host is not on the local network (patch 0005). Leave it unset; use https. |
| `ITKJ_UID`, `ITKJ_GID` | Compose | The user the containers run as and that owns `./data`. Default 1000:1000. |
| `ITKJ_LOG_MAX_SIZE`, `ITKJ_LOG_MAX_FILES` | Compose | Size of each container log file and how many are kept (Docker's `json-file` driver). Default `20m` and 5, so each server's log takes at most about 100 MB. |

With neither `ITKJ_SERVER_URL` nor `ITKJ_TOKEN_PUBLIC_KEY` set, hbbs refuses to start and says so. It never falls back
to allowing requests.

Use an `https://` URL for `ITKJ_SERVER_URL`, or an address that stays on the host or a private network (for a server
published on the same host: `http://host.docker.internal:8080`). A plain http address moves to https by itself once
the server is switched to https (patch 0028). Whoever can answer that URL decides which tokens are valid. When the IT-Kajigger token key changes, hbbs picks the new one up within 5 minutes; restart hbbs to apply it at
once.

Upstream's own options still work as environment variables or flags (`ALWAYS_USE_RELAY=Y`, `MAX_MESSAGE_KB`,
`SINGLE_BANDWIDTH`, ...; see `hbbs --help` and `hbbr --help`). `ALWAYS_USE_RELAY=Y` on hbbs sends every session
through the relay, which keeps device addresses from viewers at the cost of relay bandwidth.

## Ports

| Port | Service | Published | Use |
|---|---|---|---|
| 21115/tcp | hbbs | yes | NAT type test and online status. |
| 21116/tcp | hbbs | yes | Connection requests from viewers, answers from devices. |
| 21116/udp | hbbs | yes | Device registration and heartbeat. Devices must be able to reach it. |
| 21117/tcp | hbbr | yes | Relay. |
| 21118/tcp | hbbs | **no** | WebSocket variant of 21116. |
| 21119/tcp | hbbr | **no** | WebSocket variant of 21117. |

The Compose file publishes the ports on IPv4 only, and the rendezvous host should have no AAAA record. Docker's
userland proxy hands IPv6 clients to the containers as the bridge gateway's IPv4 address, so hbbs and hbbr would see
every IPv6 client as one address: they would share one connection limit, relay allowance, registration limit, and
token lockout, so one IPv6 client could use them up for all the others, and hbbs would hand devices the gateway
address to punch to. To serve IPv6, enable IPv6 in Docker (`"ipv6": true, "ip6tables": true` in `daemon.json`, and
an IPv6 network for this project), publish the ports on `[::]` too, and then add the AAAA record.

The two WebSocket ports are open inside the containers but not published. hbbs trusts the `X-Real-IP` /
`X-Forwarded-For` header on them, so exposed directly they let a caller choose the address the lockout counts
against. The token check applies to them all the same. Publish them only behind a TLS-terminating reverse proxy that
overwrites those headers, and only if a client needs WebSocket mode.

## The key pair

hbbs creates `data/id_ed25519` (private, mode 0600) and `data/id_ed25519.pub` (public, world-readable) on first start
and reuses them afterward. Back the folder up: a new key pair means every device and viewer has to be given the new
public key. `data/db_v2.sqlite3` is the list of registered devices. hbbs reads it at the start. Rows added
while it runs count within a minute; stop hbbs before you replace the file.

Devices and viewers need the content of `id_ed25519.pub`. IT-Kajigger reads it by itself when it can see the file:
mount it read-only into the IT-Kajigger container and point `KAJIGGER_REMOTE_KEY_FILE` at it, for example
`- /home/<user>/itkj-remote/data/id_ed25519.pub:/run/itkj-remote/id_ed25519.pub:ro` and
`KAJIGGER_REMOTE_KEY_FILE=/run/itkj-remote/id_ed25519.pub`. Mount the file, not the folder.

## Build and run

The install script (`deploy/install.sh`, `--remote yes`) does all of this on the IT-Kajigger server's host, and
connects the two. By hand, or on another host:

Needs Docker with Compose and outbound access to github.com, crates.io, and Docker Hub during the build. Nothing is
installed on the host besides the image.

```sh
cp .env.example .env        # set ITKJ_PUBLIC_HOST and ITKJ_SERVER_URL
mkdir -p data               # owned by the user in ITKJ_UID / ITKJ_GID
docker compose build        # about 12 minutes on a 4-core machine; everything is compiled from source
docker compose up -d
docker compose ps           # both services "healthy"
docker compose logs hbbs    # look for "ITKJ token key loaded from ..."
./test.sh                   # requests without a valid token must be refused
```

The unit tests run with `docker build --build-arg RUN_TESTS=1 -t itkj-remote-server:local .` (a second, unoptimized
compile on top of the normal build: about 11 more minutes).

`./test.sh KEY_FILE` runs the whole exchange, accepted and refused, including a relayed message through hbbr. It needs
the private half of the token key, so it is for a stack started with a test key:

```sh
docker run --rm -v "$PWD:/work" -w /work itkj-remote-server:local itkj-probe keygen --out test-token-key
# prints the public key; put it in .env as ITKJ_TOKEN_PUBLIC_KEY, then: docker compose up -d
./test.sh test-token-key
```

A stack that should take its key from IT-Kajigger must not keep `ITKJ_TOKEN_PUBLIC_KEY` set to a test key.

`./test-strict.sh test-token-key` checks the two later switches: start the stack with `ITKJ_REQUIRE_KEY_EXCHANGE=1`
and `ITKJ_RELAY_REQUIRE_TICKET=1` in `.env` first. Clear text tokens must be refused and relays without a ticket must
not pair. `./test.sh` notices the ticket switch by itself and checks whichever way hbbr runs.

A stack that takes its token key from IT-Kajigger cannot use a test key: IT-Kajigger's private key is sealed in its
database and never leaves it. Run the same checks there with a token from IT-Kajigger itself:

```sh
KAJIGGER_API_KEY_FILE=~/kajigger-api-key ./test-strict.sh --kajigger https://rmm.example.com 34
```

The script starts a remote control session on device 34 (its number in IT-Kajigger) through the API, takes the module
ID and the token from the launch link, runs the six checks against that device, and ends the session when it stops.
The file holds an API key of a technician who may start remote control on that device; the key is read from the file
and handed to `curl` on its standard input, so it never appears on a command line. The session's password is never
printed or used. The session is in the audit log and the device's activity like any other, with the reason
"test-strict.sh". The relay checks ask for the relay address hbbs gives devices (its `-r` argument), because a device
ignores a relay its server did not offer, and read hbbr's log, because a real device does not answer the probe through
the relay.
Whether the refused clear-text requests reached the device is in the module's log on the device, which the script
cannot read. The device must be ready for remote control; when its policy asks the signed-in user, someone must be
signed in (nobody is asked to accept anything, because no viewer signs in).

## Upgrading to a newer upstream commit

The device key pair and database in `data/` are not touched by an upgrade.

1. Get the patched tree: check out branch `itkj` of the private repository, or rebuild it from this folder:
   ```sh
   git clone https://github.com/rustdesk/rustdesk-server && cd rustdesk-server
   git checkout -b itkj 680b60395ecf99a76f74a1d934e453bb6e5e0aa2
   git am /path/to/IT-Kajigger/remote/server/patches/*.patch
   ```
2. Move it onto the new commit and resolve conflicts (the hunks in `src/rendezvous_server.rs` and `src/main.rs` are
   marked `ITKJ:`):
   ```sh
   git fetch origin
   git rebase --onto <new commit> 680b60395ecf99a76f74a1d934e453bb6e5e0aa2 itkj
   git submodule update --init --recursive
   ```
3. Re-read what the rebase cannot check for you:
   - the three dispatchers in `src/rendezvous_server.rs` (`handle_udp`, `handle_tcp`, `handle_listener2`): any new
     message that names a target ID, or `PunchHoleRequest` handled on UDP again by a path that does not go through
     `handle_punch_hole_request`, needs the check;
   - every place hbbs builds a message for the device (`PunchHole`, `FetchLocalAddr`, forwarded `RequestRelay`): new
     fields the device obeys must come from the token, not from the viewer;
   - `libs/hbb_common/protos/rendezvous.proto` still has `control_permissions` and `controlled_context` on those three
     messages with the numbers the client uses;
   - `Cargo.lock`: patch 0007 changes it (reqwest 0.12, rustls 0.23). On a newer upstream that already has those
     versions, drop the patch; otherwise check that the backport still applies and that `cargo build --locked`
     passes.
4. Regenerate the patches and point the build at the new commit:
   ```sh
   rm /path/to/IT-Kajigger/remote/server/patches/*.patch
   git format-patch --zero-commit --no-signature -o /path/to/IT-Kajigger/remote/server/patches <new commit>..itkj
   ```
   Change `UPSTREAM_COMMIT` in `Dockerfile` (two places) and the commit named in this file, and push `itkj` and the new
   `upstream` to the private repository.
5. Build with the tests, restart, and check: `docker build --build-arg RUN_TESTS=1 -t itkj-remote-server:local .`,
   `docker compose up -d`, `./test.sh`.

## Moving the relay to another host

The relay carries all the bandwidth, so it is the part to move or to multiply. hbbr needs the server's public key and
nothing else: no private key, no database, no connection to hbbs.

1. On the relay host, copy this folder, build the image, and run only hbbr with the public key spelled out:
   ```yaml
   name: itkj-remote-relay
   services:
     hbbr:
       image: itkj-remote-server:local
       build: .
       restart: unless-stopped
       command: ["hbbr", "-k", "<content of data/id_ed25519.pub on the rendezvous host>"]
       ports:
         - "21117:21117"
   ```
   Open 21117/tcp to viewers and devices.
2. On the rendezvous host, set `ITKJ_RELAY_ADDRESS=<relay host>:21117` in `.env` and run `docker compose up -d hbbs`.
   hbbs resolves the name at startup and drops an address that does not resolve (the log shows `relay-servers=[...]`).
   Several relays can be listed, separated by commas; hbbs then hands out the ones that currently accept connections
   in turn.
3. Set the same relay address in IT-Kajigger's remote access settings.
4. Stop the local relay: `docker compose stop hbbr`. Sessions running through it end; new ones use the new relay.

## Turning on the device token check (review pass 2)

Without it, a device acts on any rendezvous datagram that reaches it, so someone who can send the device a datagram
(on its network, or a program on the device) goes around hbbs's token check and is stopped only by the one-session
password. With it, hbbs forwards each token it verified to the device, and the module verifies the token itself with
the same key hbbs uses (IT-Kajigger's token public key, which the agent writes into the module as `itkj-token-key`).

Order matters, because a module that has the key refuses every request that arrives without a valid token:

1. Deploy the rendezvous image that forwards tokens (server pass 2). Older modules ignore what it adds.
2. Publish a module release that checks tokens (client pass 2) and let devices upgrade. It changes nothing while it
   has no key.
3. In IT-Kajigger, Remote access settings, turn on **Devices check session tokens**. Devices get the key with their
   next policy and write it into the module.
4. Later, once every viewer in use is from client pass 2: `ITKJ_RELAY_REQUIRE_TICKET=1` on hbbr (when its log shows
   no pair "without a pair ticket") and `ITKJ_REQUIRE_KEY_EXCHANGE=1` on hbbs.

Steps 1 and 2 are safe with every current viewer and module: the rendezvous image's new switches are off, and a
module without a key checks nothing. Rolling back step 4 means turning the switches off.

## Rolling back

Roll back in the reverse order of the upgrade, and only as far as needed. Images: **P3** (patches 0001-0027), **P2**
(0001-0023), **P1** (0001-0014), **0005** (0001-0005). The whole order for every component (viewer, module, agent,
IT-Kajigger) is in `docs/remote-access.md`, "Rolling back"; for this stack:

- **To P2:** swap the image (hbbs and hbbr, in either order). P2 ignores `ITKJ_MAX_FORWARDS_PER_DEVICE`. Going from
  0001-0027 back to 0001-0026 is an image swap with no setting change: the session's share goes, the device's
  ceiling stays.
- **To P1:** first turn **Devices check session tokens** off in IT-Kajigger and wait until the remote access settings
  page shows no online device still to confirm it (a device with the key refuses every request from an hbbs that does
  not forward tokens). Then set `ITKJ_RELAY_REQUIRE_TICKET` empty and restart hbbr (or roll hbbr back in the same step):
  P1 issues no tickets, so an hbbr that requires them fails every relay session. Then roll hbbs back.
  `ITKJ_REQUIRE_KEY_EXCHANGE` needs no step: P1 does not know it, and viewers from 1.5.3-itkj.7 on use the exchange
  anyway.
- **To 0005:** everything for P1, then `ITKJ_REQUIRE_KEY_EXCHANGE` empty while still on P2 or later, and every
  technician's viewer back at 1.5.3-itkj.6 or earlier: later viewers refuse a server without the key exchange (patch
  0013), so every session would fail. Modules may stay at 1.5.3-itkj.7 or later with the device setting off.
- **Never an upstream image:** it checks no session token, so anyone with the server key (it is in every launch link)
  and a device ID can ask to reach that device.

hbbs and hbbr may run different images: an hbbr from P2 on with `ITKJ_RELAY_REQUIRE_TICKET` empty works with any
hbbs, and an hbbr from P1 or earlier ignores tickets. Images before P2 ignore `ITKJ_REQUIRE_KEY_EXCHANGE` and
`ITKJ_RELAY_REQUIRE_TICKET`.

## Known limits

- **Device registration and the device's leg are UDP.** Registration is unauthenticated (an offline device's ID can be
  taken over, and a flood of made-up IDs can hold off new devices for as long as it lasts), and the session token
  crosses from hbbs to the device in clear text. A design for registration over the encrypted TCP channel, which needs
  hbbs and the module together, is in the server report of review pass 3.
- **The token crosses the network as it is unless the viewer uses the key exchange.** hbbs offers it on TCP 21116
  (patch 0013); a viewer that does not take it sends the token in a plain `PunchHoleRequest` / `RequestRelay`.
  Someone who can read that traffic can replay the token until it expires, for the same device only, and still needs
  the one-session password or the user's approval on the device. A viewer from client pass 1 on (patch 0053) requires
  the exchange whenever it carries a token, and `ITKJ_REQUIRE_KEY_EXCHANGE=1` makes hbbs refuse a token sent without
  it, once every viewer in use does. Keep the token life short.
- **The relay address in a viewer's `RequestRelay` is passed to the device as sent.** hbbs does not compare it with
  its own `-r` list. The device module does: it ignores a relay request naming a relay that it did not itself get from
  hbbs in the last 10 minutes and that is not its own configured relay.
- **A device's own relay setting wins over `-r`.** A device with a `relay-server` option uses that and tells the
  viewer so. Keep that option, `ITKJ_RELAY_ADDRESS`, and IT-Kajigger's relay address the same.
- **hbbs must answer UDP from the address devices send to.** A module from client pass 2 (patch 0057) ignores
  datagrams that do not come from its rendezvous server's address, so hbbs behind a NAT or load balancer that answers
  from another address loses every device. The Compose deployment answers from the published address.
- **Devices register over UDP only, without authentication**, as in upstream's open-source server. Someone who can
  send hbbs datagrams can register the ID of a device that is offline (a live registration stays put for 30 seconds
  after its last refresh, patch 0022). With the device token check on (above), a datagram sent straight to a device
  needs a valid token for that device; the hbbs-to-device leg is still clear-text UDP, so someone on that path sees the
  token and can replay it to that device until it expires (the one-session password still gates the session).
- **The relay pairs connections without a ticket until `ITKJ_RELAY_REQUIRE_TICKET=1`** (patch 0019), which waits for
  every viewer in use to send tickets.
