# Outgoing email through Microsoft 365 and Google Workspace, without SMTP

Date: 2026-12-18. Status: **approved by the maintainer on 2026-12-18 with every recommended answer** (section 10).
Written against `main` at 82c52e6f (server 0.1.22) on branch `claude/mail-api-send`.

## 1. What it is

An administrator picks how IT-Kajigger sends email: **SMTP** (as today), **Microsoft 365**, or **Google Workspace**.
The two new methods send through the provider's API with modern authentication (Microsoft Graph `sendMail`, the
Gmail API `messages.send`), so they keep working when a tenant turns SMTP AUTH off. Exchange Online turns basic
authentication for SMTP AUTH off by default in existing tenants from the end of January 2027 (exemptions until
March 31, 2027), new tenants no longer have it, and the final removal date comes in the second half of 2027. Every
email IT-Kajigger sends follows the one choice, and **Send test email** proves it works.

## 2. What exists

- **`internal/mail`** builds every message the same way (`Message.Build`): RFC 5322 with CRLF, a Message-ID in the
  sender's domain, In-Reply-To and References, `Auto-Submitted`, and an HTML part with the logo inline when one is
  uploaded. `SendRaw` delivers it over SMTP with a user name and password (`mail` setting plus the sealed
  `mail.password`), set under Administration › Settings › Outgoing email (`/settings-mail`, with a test button).
- **Microsoft 365 is already connected for inbound ticket mail.** A ticket mailbox of kind `graph` holds a tenant ID,
  client ID, and sealed client secret, reads mail through Graph with client credentials (`mail.Graph`), and with
  **send ticket email from this mailbox** (`send_via_graph`) sends its tickets' email with `sendMail` as MIME
  (`Graph.SendMIME`). Google is not supported for inbound or outbound mail.
- **Who sends what, and how, today:**

  | What | Code | Goes out through |
  | --- | --- | --- |
  | Ticket notifications (7 kinds), queued with retries | `psa/email.go` `sendOutbox` | the ticket's Microsoft 365 mailbox when it sends, else SMTP |
  | Portal invitation and sign-in link | `psa/portal.go` `sendDirect` | the first Microsoft 365 mailbox that sends, else SMTP |
  | Invoices and quotes (a link, no attachment) | `billing/invoices.go`, `quotes.go` | SMTP |
  | Test email | `billing/billing.go` `testMail` | SMTP |
  | Guest invitation, "guest connected" notice | `rmm/remote_guest.go` | SMTP |
  | Remote support code | `rmm/remote_support.go` | SMTP |
  | Alert email, including server backup and update notices (`rmm.NotifySystem`) | `rmm/notify.go` | each email channel's **own** SMTP server |

- **No outgoing email carries a file attachment today.** The only extra part is the logo (at most 1 MB). Invoice
  PDFs do not exist yet; invoice email carries the "view and pay" link.
- **Threading does not depend on our Message-ID surviving.** `mailbox.go` files a reply under its ticket by the
  thread reference `kj-ticket-<id>@<host>` that every ticket email carries in References, then by our stored
  Message-IDs, then by `[#1004]` in the subject.

## 3. Decisions

Each has a recommendation. Section 10 lists them for the maintainer to answer.

### D1. One delivery method for all outgoing email

The `mail` setting gains `method`: `smtp` (the default, and what every existing install has), `microsoft365`, or
`google`. `mail.SendMessage` (behind `mail.Send`) picks the transport, so the test button, invoices, quotes, and
guest and support-code email follow it without changes of their own; the ticket outbox, the portal, and alert
channels change as below.

Two existing behaviors stay:

- A Microsoft 365 ticket mailbox with **send ticket email from this mailbox** keeps sending its own tickets' email,
  whatever the method is. Its replies come back to the same mailbox.
- While the method is SMTP, portal email keeps preferring such a mailbox, as today. With Microsoft 365 or Google
  chosen, portal email follows the method like everything else.

**Alert email channels** gain **Send through: Outgoing email (default) | Its own SMTP server**. A new channel
defaults to outgoing email, so it needs only its recipients. An existing channel has an SMTP host and keeps using
it, unchanged. This is how server backup and update notices reach Microsoft 365 or Google.

### D2. Microsoft 365: app-only, limited to one mailbox

**Recommendation: app-only (client credentials), with Exchange Online's RBAC for Applications giving the app the
`Application Mail.Send` role for the sending mailbox only.** The app then gets **no** `Mail.Send` permission in
Entra ID: permissions add up, so an unscoped Entra grant would cancel the mailbox limit. Microsoft calls
application access policies (the Entra permission plus a policy) legacy, replaced by RBAC for Applications, with no
retirement date yet. They still work, and the docs describe them for tenants that already use them.

- No person signs in, so nothing breaks when someone changes a password, leaves, or is caught by a Conditional
  Access change. There is no refresh token to lapse after 90 unused days.
- No redirect URL: IT-Kajigger only calls `login.microsoftonline.com` and `graph.microsoft.com` outward.
- Exchange limits the app to the one mailbox, so a stolen credential cannot send as anyone else.
- It is the connection inbound ticket mail already uses, so one app registration can do both.

Rejected: a delegated sign-in with a refresh token. It needs a public redirect URL over HTTPS, or the device code
flow, which a Microsoft-managed Conditional Access policy blocks by default. The token lapses after 90 days unused
and ends when an administrator resets the person's password or revokes their sessions. And it sends as a person
rather than a service mailbox.

### D3. Microsoft 365 credential: certificate or client secret, certificate recommended

**Recommendation: support both. Offer the certificate first.**

- **Certificate.** IT-Kajigger makes an RSA key pair and a self-signed certificate valid for two years, keeps the
  private key sealed, and offers the public certificate (`.cer`) for download. The administrator uploads it to the
  app registration. No secret is ever copied between screens, and tenants whose app management policy forbids
  client secrets can still connect. The client assertion is a JWT signed with the key (section 5.1).
- **Client secret.** Pasted in, sealed. Kept because existing ticket mailboxes use it and it is the quickest setup.
  Microsoft caps secrets at two years, recommends under one, and advises certificates for production; the page says
  so.
- **Renewal.** The page shows the certificate's expiry. Thirty days ahead, a notice goes to the alert channels, as
  a failed server backup does. **Create a new certificate** keeps signing with the current one until a test email
  with the new one succeeds, so a renewal never stops mail.

Ticket mailboxes get the same choice, since they share `mail.Graph`.

### D4. Reuse the Microsoft 365 connection that ticket mail already has

When a Microsoft 365 ticket mailbox exists, the Microsoft 365 method offers it first: **Send from the ticket mailbox
support@example.com**. IT-Kajigger then uses that mailbox's tenant, app, credential, and cached access token, and
sends from its address. Nothing new is set up in the tenant if the app already has `Mail.Send` for that mailbox
(the ticket mailbox steps already ask for it).

Otherwise, the method takes its own tenant ID, client ID, credential, and sending mailbox (a shared mailbox is fine
and needs no license).

To share one token cache, the Graph client cache moves from `psa` into `internal/mail` (keyed by mailbox ID or
"outgoing", dropped when the row or setting changes).

### D5. Google Workspace: a service account with domain-wide delegation

**Recommendation: a service account with domain-wide delegation, scope `https://www.googleapis.com/auth/gmail.send`
only, impersonating the sending user.**

- No redirect URL, no consent screen, and no person's sign-in to expire. A Gmail refresh token, by contrast, is
  revoked when that user changes their password.
- The administrator uploads the service account's JSON key. IT-Kajigger keeps the service account's email, client
  ID, and key ID, and seals the private key. It always uses Google's fixed token URL, never the one in the file.

Two costs, both said plainly on the settings page and in the docs:

- **Delegation cannot be limited to one user.** Whoever holds the key can send as any user in the domain. The key
  lives only sealed inside IT-Kajigger, is never shown or logged again, and the steps put the service account in a
  Google Cloud project of its own with no other access.
- **Google Cloud organizations created since May 3, 2024 block key creation by default.** The steps say how an
  organization policy administrator exempts this one project.

Rejected for now: an OAuth sign-in with a refresh token. It needs a web redirect URL over HTTPS on a domain with a
public suffix (no addresses, no `.lan`), and a consent screen. The token ends silently when the mailbox owner changes
their password or it goes six months unused, and Google's device flow does not allow Gmail scopes. It is the
least-privilege choice (one mailbox), so it can be added later if MSPs ask; the transport code would be shared.

### D6. Sending details

- **Same message, three transports.** `Message.Build` produces the bytes for all three; nothing about headers,
  branding, or the subject tag changes per method.
  - Microsoft 365: `POST /users/{mailbox}/sendMail`, `Content-Type: text/plain`, the base64 MIME (existing
    `SendMIME`). A copy lands in the mailbox's Sent Items.
  - Google: `POST https://gmail.googleapis.com/upload/gmail/v1/users/me/messages/send?uploadType=media` with
    `Content-Type: message/rfc822` and the raw bytes. A copy lands in Sent.
- **From and send-as.** Microsoft 365 sends from the sending mailbox, so From is that address and only the display
  name is configurable. Google sends as the impersonated user; From may be that user's address or one of its
  aliases or verified "send mail as" addresses (an optional field), since Gmail rewrites any other From.
- **Threading.** In-Reply-To, References, and `[#1004]` are in the MIME. Neither provider documents whether it keeps
  a caller's Message-ID: Microsoft says Exchange passes MIME on "more or less intact", and Gmail is reported to keep
  a well-formed one. If one is replaced, replies still thread by the `kj-ticket-` reference and the subject tag
  (section 2), which `mailbox.go` checks first and last. Reading back the provider's Message-ID would need a read
  scope, so IT-Kajigger does not. The real-tenant run (stage 3) checks all three headers on the received copy.
- **Attachments.** `Message` gains `Attachments` (multipart/mixed), so invoice PDFs can be added later without
  touching the transports. Limits:
  - Microsoft documents no size limit for a MIME `sendMail`; Graph requests are generally capped near 4 MB, and a
    3 MB MIME cap is reported. IT-Kajigger refuses a message over 3 MB on this route with "The email is 5.2 MB;
    Microsoft 365 takes at most 3 MB through Graph in one request."
  - The Gmail upload takes up to 35 MB.
  - Graph's larger route (a draft, upload sessions of up to 150 MB per attachment, then send) also needs
    `Mail.ReadWrite` on the mailbox, so it waits until attachments exist. Today's largest message is under 2 MB (the
    logo is at most 1 MB).
- **Throttling and retries.**
  - A throttled answer is not a failure: Graph 429 or 503 with `Retry-After`, Gmail 429 (too many concurrent
    requests, or "User-rate limit exceeded (Mail sending)", which can last hours), Gmail 403 `rateLimitExceeded` or
    `userRateLimitExceeded`. The ticket outbox puts the message back for `Retry-After` (at least one minute, at most
    an hour) without using up an attempt, and stops sending through that method for the rest of the batch. A
    message still throttled 24 hours after it was queued fails, naming the provider's limit.
  - Direct sends (test, invoice, quote, codes) wait once when `Retry-After` is 10 seconds or less, then report, for
    example, "Microsoft 365 is limiting how fast this mailbox can send; try again in a few minutes."
  - The limits: Exchange Online allows 30 messages a minute (it holds the rest back) and 10,000 recipients a day per
    mailbox. Graph allows four requests at once per app and mailbox; the outbox sends one at a time. Gmail allows
    about 60 sends a minute per user through the API, and Google Workspace 2,000 messages and 10,000 recipients a
    day per user. Both cap a message at 500 recipients, far above what IT-Kajigger sends.
  - Other errors follow the outbox's existing schedule (1, 5, 15, 60, 240 minutes; failed after six attempts).
- **Errors an administrator sees** name the cause and the fix, then the provider's own message, cut to one line.
  Examples:

  | Provider answer | What the page says |
  | --- | --- |
  | `AADSTS7000215` (invalid secret) | Microsoft rejected the client secret. It may have expired: create a new one in the app registration and enter it here. |
  | `AADSTS700027` (certificate not found) | Microsoft does not know this certificate. Upload IT-Kajigger's certificate (.cer) to the app registration. |
  | `AADSTS700016` (no such app) | There is no app with this client ID in the tenant. Check the client ID and tenant ID. |
  | `AADSTS90002` (no such tenant) | The tenant ID is wrong. |
  | Graph `403 ErrorAccessDenied` | The app may not send from support@example.com. Give it Mail.Send for this mailbox (step 4); a new role assignment can take up to two hours. |
  | Graph `404` user or mailbox not found | support@example.com has no Exchange Online mailbox in this tenant. |
  | Google `unauthorized_client` | Domain-wide delegation for this service account is missing the gmail.send scope (step 5). A change can take up to 24 hours, usually minutes. |
  | Google `invalid_grant` (invalid email or user ID) | There is no Google Workspace user support@example.com. |
  | Google `invalid_grant` (invalid JWT signature) | The key was deleted or replaced in Google Cloud. Upload a new key. |
  | Gmail `403` API disabled | Turn on the Gmail API in the service account's Google Cloud project (step 2). |

### D7. Secrets

- Sealed with `app.Vault`, never returned, never logged:
  - Microsoft client secret: setting `mail.graph_secret`; ticket mailboxes keep `graph_secret_enc`.
  - Microsoft certificate private key: setting `mail.graph_key`; ticket mailboxes get `graph_key_enc`.
  - Google private key: setting `mail.google_key`.
- Public parts are stored plain and shown: the certificate (for download), its SHA-256 thumbprint and expiry, the
  service account's email and client ID (the administrator pastes the client ID into the Admin console).
- The API returns `has_graph_secret`, `has_graph_key`, `has_google_key`. Access tokens live in memory only.
  Request bodies, tokens, and assertions are never put in errors or logs.
- Credentials only ever go to fixed hosts (`login.microsoftonline.com`, `oauth2.googleapis.com`), so changing a
  tenant ID or address does not need the secret typed again. Endpoint overrides exist only in tests.
- Audit: every settings change (`update setting mail`, naming the method and which credentials changed), certificate
  creation and switch-over, and key upload.

### D8. SMTP stays, and existing installs keep working unchanged

- A `mail` setting without `method` is SMTP. No data migration; the SMTP fields and password stay where they are
  and keep working if the method is switched back.
- One migration adds the certificate columns to `mailboxes` (`graph_auth` secret|certificate, `graph_cert`,
  `graph_key_enc`). Existing mailboxes become `secret`.
- Ticket mailboxes, existing alert channels, and portal email behave exactly as before until an administrator
  chooses otherwise.
- **Not switched on by itself:** an install with a sending Microsoft 365 mailbox and no SMTP server gets a one-click
  **Use support@example.com for all outgoing email** on the settings page, not a silent change of sender for
  invoices.

## 4. What an administrator does

### 4.1 Microsoft 365

In the Microsoft Entra admin center, as an Application Administrator or Global Administrator:

1. **App registrations › New registration.** Name it "IT-Kajigger", single tenant, no redirect URI.
2. Copy the **Application (client) ID** and **Directory (tenant) ID** into IT-Kajigger.
3. **Certificates & secrets.** Either upload IT-Kajigger's certificate (`.cer`, downloaded from the settings page),
   or create a client secret and paste its value into IT-Kajigger.
4. Give the app `Mail.Send` for the sending mailbox only, and add **no** Mail permission under API permissions. In
   Exchange Online PowerShell, as an Exchange administrator (IT-Kajigger shows these lines with the values filled
   in; the object ID is the enterprise application's, under Enterprise applications):

   ```powershell
   New-ServicePrincipal -AppId <client-id> -ObjectId <enterprise-app-object-id> -DisplayName "IT-Kajigger"
   New-ManagementScope -Name "IT-Kajigger sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'support@example.com'"
   New-ManagementRoleAssignment -App <enterprise-app-object-id> -Role "Application Mail.Send" -CustomResourceScope "IT-Kajigger sender"
   Test-ServicePrincipalAuthorization -Identity <enterprise-app-object-id> -Resource support@example.com
   ```

   It can take from 30 minutes to two hours to apply. A tenant that already uses an application access policy can
   keep it (the `Mail.Send` permission with admin consent, limited by the policy); the docs describe that too.
5. In IT-Kajigger: **Outgoing email › Microsoft 365**, enter the IDs, the credential, and the sending address;
   save; **Send test email**.

When a Microsoft 365 ticket mailbox already exists, step 5 is "choose it", and steps 1 to 4 are already done if
the app has `Mail.Send` for that mailbox.

### 4.2 Google Workspace

1. In the Google Cloud console, **create a project** for IT-Kajigger.
2. **APIs & Services › Library › Gmail API › Enable.**
3. **IAM & Admin › Service accounts › Create.** No roles. Open it and copy its **Unique ID** (the client ID).
4. **Keys › Add key › JSON.** If key creation is blocked (the default for organizations created since May 2024), an
   organization policy administrator exempts this project from the key-creation policy, as Google's documentation
   for creating keys describes.
5. In the Google Admin console, as a super administrator: **Security › Access and data control › API controls ›
   Manage domain-wide delegation › Add new.** Paste the client ID and the scope
   `https://www.googleapis.com/auth/gmail.send`.
6. In IT-Kajigger: **Outgoing email › Google Workspace**, upload the JSON key, enter the sending user (and an alias
   to send as, if wanted), save, **Send test email**. Then delete the downloaded key file.

### 4.3 What the settings page asks for

- **Send with:** SMTP | Microsoft 365 | Google Workspace. Each shows only its own fields; switching back keeps the
  other methods' saved values.
- **Microsoft 365:** a ticket mailbox to send from, or: tenant ID, client ID, sending mailbox, and **Certificate**
  (Create certificate, Download .cer, thumbprint, expires) or **Client secret**. From name.
- **Google Workspace:** service account key (upload; shows the service account and its client ID with a copy
  button, and the scope to authorize), sending user, optional send-as address, from name.
- A **How to set this up** panel with the steps above, filled in with the values already entered.
- **Send test email** to the signed-in administrator through the saved method, with the error table's wording on
  failure.

No step needs a public redirect URL, an inbound connection, or HTTPS on IT-Kajigger itself. The server needs
outbound HTTPS to the provider's hosts.

## 5. Server changes

### 5.1 `internal/mail`

- `transport.go`: `type Transport interface { Send(ctx, from string, rcpts []string, raw []byte) error; Limit() int }`
  with `smtpTransport`, `graphTransport`, `gmailTransport`. `SendMessage` loads the setting, builds once, checks the
  size limit, and sends. `Configured(ctx, a)` replaces the `ok` result of `Load` for callers that only ask "can we
  send" (billing, ticket settings, `ownAddresses`).
- `graph.go`: a `Credential` (secret, or certificate with key). The certificate assertion is a JWT signed PS256 with
  the certificate's SHA-256 thumbprint in `x5t#S256`, as Microsoft's current documentation specifies; `aud` is the
  token URL, `iss` and `sub` the client ID, plus `jti`, `iat`, `nbf`, and five minutes of life. It goes as
  `client_assertion` with `client_assertion_type=urn:ietf:params:oauth:client-assertion-type:jwt-bearer`. Older
  documentation used RS256 with a SHA-1 `x5t`; stage 3 confirms which a real tenant takes. Error mapping per D6.
- `gmail.go`: the JWT bearer grant (RS256; `iss` the service account, `sub` the sending user, `scope` gmail.send,
  `aud` the token URL, one hour), token cache, and the upload send.
- `cert.go`: make a key pair and a self-signed certificate; thumbprint and expiry.
- `ratelimit.go`: the throttled-error type carrying `Retry-After`, used by the outbox.

### 5.2 API

- `/settings-mail` (same path, administrators): GET adds `method`, the Microsoft 365 and Google fields, the
  `has_*` flags, the certificate's thumbprint and expiry, and the ticket mailboxes that can send. PUT takes the same
  plus write-only `graph_secret` and `google_key` (the JSON file's text). `POST /settings-mail/certificate` makes a
  new certificate; `GET /settings-mail/certificate.cer` downloads the public part.
- `/mailboxes`: `graph_auth`, certificate fields, and the same certificate endpoints per mailbox.
- Alert channels: email config gains `send_via` (`outgoing` | `smtp`); `host` and `from` are required only for
  `smtp`.

### 5.3 Callers

`billing` and `psa` stop reading `mail.Load` for "configured". `sendOutbox` sends through the ticket's mailbox or
`mail.SendMessage` and handles the throttled error. `sendDirect` follows D1. `rmm/notify.go` uses
`mail.SendMessage` for `send_via: outgoing`.

## 6. UI changes

- **Administration › Settings › Outgoing email:** the method choice and its fields (4.3), the steps panel, the test
  card (unchanged in place).
- **Ticket email › mailbox:** Certificate or Client secret for Microsoft 365 mailboxes.
- **Notifications › email channel:** Send through Outgoing email or its own SMTP server; only recipients are
  needed for the first.
- Demo fixtures in `web/src/demo/data/` for each method, and a What's new entry under the next version for
  administrators.

## 7. Tests

- **Unit (`internal/mail`)**, with `httptest` servers standing in for both providers:
  - message building: headers, threading, the subject tag, branding, attachments, size limits;
  - Graph: secret and certificate token requests (the assertion verified against the certificate), the `sendMail`
    body is the base64 MIME, the mailbox is path-escaped, token reuse and expiry, 429 with `Retry-After`, error
    mapping;
  - Gmail: the JWT assertion's claims and signature, the fixed token URL, the upload request (`message/rfc822`,
    bytes unchanged), 429 and daily-limit errors, error mapping;
  - certificate creation, thumbprint, and expiry.
- **Integration (`-tags integration`, `kajigger_features` only; skipped against any other database):** the settings
  API round trip (no secret in any answer, audit rows written), the test email through fake provider endpoints,
  ticket outbox delivery and a throttled retry, invoices through the chosen method, and an alert channel using
  outgoing email.
- `go vet ./... && go build ./...` and the web typecheck. The UI is built into a scratch folder, not
  `server/web/dist`.

## 8. Docs

- A new `docs/outgoing-email.md`: the three methods, section 4's steps, limits, and the error table.
- `docs/api/billing.md` (`/settings-mail`), `docs/api/psa.md` (mailbox credentials), `docs/api/rmm.md` (email
  channels).
- README: outgoing email through SMTP, Microsoft 365, or Google Workspace.

## 9. Stages

1. **Server:** transports, certificate auth for Graph, Gmail, the settings API, callers, alert channels, the
   migration, tests.
2. **UI and docs:** the settings page, mailbox credential choice, alert channel option, demo fixtures, What's new,
   docs.
3. **Real tenants (needs the maintainer):** one Microsoft 365 tenant and one Google Workspace domain where an app
   registration and a service account may be created. Through each: a test email, a ticket notification and a reply
   to it (threading), and an invoice. Checks: the certificate assertion is accepted, the received copy keeps our
   Message-ID, In-Reply-To, and References, and the setup steps work as written. Nothing is done in a real tenant
   without the maintainer naming it first.

## 10. Questions for the maintainer

1. Microsoft 365: app-only with `Mail.Send` limited by RBAC for Applications (**recommended**), or a delegated
   sign-in?
2. Microsoft 365 credential: certificate made by IT-Kajigger plus client secret, certificate first
   (**recommended**); secret only; or certificate only?
3. Google Workspace: service account with domain-wide delegation (**recommended**), an OAuth sign-in, or both?
4. Alert email channels: new ones send through outgoing email by default, existing ones unchanged
   (**recommended**)?
5. Attachments: support them in the message now, enforce each method's one-request limit, and build Graph's larger
   route when invoice PDFs exist (**recommended**)?
6. An install with a sending Microsoft 365 ticket mailbox and no SMTP: offer it in one click (**recommended**), or
   use it automatically?
