# Outgoing email

Everything IT-Kajigger emails goes out one way: ticket notifications and replies, invoices, quotes, portal sign-in
links, remote support codes, backup and update reports, and alert channels that use it. Choose that way under
**Administration › Settings › Outgoing email**:

| Method | Signs in with | Use it when |
|---|---|---|
| SMTP | A user name and password, or none for a relay | Any mail server or relay. |
| Microsoft 365 | An app registration, with a certificate or a client secret, limited to one mailbox | Your mail is in Exchange Online. Keeps working when SMTP AUTH is off. |
| Google Workspace | A service account with domain-wide delegation, limited to sending | Your mail is in Gmail. No app password needed. |

Exchange Online turns SMTP AUTH (password sign-in for SMTP) off by default for existing tenants from the end of
January 2027, so an install that sends through `smtp.office365.com` with a password should move to Microsoft 365.

Existing installs keep sending through SMTP until an administrator chooses otherwise. A new method is saved and
tested first; the page offers the switch once its test email arrives. The SMTP settings stay saved, so switching
back works at any time.

## Microsoft 365

IT-Kajigger signs in as an app (no user, no redirect URL, nothing that expires when someone changes a password)
and sends through Microsoft Graph from one mailbox. Exchange Online limits the app to that mailbox. A copy of each
message lands in the mailbox's Sent Items.

If a Microsoft 365 ticket mailbox already exists (**Ticket email › Mailboxes**), choose **A ticket mailbox** and
pick it: email then goes out through that mailbox's app registration and credential. The app needs the
`Application Mail.Send` role for it (step 4 below); a ticket mailbox that already sends its own ticket email has it.
When nothing else is set up and such a mailbox exists, the page offers to use it in one click.

Otherwise, as an Application Administrator (or Global Administrator) in the Microsoft Entra admin center:

1. **App registrations › New registration.** Name it IT-Kajigger, single tenant, no redirect URI.
2. Copy the **Application (client) ID** and **Directory (tenant) ID** into the settings page.
3. Choose the credential:
   - **Certificate** (recommended). Click **Create certificate**, download the `.cer` file, and upload it to the
     app registration under **Certificates & secrets › Certificates**. The private key never leaves the server.
   - **Client secret.** Create one under **Certificates & secrets › Client secrets** and paste its **value** (not
     its ID). Secrets expire after at most two years and are easier to leak.
4. Give the app the sending mailbox only. Add **no** Mail permission under API permissions; an Entra permission
   would cover every mailbox in the tenant. As an Exchange administrator, in Exchange Online PowerShell (the
   settings page shows these lines with your values; the object ID is the app's, under **Enterprise
   applications**):

   ```powershell
   Connect-ExchangeOnline
   New-ServicePrincipal -AppId <client-id> -ObjectId <enterprise-app-object-id> -DisplayName "IT-Kajigger"
   New-ManagementScope -Name "IT-Kajigger sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq 'support@example.com'"
   New-ManagementRoleAssignment -App <enterprise-app-object-id> -Role "Application Mail.Send" -CustomResourceScope "IT-Kajigger sender"
   Test-ServicePrincipalAuthorization -Identity <enterprise-app-object-id> -Resource support@example.com
   ```

   A new role assignment takes from 30 minutes to two hours to apply. A tenant that already limits apps with an
   application access policy can keep doing so: grant the `Mail.Send` application permission with admin consent,
   and add the sending mailbox to the policy's group.
5. Enter the mailbox to send from (a shared mailbox needs no license), save, and **Send test email**.

Email goes out from the sending mailbox's address; only the display name (**From name**) can be changed.

### Certificates

A certificate IT-Kajigger creates is valid for two years. The alert channels get a notice 30 days before it
expires and again when it has expired. To replace one:

1. Click **Create a new certificate** and download it. Email keeps going out with the current one.
2. Upload the new one to the app registration, next to the old one.
3. **Send test email** (or **Test** on a ticket mailbox). The test signs in with the new certificate; when it
   works, the new certificate replaces the old one. Then remove the old one from the app registration.

**Discard** drops a new certificate that was never uploaded.

## Google Workspace

IT-Kajigger signs in as a service account and sends through the Gmail API as one Workspace user, with permission
to send only (the `gmail.send` scope: it cannot read, change, or delete mail). A copy of each message lands in that
user's Sent folder.

1. In the Google Cloud console, create a project for IT-Kajigger.
2. **APIs & Services › Library › Gmail API › Enable.**
3. **IAM & Admin › Service accounts › Create service account.** Give it no roles.
4. Open the service account, **Keys › Add key › Create new key › JSON**, and upload the downloaded file on the
   settings page. If key creation is blocked (the default for Google Cloud organizations created since May 2024),
   an organization policy administrator exempts this project from the
   `iam.managed.disableServiceAccountKeyCreation` policy.
5. In the Google Admin console, as a super administrator: **Security › Access and data control › API controls ›
   Manage domain-wide delegation › Add new.** Enter the service account's client ID (the settings page shows it
   after the upload, with a copy button) and the scope `https://www.googleapis.com/auth/gmail.send`. A change can
   take up to 24 hours to apply, usually a few minutes.
6. Enter the user to send as, and optionally one of that user's aliases or "Send mail as" addresses to send from.
   Save, **Send test email**, and then delete the downloaded key file.

Domain-wide delegation lets the key send as any user in the domain, so the key is kept only on this server,
encrypted. To replace it, create a new key in Google Cloud, upload it, test, and delete the old key in Google Cloud.

## Limits and retries

| | Microsoft 365 | Google Workspace |
|---|---|---|
| Largest message | 3 MB (one Graph request) | 35 MB |
| Sending rate | 30 messages a minute per mailbox; Exchange holds the rest back | About 60 a minute per user |
| Per day | 10,000 recipients per mailbox | 2,000 messages and 10,000 recipients per user |

When a provider asks IT-Kajigger to slow down, queued ticket email waits for the time the provider names (at least
a minute, at most an hour) and tries again without using up an attempt; it fails only if it is still held back a
day after it was queued. A test email or an emailed invoice waits once when the wait is 10 seconds or less, and
otherwise says when to try again. Other errors follow the usual retry schedule of the ticket outbox.

## When something is wrong

The test result and the ticket outbox say what to fix, followed by the provider's own message:

| What the page says | What to do |
|---|---|
| Microsoft rejected the client secret / The client secret has expired | Create a new secret and enter its value. Or switch to a certificate. |
| Microsoft does not accept this certificate | Upload IT-Kajigger's certificate (.cer) to the app registration. |
| There is no app with this client ID in the tenant / The tenant ID is wrong | Copy both IDs again from the app registration's overview. |
| The app may not use the mailbox support@example.com | Run step 4 for that mailbox, or wait up to two hours for a new role assignment. |
| support@example.com has no Exchange Online mailbox in this tenant | Check the address; it must be a mailbox in the app's tenant. |
| The email is 5.2 MB; Microsoft 365 takes at most 3 MB through Graph in one request | Send it through Google Workspace or SMTP, or make it smaller. |
| Domain-wide delegation for this service account is missing the gmail.send scope | Redo step 5 with the client ID shown on the settings page; wait if you just did. |
| There is no Google Workspace user support@example.com, or it is suspended | Check the user to send as. |
| Google does not accept this key | The key was deleted in Google Cloud; upload a new one. |
| Turn on the Gmail API in the service account's Google Cloud project | Redo step 2. |
| … refused the sign-in because this server's clock is wrong | Fix the server's time (NTP). |

## Alert channels

An email alert channel (**Administration › Notifications**) sends through the outgoing email settings by default,
so it needs only its recipients. Choose **Its own SMTP server** to send alerts through a different server. Channels
created before this choice existed keep their own SMTP server.

## Secrets

The SMTP password, the Microsoft client secret, the certificate's private key, and the Google service account key
are stored encrypted, never shown again, and never written to logs. The settings page shows only that one is saved,
and for certificates and service accounts their public parts: the certificate (to download), its thumbprint and
expiry, and the service account's address and client ID. Every change is in the audit log.
