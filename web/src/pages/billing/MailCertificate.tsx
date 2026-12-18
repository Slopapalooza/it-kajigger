// Microsoft 365 certificates (outgoing email, ticket mailboxes) and the setup steps for Microsoft 365 and Google
// Workspace. IT-Kajigger makes the key pair: the administrator downloads the certificate and uploads it to the app
// registration; the private key never leaves the server.
import { Download, KeyRound, Plus, Trash2 } from "lucide-react";
import type { ReactNode } from "react";
import { Badge, Button } from "@/components/ui";
import { fmtDate } from "@/lib/format";
import { CopyButton, CopyField } from "@/pages/automation/shared";
import { Note } from "./common";

export type CertView = { thumbprint: string; subject: string; not_before: string; expires_at: string; pem: string };

export function downloadCertificate(cert: CertView, fileName: string) {
  const blob = new Blob([cert.pem.replace(/\r?\n/g, "\r\n")], { type: "application/x-x509-ca-cert" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = fileName;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function daysLeft(iso: string) {
  return Math.floor((new Date(iso).getTime() - Date.now()) / 86_400_000);
}

function Expiry({ at }: { at: string }) {
  const d = daysLeft(at);
  if (d < 0) return <Badge tone="red" dot>Expired {fmtDate(at)}</Badge>;
  if (d <= 30) return <Badge tone="yellow" dot>Expires {fmtDate(at)}</Badge>;
  return <span>{fmtDate(at)}</span>;
}

function CertRow({ cert, fileName, actions }: { cert: CertView; fileName: string; actions?: ReactNode }) {
  return (
    <div className="space-y-2">
      <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1 text-[13px]">
        <dt className="text-ink-500">Thumbprint</dt>
        <dd className="flex min-w-0 items-center gap-2"><span className="truncate font-mono text-[12px] text-ink-900">{cert.thumbprint}</span><CopyButton text={cert.thumbprint} size="sm" variant="ghost" label="Copy" /></dd>
        <dt className="text-ink-500">Expires</dt>
        <dd><Expiry at={cert.expires_at} /></dd>
      </dl>
      <div className="flex flex-wrap gap-2">
        <Button size="sm" icon={Download} onClick={() => downloadCertificate(cert, fileName)}>Download certificate (.cer)</Button>
        {actions}
      </div>
    </div>
  );
}

/** The certificate a Microsoft 365 connection signs in with, and a new one waiting for its first successful test. */
export function CertificatePanel({ current, next, fileName, busy, onCreate, onDiscardNext, disabledReason }: {
  current: CertView | null; next: CertView | null; fileName: string; busy?: boolean;
  onCreate: () => void; onDiscardNext: () => void; disabledReason?: string;
}) {
  if (!current) {
    return (
      <div className="space-y-2 text-[13px] text-ink-600">
        <p>IT-Kajigger makes a key pair and a certificate valid for two years. You upload the certificate to the app registration; the private key stays on this server, encrypted.</p>
        <Button size="sm" icon={KeyRound} loading={busy} disabled={!!disabledReason} onClick={onCreate}>Create certificate</Button>
        {disabledReason && <p className="text-xs text-ink-500">{disabledReason}</p>}
      </div>
    );
  }
  return (
    <div className="space-y-3">
      <CertRow cert={current} fileName={fileName}
        actions={!next && <Button size="sm" icon={Plus} loading={busy} onClick={onCreate}>Create a new certificate</Button>} />
      {next && (
        <Note tone="blue">
          <div className="space-y-2">
            <p><span className="font-medium">New certificate, waiting.</span> Upload it to the app registration (keep the old one there for now), then send a test. When the test works, it replaces the current certificate. Until then, email keeps using the current one.</p>
            <CertRow cert={next} fileName={fileName.replace(/\.cer$/, "-new.cer")}
              actions={<Button size="sm" variant="ghost" icon={Trash2} loading={busy} onClick={onDiscardNext}>Discard</Button>} />
          </div>
        </Note>
      )}
    </div>
  );
}

function Steps({ children }: { children: ReactNode }) {
  return <ol className="list-decimal space-y-2 pl-5 text-[13px] leading-relaxed text-ink-700 marker:text-ink-400">{children}</ol>;
}

/** What an administrator does in Microsoft Entra and Exchange Online, with the values already entered. */
export function MicrosoftSteps({ clientId, mailbox, credential }: { clientId: string; mailbox: string; credential: "certificate" | "secret" }) {
  const app = clientId || "<client-id>";
  const box = mailbox || "support@example.com";
  const ps = [
    `Connect-ExchangeOnline`,
    `New-ServicePrincipal -AppId ${app} -ObjectId <enterprise-app-object-id> -DisplayName "IT-Kajigger"`,
    `New-ManagementScope -Name "IT-Kajigger sender" -RecipientRestrictionFilter "PrimarySmtpAddress -eq '${box}'"`,
    `New-ManagementRoleAssignment -App <enterprise-app-object-id> -Role "Application Mail.Send" -CustomResourceScope "IT-Kajigger sender"`,
    `Test-ServicePrincipalAuthorization -Identity <enterprise-app-object-id> -Resource ${box}`,
  ].join("\n");
  return (
    <Steps>
      <li>In the Microsoft Entra admin center, open <b>App registrations › New registration</b>. Name it IT-Kajigger, single tenant, no redirect URI.</li>
      <li>Copy the <b>Application (client) ID</b> and <b>Directory (tenant) ID</b> into the fields here.</li>
      <li>{credential === "certificate"
        ? <>Create the certificate here, download it, and upload it under <b>Certificates & secrets › Certificates</b>.</>
        : <>Under <b>Certificates & secrets › Client secrets</b>, create a secret and paste its <b>value</b> here (not its ID). Secrets expire; a certificate is the better choice.</>}</li>
      <li>
        <p>Let the app send from <b>{box}</b> only. Add <b>no</b> Mail permission under API permissions: Exchange gives it this one mailbox. As an Exchange administrator, in Exchange Online PowerShell (the object ID is the app's, under <b>Enterprise applications</b>):</p>
        <div className="mt-1.5"><CopyField label="PowerShell" value={ps} hint="A new role assignment can take from 30 minutes to two hours to apply." /></div>
      </li>
      <li>Save here, then <b>Send test email</b>.</li>
    </Steps>
  );
}

/** What an administrator does in Google Cloud and the Google Admin console. */
export function GoogleSteps({ clientId }: { clientId?: string }) {
  return (
    <Steps>
      <li>In the Google Cloud console, create a project for IT-Kajigger.</li>
      <li>Under <b>APIs & Services › Library</b>, enable the <b>Gmail API</b>.</li>
      <li>Under <b>IAM & Admin › Service accounts</b>, create a service account with no roles.</li>
      <li>On its <b>Keys</b> tab, add a JSON key and upload the file here. If key creation is blocked (the default for organizations created since May 2024), an organization policy administrator exempts this project from the key-creation policy.</li>
      <li>
        <p>In the Google Admin console, as a super administrator: <b>Security › Access and data control › API controls › Manage domain-wide delegation › Add new</b>. Enter the client ID and this one scope:</p>
        <div className="mt-1.5 space-y-2">
          {clientId && <CopyField label="Client ID" value={clientId} />}
          <CopyField label="Scope" value="https://www.googleapis.com/auth/gmail.send" hint="A change can take up to 24 hours to apply, usually minutes." />
        </div>
      </li>
      <li>Enter the user to send as, save, and <b>Send test email</b>. Then delete the downloaded key file.</li>
    </Steps>
  );
}
