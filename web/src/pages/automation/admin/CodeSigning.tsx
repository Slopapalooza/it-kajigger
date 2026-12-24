// Code signing (administrators): the identity this server signs Windows builds with, how builds get signed, what a
// signature from this server does and does not achieve, and the publishers agents are told to accept.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, Cloud, Download, ExternalLink, FileKey, FlaskConical, RefreshCw, Signature, Upload, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type ChangeEvent, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, cx, ErrorNote, Field, Input, Loading, Modal, PageHeader, Switch, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { daysUntil, fmtBytes, fmtDate, plural } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { TRUST_SIGNING_SENTENCE } from "../policy/types";
import { AdminOnly, CopyButton, isJsonEqual, NumberInput, StringList, useUnsavedGuard } from "../shared";
import { BuildFilesCard } from "./BuildFiles";

type Mode = "self_signed" | "uploaded" | "presigned" | "azure";
type Certificate = {
  subject: string; issuer: string; sha256: string; sha1: string; not_before: string; not_after: string; self_issued: boolean; key: string;
  source?: "generated" | "uploaded"; created_at?: string;
};
type Publisher = { match: "certificate" | "subject"; subject: string; sha256?: string; certificate?: string; self_issued: boolean; current?: boolean; builds?: number };
type AzureCertificate = { subject: string; issuer: string; sha256: string; not_before: string; not_after: string; key: string; seen_at: string };
type Azure = {
  endpoint?: string; account?: string; profile?: string; tenant_id?: string; client_id?: string; has_client_secret?: boolean;
  certificate: AzureCertificate | null;
};
type Signing = {
  mode: Mode; certificate: Certificate | null; timestamp: boolean; timestamp_urls: string[]; trust_on_devices: boolean;
  publishers: Publisher[]; ready: boolean; not_ready_reason: string | null;
  list?: { signed: boolean; seq?: number; key_sha256?: string; problem?: string };
  azure?: Azure;
};

const KEY = ["rmm-signing"];
const CERTIFICATE_URL = "/api/v1/rmm/signing/certificate";

const MODE_TITLE: Record<Mode, string> = {
  self_signed: "Built-in self-signed certificate",
  uploaded: "A certificate file from a private or enterprise certificate authority",
  presigned: "Builds you sign yourself",
  azure: "Azure Artifact Signing",
};

const ARTIFACT_SIGNING_DOCS = "https://learn.microsoft.com/azure/artifact-signing/";
/** Artifact Signing regions and their endpoints, as Microsoft lists them. */
const AZURE_REGIONS: [string, string][] = [
  ["brs", "Brazil South"], ["cus", "Central US"], ["eus", "East US"], ["jpe", "Japan East"], ["krc", "Korea Central"],
  ["ncus", "North Central US"], ["neu", "North Europe"], ["plc", "Poland Central"], ["scus", "South Central US"],
  ["swn", "Switzerland North"], ["wcus", "West Central US"], ["weu", "West Europe"], ["wus", "West US"], ["wus2", "West US 2"], ["wus3", "West US 3"],
];

/** Hex in groups of four, so a fingerprint can be compared by eye. */
const grouped = (hex: string) => hex.toUpperCase().replace(/(.{4})(?=.)/g, "$1 ");

function timestampUrlProblem(v: string): string | null {
  try {
    const u = new URL(v);
    if ((u.protocol !== "http:" && u.protocol !== "https:") || !u.hostname) return "Enter an address that starts with http:// or https://.";
  } catch {
    return "Enter the address of a timestamp service, for example http://timestamp.digicert.com.";
  }
  return null;
}

function StatusBanner({ signing }: { signing: Signing }) {
  const cert = signing.certificate;
  const ok = signing.ready;
  let title: string;
  let text: string;
  if (!ok) {
    title = "Builds cannot be signed yet";
    text = signing.not_ready_reason || "Something is still missing below.";
  } else if (signing.mode === "azure") {
    const az = signing.azure?.certificate;
    title = "Windows builds are signed with Azure Artifact Signing when they are published";
    text = az
      ? `New builds are signed as ${az.subject}, with a certificate Microsoft renews every day. Every signature carries a timestamp.`
      : "The publisher name comes from your certificate profile; it shows here after the first build is signed, or after Test signing.";
  } else if (signing.mode === "presigned") {
    title = "This server accepts builds you sign yourself";
    text = "It does not sign. A Windows build must already carry a signature when you upload it; the server checks it and tells agents to accept its publisher.";
  } else if (cert) {
    title = "Windows builds are signed when they are published";
    text = `New builds are signed as ${cert.subject}. Builds that arrive already signed are kept exactly as they are.`;
  } else {
    title = "Windows builds will be signed when they are published";
    text = "The server creates its own certificate the first time a Windows build is published. You can also create it now, with the name you choose.";
  }
  return (
    <div className={cx("mb-4 flex items-start gap-3 rounded-xl border px-4 py-3", ok ? "border-emerald-200 bg-emerald-50" : "border-amber-200 bg-amber-50")}>
      {ok ? <CheckCircle2 className="mt-0.5 size-5 shrink-0 text-emerald-600" /> : <AlertTriangle className="mt-0.5 size-5 shrink-0 text-amber-600" />}
      <div className={cx("min-w-0 text-[13px] leading-relaxed", ok ? "text-emerald-900" : "text-amber-900")}>
        <p className="font-semibold">{title}</p>
        <p className="mt-0.5 break-words">{text}</p>
      </div>
    </div>
  );
}

function GenerateDialog({ open, onClose, signing, onDone }: { open: boolean; onClose: () => void; signing: Signing; onDone: (s: Signing) => void }) {
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [organization, setOrganization] = useState("");
  const [years, setYears] = useState<number | undefined>(5);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setName("");
      setOrganization("");
      setYears(5);
      setError(null);
    }
  }, [open]);
  const current = signing.certificate;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    if (years === undefined || !Number.isInteger(years) || years < 1 || years > 10) return setError(new Error("Choose a validity of 1 to 10 years."));
    if (name.trim().length > 64 || organization.trim().length > 64) return setError(new Error("The name and the organization are limited to 64 characters each."));
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<Signing>("/rmm/signing/generate", {
        ...(name.trim() ? { common_name: name.trim() } : {}), ...(organization.trim() ? { organization: organization.trim() } : {}), years,
      });
      onDone(res);
      toast("New signing certificate created");
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Create a new certificate"
      description="The server creates a self-signed certificate that is valid for code signing only, and signs new builds with it."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="generate-certificate" loading={busy}>Create certificate</Button>
        </>
      }
    >
      <form id="generate-certificate" onSubmit={submit} className="space-y-3.5">
        {current && (
          <div className="rounded-lg border border-ink-200 bg-ink-50 px-3 py-2.5 text-[13px] leading-relaxed text-ink-700">
            <p><span className="font-semibold text-ink-900">Builds you have already published stay valid.</span> They keep their signature, and agents keep accepting the earlier certificate for as long as a published build is signed with it. Only builds published from now on are signed with the new certificate.</p>
            <p className="mt-1.5">
              The private key of the current certificate{current.source === "uploaded" ? ", which you uploaded," : ""} is erased from the server, so this cannot be undone.
              Managed devices learn the new certificate from the agent within moments.
            </p>
          </div>
        )}
        <Field label="Name" hint="Shown by Windows as the publisher. Leave empty to use your company name followed by Code Signing.">
          <Input value={name} maxLength={64} placeholder="Example MSP Code Signing" onChange={(e) => setName(e.target.value)} />
        </Field>
        <Field label="Organization" hint="Optional. Leave empty to use your company name from Administration, Settings.">
          <Input value={organization} maxLength={64} placeholder="Example MSP" onChange={(e) => setOrganization(e.target.value)} />
        </Field>
        <Field label="Valid for" hint="1 to 10 years. Signatures with a timestamp keep verifying after the certificate expires.">
          <div><NumberInput value={years} min={1} max={10} suffix="years" onChange={setYears} /></div>
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function AzureIdentityCard({ signing }: { signing: Signing }) {
  const cert = signing.azure?.certificate;
  const row = (label: string, value: ReactNode) => (
    <>
      <dt className="text-ink-500">{label}</dt>
      <dd className="min-w-0 text-ink-900">{value}</dd>
    </>
  );
  return (
    <Card title="Signing certificate">
      {cert ? (
        <>
          <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
            {row("Subject", <span className="font-medium break-words">{cert.subject}</span>)}
            {row("Issuer", <span className="break-words">{cert.issuer}</span>)}
            {row("Valid until", <span className="inline-flex flex-wrap items-center gap-2">{fmtDate(cert.not_after)}<Badge tone="blue">Renewed daily</Badge></span>)}
            {row("Key", cert.key)}
            {row("Last used", fmtDate(cert.seen_at))}
          </dl>
          <p className="mt-3 border-t border-ink-100 pt-3 text-[12.5px] leading-relaxed text-ink-500">
            Microsoft keeps the private key and issues a new certificate with this name every day, each valid for 72 hours.
            This is the certificate of the most recent signature; agents accept any certificate with this name that chains to a root Windows trusts.
          </p>
        </>
      ) : (
        <p className="text-[13px] leading-relaxed text-ink-600">
          The certificate comes from Azure with each signature. Its name shows here after the first build is signed, or after Test signing below.
        </p>
      )}
    </Card>
  );
}

function IdentityCard({ signing, onChanged }: { signing: Signing; onChanged: (s: Signing) => void }) {
  const [creating, setCreating] = useState(false);
  if (signing.mode === "azure") return <AzureIdentityCard signing={signing} />;
  const cert = signing.certificate;
  const days = cert ? daysUntil(cert.not_after) : null;
  const row = (label: string, value: ReactNode) => (
    <>
      <dt className="text-ink-500">{label}</dt>
      <dd className="min-w-0 text-ink-900">{value}</dd>
    </>
  );
  return (
    <Card
      title="Signing certificate"
      actions={
        <div className="flex items-center gap-2">
          {cert && (
            <a
              href={CERTIFICATE_URL}
              download="itkj-code-signing.cer"
              className="inline-flex h-7 shrink-0 items-center justify-center gap-1.5 rounded-md border border-ink-200 bg-white px-2.5 text-[13px] font-medium whitespace-nowrap text-ink-800 shadow-sm transition-colors hover:bg-ink-50"
            >
              <Download className="size-3.5" />Download .cer
            </a>
          )}
          <Button size="sm" icon={RefreshCw} onClick={() => setCreating(true)}>Create a new certificate</Button>
        </div>
      }
    >
      {cert ? (
        <>
          <dl className="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-[13px]">
            {row("Subject", <span className="font-medium break-words">{cert.subject}</span>)}
            {row("Issuer", cert.self_issued
              ? <span className="inline-flex flex-wrap items-center gap-2"><Badge>Self-signed</Badge><span className="text-ink-500">Created {cert.source === "uploaded" ? "elsewhere and uploaded" : "by this server"}</span></span>
              : <span className="break-words">{cert.issuer}</span>)}
            {row("Valid until", (
              <span className="inline-flex flex-wrap items-center gap-2">
                {fmtDate(cert.not_after)}
                {days !== null && days < 0 ? <Badge tone="red">Expired</Badge>
                  : days !== null && days <= 60 ? <Badge tone="yellow">{plural(days, "day")} left</Badge>
                  : days !== null && <span className="text-ink-500">{days >= 730 ? `${Math.floor(days / 365)} years left` : `${days} days left`}</span>}
              </span>
            ))}
            {row("Key", cert.key)}
            {row("Fingerprint", (
              <span className="flex items-start justify-between gap-1.5">
                <code className="min-w-0 font-mono text-[12px] leading-relaxed break-all text-ink-800">{grouped(cert.sha256)}</code>
                <CopyButton text={cert.sha256} variant="ghost" />
              </span>
            ))}
            {row("Thumbprint", (
              <span className="flex items-start justify-between gap-1.5">
                <Tooltip content="SHA-1, the value Windows shows as the certificate's thumbprint"><code className="min-w-0 font-mono text-[12px] leading-relaxed break-all text-ink-800">{grouped(cert.sha1)}</code></Tooltip>
                <CopyButton text={cert.sha1} variant="ghost" />
              </span>
            ))}
          </dl>
          <p className="mt-3 border-t border-ink-100 pt-3 text-[12.5px] leading-relaxed text-ink-500">
            {signing.mode === "presigned"
              ? "This certificate is kept but not used while you sign builds yourself. "
              : "The private key is stored encrypted on this server and is never shown. "}
            Download the public certificate to add it to group policy or App Control yourself.
          </p>
        </>
      ) : (
        <p className="text-[13px] leading-relaxed text-ink-600">
          There is no certificate yet.{" "}
          {signing.mode === "self_signed"
            ? "The server creates one the first time a Windows build is published, named after your company. Create it now if you would like to choose the name."
            : signing.mode === "uploaded" ? "Upload your certificate and its private key below."
            : "None is needed while you sign builds yourself."}
        </p>
      )}
      <GenerateDialog open={creating} onClose={() => setCreating(false)} signing={signing} onDone={onChanged} />
    </Card>
  );
}

function ModeOption({ mode, selected, active, onSelect, children }: { mode: Mode; selected: boolean; active: boolean; onSelect: () => void; children: ReactNode }) {
  return (
    <div className={cx("rounded-lg border transition-colors", selected ? "border-brand-300 bg-brand-50/40" : "border-ink-200")}>
      <label className="flex cursor-pointer items-start gap-3 px-3.5 py-3">
        <input type="radio" name="signing-mode" className="mt-1 size-4 accent-brand-600" checked={selected} onChange={onSelect} />
        <span className="min-w-0 flex-1">
          <span className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink-900">{MODE_TITLE[mode]}{active && <Badge tone="green" dot>In use</Badge>}</span>
          <span className="mt-0.5 block text-[13px] leading-relaxed text-ink-600">{children}</span>
        </span>
      </label>
    </div>
  );
}

type AzureFields = { endpoint: string; account: string; profile: string; tenant_id: string; client_id: string };
const azureFieldsOf = (s: Signing): AzureFields => ({
  endpoint: s.azure?.endpoint ?? "", account: s.azure?.account ?? "", profile: s.azure?.profile ?? "",
  tenant_id: s.azure?.tenant_id ?? "", client_id: s.azure?.client_id ?? "",
});
type AzureTest = { ok: true; subject: string; issuer: string; not_after: string; chain: string[]; seconds: number } | { ok: false; problem: string };

function AzureForm({ signing, onChanged }: { signing: Signing; onChanged: (s: Signing) => void }) {
  const { toast, confirm } = useFeedback();
  const saved = azureFieldsOf(signing);
  const [form, setForm] = useState<AzureFields>(saved);
  const [secret, setSecret] = useState("");
  const [busy, setBusy] = useState<"" | "save" | "test">("");
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<AzureTest | null>(null);
  const hasSecret = !!signing.azure?.has_client_secret;
  const active = signing.mode === "azure";
  const dirty = !isJsonEqual(form, saved) || secret !== "";
  useUnsavedGuard(dirty);
  const set = (k: keyof AzureFields) => (e: ChangeEvent<HTMLInputElement>) => {
    setForm((f) => ({ ...f, [k]: e.target.value }));
    setResult(null);
  };
  const body = () => ({ ...form, ...(secret.trim() ? { client_secret: secret.trim() } : {}) });
  const missing = !form.endpoint.trim() || !form.account.trim() || !form.profile.trim() || !form.tenant_id.trim() || !form.client_id.trim() || (!hasSecret && !secret.trim());

  const test = async () => {
    setBusy("test");
    setError(null);
    setResult(null);
    try {
      setResult(await api.post<AzureTest>("/rmm/signing/azure/test", body()));
      if (!dirty) void onChanged(await api.get<Signing>("/rmm/signing")); // the certificate just seen
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy("");
    }
  };

  const save = async () => {
    if (!active && !(await confirm({
      title: "Sign builds with Azure Artifact Signing?",
      message: "New Windows builds are signed through your Artifact Signing account, each with a timestamp. Builds that are already published keep their signature and stay valid, and agents keep accepting their publisher.",
      confirmLabel: "Save and switch",
    }))) return;
    setBusy("save");
    setError(null);
    try {
      const res = await api.put<Signing>("/rmm/signing", { azure: body(), ...(active ? {} : { mode: "azure" }) });
      setSecret("");
      setForm(azureFieldsOf(res));
      onChanged(res);
      toast(active ? "Artifact Signing settings saved" : "The server now signs builds with Azure Artifact Signing");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy("");
    }
  };

  return (
    <div className="space-y-3 rounded-lg border border-ink-200 bg-white px-3.5 py-3">
      <ul className="list-disc space-y-1 pl-4 text-[12.5px] leading-relaxed text-ink-600">
        <li>Microsoft keeps the private key and issues the certificate in your organization's validated name. It chains to a Microsoft root that Windows already trusts.</li>
        <li>The certificate is renewed every day and is valid for 72 hours, so every signature carries a timestamp. If no timestamp service answers, the build is refused rather than signed without one.</li>
        <li>Managed devices accept the publisher by its name (the certificate's subject), not one day's certificate. Nothing is added to their certificate stores.</li>
        <li>
          Each Windows program is one signature: an agent build is one, an ITKJ Remote package about seventeen. Microsoft bills the account monthly, with a quota of signatures per tier.
        </li>
      </ul>
      <div className="grid gap-3 sm:grid-cols-2">
        <Field label="Endpoint" hint="The Account URI of your Artifact Signing account. It names the account's region.">
          <Input value={form.endpoint} onChange={set("endpoint")} list="artifact-signing-endpoints" placeholder="https://eus.codesigning.azure.net" spellCheck={false} />
        </Field>
        <datalist id="artifact-signing-endpoints">
          {AZURE_REGIONS.map(([code, name]) => <option key={code} value={`https://${code}.codesigning.azure.net`}>{name}</option>)}
        </datalist>
        <Field label="Account name">
          <Input value={form.account} onChange={set("account")} placeholder="examplemsp-signing" spellCheck={false} />
        </Field>
        <Field label="Certificate profile" help="The profile in your Artifact Signing account that holds your validated identity; it decides the publisher name on the certificate." hint="A Public Trust profile in that account.">
          <Input value={form.profile} onChange={set("profile")} placeholder="examplemsp-public" spellCheck={false} />
        </Field>
        <Field label="Tenant ID" hint="Directory (tenant) ID in Microsoft Entra ID.">
          <Input value={form.tenant_id} onChange={set("tenant_id")} placeholder="00000000-0000-0000-0000-000000000000" spellCheck={false} />
        </Field>
        <Field label="Client ID" hint="Application (client) ID of the app registration.">
          <Input value={form.client_id} onChange={set("client_id")} placeholder="00000000-0000-0000-0000-000000000000" spellCheck={false} />
        </Field>
        <Field label="Client secret" hint={hasSecret ? "Saved. Enter a new one only to replace it; it is never shown." : "Stored encrypted on this server and never shown again."}>
          <Input type="password" autoComplete="new-password" value={secret} placeholder={hasSecret ? "••••••••" : ""} onChange={(e) => { setSecret(e.target.value); setResult(null); }} />
        </Field>
      </div>
      <p className="text-[12.5px] leading-relaxed text-ink-500">
        The app registration needs the Artifact Signing Certificate Profile Signer role on the account or the certificate profile.
      </p>
      {result && (result.ok ? (
        <div className="flex items-start gap-2.5 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2.5 text-[13px] leading-relaxed text-emerald-900">
          <CheckCircle2 className="mt-0.5 size-4 shrink-0 text-emerald-600" />
          <div className="min-w-0">
            <p><span className="font-semibold">Signed as {result.subject}.</span> Certificate valid until {fmtDate(result.not_after)}, issued by {result.issuer}.</p>
            <p className="mt-0.5 text-emerald-800">Azure answered in {result.seconds.toFixed(1)} seconds.{dirty && " Save to use these settings."}</p>
          </div>
        </div>
      ) : (
        <div className="flex items-start gap-2.5 rounded-md border border-red-200 bg-red-50 px-3 py-2.5 text-[13px] leading-relaxed text-red-900">
          <XCircle className="mt-0.5 size-4 shrink-0 text-red-600" />
          <p className="min-w-0 break-words"><span className="font-semibold">Test signing failed.</span> {result.problem}</p>
        </div>
      ))}
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center justify-between gap-2">
        <a href={ARTIFACT_SIGNING_DOCS} target="_blank" rel="noreferrer" className="inline-flex items-center gap-1 text-[12.5px] font-medium text-brand-700 hover:underline">
          Artifact Signing on Microsoft Learn<ExternalLink className="size-3" />
        </a>
        <div className="flex items-center gap-2">
          <Button icon={FlaskConical} loading={busy === "test"} disabled={missing || busy !== ""} onClick={() => void test()}>Test signing</Button>
          <Button variant="primary" loading={busy === "save"} disabled={missing || busy !== "" || (active && !dirty)} onClick={() => void save()}>
            {active ? "Save" : "Save and use Artifact Signing"}
          </Button>
        </div>
      </div>
    </div>
  );
}

function ModeCard({ signing, onChanged }: { signing: Signing; onChanged: (s: Signing) => void }) {
  const scope = useScope();
  const { toast, confirm } = useFeedback();
  const [choice, setChoice] = useState<Mode>(signing.mode);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const fileRef = useRef<HTMLInputElement>(null);
  useEffect(() => { setChoice(signing.mode); }, [signing.mode]);
  const cert = signing.certificate;
  const hasUploaded = cert?.source === "uploaded";

  const run = async (work: () => Promise<Signing>, done: string) => {
    setBusy(true);
    setError(null);
    try {
      onChanged(await work());
      toast(done);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const useBuiltIn = async () => {
    if (hasUploaded) {
      // Going back to the built-in certificate means creating one: the uploaded key cannot double as it.
      if (!(await confirm({
        title: "Switch to a built-in certificate?",
        message: "The server creates a new self-signed certificate and signs new builds with it. The private key of the certificate you uploaded is erased from the server. Builds that are already published keep their signature and stay valid.",
        confirmLabel: "Create and switch",
      }))) return;
      return run(() => api.post<Signing>("/rmm/signing/generate", {}), "Built-in certificate created");
    }
    return run(() => api.put<Signing>("/rmm/signing", { mode: "self_signed" }), "The server signs builds with its built-in certificate");
  };

  const usePresigned = async () => {
    if (!(await confirm({
      title: "Sign builds yourself?",
      message: "The server stops signing. From now on a Windows build that is not already signed is refused when you upload it. Builds that are already published are not changed.",
      confirmLabel: "Switch",
    }))) return;
    return run(() => api.put<Signing>("/rmm/signing", { mode: "presigned" }), "The server now accepts only builds you sign yourself");
  };

  const upload = async (e: FormEvent) => {
    e.preventDefault();
    if (!file) return setError(new Error("Choose the certificate file."));
    if (file.size > 1024 * 1024) return setError(new Error("Certificate files are limited to 1 MB."));
    if (cert && !(await confirm({
      title: "Replace the signing certificate?",
      message: "New builds are signed with the certificate you upload. The private key of the current certificate is erased from the server. Builds that are already published keep their signature and stay valid.",
      confirmLabel: "Upload and replace",
    }))) return;
    const form = new FormData();
    form.set("file", file);
    if (password) form.set("password", password);
    await run(async () => {
      const res = await api.upload<Signing>("/rmm/signing/upload", form);
      setFile(null);
      setPassword("");
      if (fileRef.current) fileRef.current.value = "";
      return res;
    }, "Certificate uploaded");
  };

  return (
    <Card title="How builds are signed">
      <div className="space-y-2.5">
        <ModeOption mode="self_signed" selected={choice === "self_signed"} active={signing.mode === "self_signed"} onSelect={() => { setChoice("self_signed"); setError(null); }}>
          The server creates its own certificate and signs each build. Managed devices show your name as a verified publisher; SmartScreen and antivirus treat the files as unsigned.
        </ModeOption>
        {choice === "self_signed" && signing.mode !== "self_signed" && (
          <div className="flex justify-end"><Button variant="primary" loading={busy} onClick={() => void useBuiltIn()}>Use the built-in certificate</Button></div>
        )}

        <ModeOption mode="uploaded" selected={choice === "uploaded"} active={signing.mode === "uploaded"} onSelect={() => { setChoice("uploaded"); setError(null); }}>
          Upload a certificate and its private key, for example one from a certificate authority your group policy already trusts.
        </ModeOption>
        {choice === "uploaded" && (
          <form onSubmit={upload} className="space-y-3 rounded-lg border border-ink-200 bg-white px-3.5 py-3">
            {hasUploaded && signing.mode !== "uploaded" && (
              <div className="flex flex-wrap items-center justify-between gap-2 rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
                <span>The certificate you uploaded earlier is still on the server.</span>
                <Button size="sm" variant="primary" loading={busy} onClick={() => void run(() => api.put<Signing>("/rmm/signing", { mode: "uploaded" }), "The server signs builds with the uploaded certificate")}>Use it</Button>
              </div>
            )}
            <div className="grid gap-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
              <Field label={hasUploaded ? "Replace with another certificate file" : "Certificate file"} hint={file ? `${file.name} · ${fmtBytes(file.size)}` : "PFX or P12, or PEM text holding the certificate and its private key."}>
                <input
                  ref={fileRef}
                  type="file"
                  accept=".pfx,.p12,.pem,.crt,.cer,.key,.txt"
                  className="block w-full rounded-md border border-ink-200 bg-white text-sm text-ink-700 shadow-sm file:mr-3 file:border-0 file:border-r file:border-ink-200 file:bg-ink-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-ink-800"
                  onChange={(e) => { setFile(e.target.files?.[0] ?? null); setError(null); }}
                />
              </Field>
              <Field label="Password" hint="If the file is protected by one. It is used once and not stored.">
                <Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
              </Field>
            </div>
            <p className="text-[12.5px] leading-relaxed text-ink-500">
              The certificate must be valid for code signing, not expired, and have an RSA key (Windows code signing does not accept ECDSA).
              The private key is stored encrypted on this server and is never shown again.
            </p>
            <div className="flex justify-end"><Button variant="primary" type="submit" icon={Upload} loading={busy} disabled={!file}>Upload and use this certificate</Button></div>
          </form>
        )}

        <ModeOption mode="presigned" selected={choice === "presigned"} active={signing.mode === "presigned"} onSelect={() => { setChoice("presigned"); setError(null); }}>
          The server does not sign. Sign the files with your token and SignTool on your own computer, then upload them on the{" "}
          <Link to={scope.to("/admin/agent-updates")} className="font-medium text-brand-700 hover:underline">Agent updates</Link> and{" "}
          <Link to={scope.to("/admin/remote-access")} className="font-medium text-brand-700 hover:underline">Remote access</Link> pages.
          The server checks each file's signature, refuses a Windows build that is not signed, and tells agents to accept your publisher name.
        </ModeOption>
        {choice === "presigned" && signing.mode !== "presigned" && (
          <div className="flex justify-end"><Button variant="primary" loading={busy} onClick={() => void usePresigned()}>Sign builds myself</Button></div>
        )}

        <ModeOption mode="azure" selected={choice === "azure"} active={signing.mode === "azure"} onSelect={() => { setChoice("azure"); setError(null); }}>
          The server sends each file's digest to your Azure Artifact Signing account and gets back a publicly trusted signature in your organization's name.
          For organizations and individual developers that pass Microsoft's identity validation.
        </ModeOption>
        {choice === "azure" && <AzureForm signing={signing} onChanged={onChanged} />}
        <ErrorNote error={error} />
      </div>
      <div className="mt-4 flex items-start gap-2.5 border-t border-ink-100 pt-3.5 text-[12.5px] leading-relaxed text-ink-600">
        <FileKey className="mt-0.5 size-4 shrink-0 text-ink-400" />
        <p>
          <span className="font-medium text-ink-800">Publicly trusted certificates</span> have been issued only on hardware (a token, HSM, or cloud service) since June 2023,
          so they cannot be uploaded here. Use "{MODE_TITLE.azure}", or sign with your token on your own computer and choose "{MODE_TITLE.presigned}".
        </p>
      </div>
      {(choice === "azure" || signing.mode === "azure") && <div className="mt-3 flex items-start gap-2.5 text-[12.5px] leading-relaxed text-ink-600">
        <Cloud className="mt-0.5 size-4 shrink-0 text-ink-400" />
        <p>
          <span className="font-medium text-ink-800">Who can use Artifact Signing.</span> Microsoft validates the identity before it issues certificates.
          Public Trust certificates are currently offered to organizations in the United States, Canada, the European Union, the United Kingdom, Australia,
          New Zealand, Japan, South Korea, Singapore, Switzerland, Norway, and Israel, and to individual developers in the United States and Canada.
          It needs a paid Azure subscription (not a free, trial, or sponsored one). Microsoft sets the terms and prices and may change them; check Microsoft Learn before you sign up.
        </p>
      </div>}
    </Card>
  );
}

type Options = { timestamp: boolean; timestamp_urls: string[]; trust_on_devices: boolean };
const optionsOf = (s: Signing): Options => ({ timestamp: !!s.timestamp, timestamp_urls: s.timestamp_urls ?? [], trust_on_devices: !!s.trust_on_devices });

function OptionsCard({ signing, onChanged }: { signing: Signing; onChanged: (s: Signing) => void }) {
  const { toast } = useFeedback();
  const saved = optionsOf(signing);
  const [form, setForm] = useState<Options>(saved);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const dirty = !isJsonEqual(form, saved);
  useUnsavedGuard(dirty);
  // Follow the server's values (another administrator) while nothing is being edited.
  const savedJson = JSON.stringify(saved);
  const lastSaved = useRef(saved);
  useEffect(() => {
    const before = lastSaved.current;
    lastSaved.current = saved;
    setForm((f) => (isJsonEqual(f, before) ? saved : f));
  }, [savedJson]); // eslint-disable-line react-hooks/exhaustive-deps

  const save = async () => {
    const changed = Object.fromEntries(Object.entries(form).filter(([k, v]) => !isJsonEqual(v, saved[k as keyof Options])));
    setBusy(true);
    setError(null);
    try {
      const res = await api.put<Signing>("/rmm/signing", changed);
      onChanged(res);
      setForm(optionsOf(res));
      toast("Code signing options saved");
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  // With Artifact Signing, devices trust Microsoft's root already (nothing is added to their stores), and every
  // signature needs a timestamp because the certificate lasts 72 hours.
  const azure = signing.mode === "azure";
  return (
    <Card title="Options">
      <div className="space-y-4">
        {!azure && (
          <div className="flex items-start justify-between gap-6 border-b border-ink-100 pb-4">
            <div>
              <div className="text-sm font-medium text-ink-900">Add this certificate to managed devices so Windows shows a verified publisher</div>
              <p className="mt-0.5 text-[13px] leading-relaxed text-ink-500">
                {TRUST_SIGNING_SENTENCE} Self-signed certificates only. A policy's own switch under Agent and tray overrides this for its devices.
              </p>
            </div>
            <Switch checked={form.trust_on_devices} onChange={(v) => setForm((f) => ({ ...f, trust_on_devices: v }))} />
          </div>
        )}

        <div>
          <div className="flex items-start justify-between gap-6">
            <div>
              <div className="text-sm font-medium text-ink-900">{azure ? "Timestamps" : "Add a timestamp to signatures"}</div>
              <p className="mt-0.5 text-[13px] leading-relaxed text-ink-500">
                {azure
                  ? "Required with Artifact Signing: the certificate is valid for 72 hours, and the timestamp keeps the signature valid after that. When no service answers, the build is refused and you are told."
                  : "Installed programs keep verifying after the certificate expires or is replaced. Only a digest of the signature leaves this server; when no service answers, the build is signed without a timestamp and you are told."}
              </p>
            </div>
            {azure ? <Badge tone="blue">Always on</Badge> : <Switch checked={form.timestamp} onChange={(v) => setForm((f) => ({ ...f, timestamp: v }))} />}
          </div>
          {(form.timestamp || azure) && (
            <div className="mt-3">
              <Field label="Timestamp services" help="A timestamp service (RFC 3161) countersigns the time a file was signed, so Windows keeps accepting the signature after the certificate expires." hint="Tried from the top; each gets a few seconds to answer. Remove them all to go back to the standard list.">
                <StringList
                  value={form.timestamp_urls}
                  onChange={(v) => setForm((f) => ({ ...f, timestamp_urls: v }))}
                  placeholder="http://timestamp.example.com"
                  validate={timestampUrlProblem}
                  emptyText="The standard list is used."
                />
              </Field>
            </div>
          )}
        </div>

        <ErrorNote error={error} />
        <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
          {dirty && <Button onClick={() => { setForm(saved); setError(null); }}>Discard</Button>}
          <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>Save options</Button>
        </div>
      </div>
    </Card>
  );
}

const yes = (text: string) => <span className="text-emerald-800"><span className="font-semibold">Yes</span>{text && `. ${text}`}</span>;
const no = (text: string) => <span className="text-ink-800"><span className="font-semibold text-red-700">No</span>{text && `. ${text}`}</span>;
const partly = (lead: string, text: string) => <span className="text-ink-800"><span className="font-semibold text-amber-700">{lead}</span>{text && `. ${text}`}</span>;

function CompareCard() {
  const [open, setOpen] = useState(false);
  const rows: [string, ReactNode, ReactNode][] = [
    ["Agents refuse updates that were tampered with or signed by someone else", yes(""), yes("")],
    ["Verified publisher name in Windows prompts on managed devices", yes("Once the agent has added the certificate to the device"), yes("")],
    ["SmartScreen reputation for an installer someone downloads and double-clicks", no("Microsoft treats a self-signed file as unsigned"), partly("Not at first", "Reputation builds with use, and an extended validation certificate no longer skips that")],
    ["Antivirus reputation", no(""), partly("It helps", "There is no guarantee for a remote-control tool")],
    ["Smart App Control (a Windows 11 consumer feature)", partly("Blocked", "It is off on managed business devices"), partly("Accepted", "If every file, including DLLs, is signed")],
    ["App Control for Business and AppLocker publisher rules", partly("Possible", "Your policy names the certificate"), partly("Possible", "")],
  ];
  return (
    <Card title="Certificate types compared" pad={false} actions={<Button size="sm" variant="ghost" onClick={() => setOpen(!open)}>{open ? "Hide" : "Show"}</Button>}>
      {open && <>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[13px]">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
              <th className="px-4 py-2" />
              <th className="px-3 py-2">Self-signed or private certificate</th>
              <th className="px-3 py-2">Publicly trusted certificate</th>
            </tr>
          </thead>
          <tbody>
            {rows.map(([what, own, publicly]) => (
              <tr key={what} className="border-b border-ink-100 align-top last:border-0">
                <td className="w-[38%] px-4 py-2.5 font-medium text-ink-900">{what}</td>
                <td className="px-3 py-2.5 leading-snug">{own}</td>
                <td className="px-3 py-2.5 leading-snug">{publicly}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="space-y-1.5 border-t border-ink-100 bg-ink-50/50 px-4 py-3 text-[12.5px] leading-relaxed text-ink-600">
        <p>
          SmartScreen only checks files that a person downloads with a browser and starts by hand. That is the agent installer when it is not deployed by script, and the viewer.
          What the agent downloads and installs itself (updates, ITKJ Remote) is never checked by it.
        </p>
        <p>If antivirus flags ITKJ Remote, allow it openly through policy; a signature from this server will not change its verdict.</p>
      </div>
      </>}
    </Card>
  );
}

/** Replaces the publisher list key: only offered while the list cannot be signed (for example a lost vault master key). */
function ReplaceListKeyButton({ onChanged }: { onChanged: (s: Signing) => void }) {
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState(false);
  const replace = async () => {
    if (!(await confirm({
      title: "Replace the publisher list key?",
      message: (
        <div className="space-y-2">
          <p>Do this only when the current key cannot be used anymore. The server makes a new key and signs the list with it.</p>
          <p>Every installed agent pinned the old key, so it refuses new publisher lists from then on and keeps checking updates against the publishers it already holds. A build signed with a new certificate is refused too. Each device needs the agent install command run again with an enrollment token.</p>
        </div>
      ),
      confirmLabel: "Replace the key", danger: true,
    }))) return;
    setBusy(true);
    try {
      onChanged(await api.post<Signing>("/rmm/signing/list-key/replace", { confirm: true }));
      toast("Publisher list key replaced. Install the agent again on each device.");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return <Button size="sm" variant="danger" loading={busy} onClick={() => void replace()}>Replace the list key…</Button>;
}

function PublishersCard({ signing, onChanged }: { signing: Signing; onChanged: (s: Signing) => void }) {
  const list = signing.publishers ?? [];
  return (
    <Card title="Publishers agents accept" pad={false} help="A publisher is the name on a code signing certificate, which Windows shows as who made a program.">
      <p className="border-b border-ink-100 px-4 py-3 text-[13px] leading-relaxed text-ink-600">
        Agents install updates and ITKJ Remote only when one of these publishers signed them.{" "}
        {signing.list?.signed ? (
          <>
            The list itself is signed (list {signing.list.seq}, key{" "}
            <Tooltip content={grouped(signing.list.key_sha256 ?? "")}><code className="font-mono text-[12px] text-ink-700">{(signing.list.key_sha256 ?? "").slice(0, 16)}…</code></Tooltip>);
            agents accept only newer lists signed with the key they pinned at install. To re-pin a device, install the agent over itself with an enrollment token.
          </>
        ) : (
          <span className="mt-2 flex flex-wrap items-center gap-x-3 gap-y-2">
            <span className="min-w-0 flex-1 basis-60 text-red-700">{signing.list?.problem || "The list is not signed."}</span>
            <ReplaceListKeyButton onChanged={onChanged} />
          </span>
        )}
      </p>
      {list.length === 0 ? (
        <p className="px-4 py-4 text-[13px] text-ink-500">None yet. Until a signed build is published, agents rely on the SHA-256 checksum of each download alone.</p>
      ) : (
        <ul className="divide-y divide-ink-100">
          {list.map((p) => (
            <li key={p.match + (p.sha256 ?? p.subject)} className="px-4 py-3">
              <div className="flex flex-wrap items-center gap-2">
                <span className="min-w-0 text-sm font-medium break-words text-ink-900">{p.subject}</span>
                {p.current && <Badge tone="green" dot>Signs new builds</Badge>}
                {p.match === "certificate" ? <Badge>Exact certificate</Badge> : <Badge tone="blue">By publisher name</Badge>}
              </div>
              <p className="mt-1 text-[12.5px] leading-relaxed text-ink-500">
                {p.match === "certificate"
                  ? <>Only this certificate is accepted{p.sha256 && <> (fingerprint <Tooltip content={grouped(p.sha256)}><code className="font-mono text-[12px] text-ink-700">{p.sha256.slice(0, 16)}…</code></Tooltip>)</>}.</>
                  : p.current
                    ? "Signed through Azure Artifact Signing, whose certificate is renewed every day: any certificate with this name that chains to a root Windows already trusts is accepted."
                    : "Any certificate with this name that chains to a root Windows already trusts is accepted, because the build was signed outside this server or through Artifact Signing."}
                {" "}
                {p.builds ? `${plural(p.builds, "published build")} ${p.builds === 1 ? "carries" : "carry"} its signature.` : "No published build carries its signature yet."}
              </p>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}

function CodeSigningPage() {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { data, error, isLoading } = useQuery({ queryKey: KEY, queryFn: () => api.get<Signing>("/rmm/signing"), refetchInterval: 30_000 });
  const changed = (s: Signing) => {
    if (s && typeof s === "object" && "mode" in s) qc.setQueryData(KEY, s);
    void qc.invalidateQueries({ queryKey: KEY });
    invalidate("list");
  };
  return (
    <>
      <PageHeader
        icon={Signature}
        title="Code signing"
      />
      {noPage(error, data) ? <ErrorNote error={error} /> : isLoading || !data ? <Loading /> : (
        <>
          <StatusBanner signing={data} />
          <div className="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_minmax(0,0.85fr)]">
            <div className="min-w-0 space-y-4">
              <IdentityCard signing={data} onChanged={changed} />
              <ModeCard signing={data} onChanged={changed} />
              <OptionsCard signing={data} onChanged={changed} />
            </div>
            <div className="min-w-0 space-y-4">
              <PublishersCard signing={data} onChanged={changed} />
              <CompareCard />
            </div>
          </div>
          <div className="mt-4"><BuildFilesCard /></div>
        </>
      )}
    </>
  );
}

export default function CodeSigning() {
  return <AdminOnly><CodeSigningPage /></AdminOnly>;
}
