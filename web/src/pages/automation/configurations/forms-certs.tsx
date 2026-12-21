// Certificates (agent protocol 16.25): public certificates for the machine's Trusted Root, Intermediate, and Trusted
// Publisher stores, pasted or read from a file. Each shows its subject, expiry, and thumbprint; a trusted root needs an
// explicit confirmation before it is saved, because every device the bundle reaches will trust what it signs.
import { AlertTriangle, FileUp, Plus, Trash2 } from "lucide-react";
import { useRef } from "react";
import { Button, Checkbox, cx, Field, IconButton, Input, Textarea } from "@/components/ui";
import { CERT_STORES } from "@/lib/configurations";
import { fmtDateTime } from "@/lib/format";
import { readCertificateFile, readCertificateText, type CertInfo } from "@/lib/x509";
import { randomId } from "../shared";
import { RadioCards } from "../library/parts";
import type { BundleRoot, PartDef, PartFieldsProps, Problems } from "./forms";

type Store = (typeof CERT_STORES)[number]["value"];
/**
 * `original` and `originalStore`: the stored data and store this certificate was read from (null for a new one), so a
 * stored root needs no new confirmation, while new data or a certificate moved into Trusted root does.
 */
type CertDraft = {
  uid: string; store: Store; name: string; data: string; original: string | null; originalStore: Store | null; confirmed: boolean; fileError: string | null;
};
export type CertificatesDraft = { certs: CertDraft[] };

const blankCert = (): CertDraft => ({ uid: randomId("cert-"), store: "root", name: "", data: "", original: null, originalStore: null, confirmed: false, fileError: null });

/** The first CN of a distinguished name, or the whole name. */
const commonName = (dn: string) => /(?:^|, )CN=([^,]+)/.exec(dn)?.[1] ?? dn;
const grouped = (thumb: string) => thumb.toUpperCase().replace(/(.{2})(?=.)/g, "$1 ");
const keyText = (i: CertInfo) => (i.keyType === "other" ? "Other key type" : `${i.keyType} ${i.keyBits || "?"} bits`);

/** What is wrong with a certificate for its store, mirroring the server's checks (the server also verifies the signature). */
function certProblem(c: CertDraft, info: CertInfo | null, readError: string | null): string | null {
  if (c.fileError) return c.fileError;
  if (readError) return readError;
  if (!info) return "Paste a certificate, or choose a file.";
  if (info.notAfter.getTime() < Date.now()) return `It expired on ${fmtDateTime(info.notAfter.toISOString())}.`;
  if (info.keyType === "RSA" && info.keyBits < 2048) return "RSA keys need at least 2,048 bits.";
  if (info.keyType === "EC" && info.keyBits < 256) return "EC keys need at least 256 bits.";
  if (info.keyType === "other") return "Only RSA and EC keys are accepted.";
  if (c.store === "root") {
    if (!info.selfIssued) return `This is not a root: it was issued by ${commonName(info.issuer)}. Put it under Intermediate.`;
    if (info.ca === false) return "This certificate is not a certificate authority, so it cannot be a trusted root.";
  }
  if (c.store === "ca") {
    if (info.ca !== true) return "An intermediate must be a certificate authority (its basic constraints say CA).";
    if (info.selfIssued) return "A self-signed certificate belongs in Trusted root.";
  }
  if (c.store === "trusted_publisher" && info.ca === true) return "A trusted publisher is a signing certificate, not a certificate authority.";
  return null;
}

const readOf = (c: CertDraft) => (c.data.trim() ? readCertificateText(c.data) : { data: "", info: null, error: null });

/** The roots of a certificates draft, for enterprise Wi-Fi in the same bundle. */
export function rootsOf(d: CertificatesDraft): BundleRoot[] {
  return d.certs.filter((c) => c.store === "root").flatMap((c) => {
    const r = readOf(c);
    return r.info ? [{ thumbprint: r.info.thumbprint, label: c.name.trim() || commonName(r.info.subject) }] : [];
  });
}

/** A trusted root that is new, has new data, or was moved here from another store: it needs the confirmation. */
const rootChanged = (c: CertDraft) => c.store === "root" && (c.data !== c.original || c.store !== c.originalStore);

function CertCard({ c, onChange, onRemove, problems }: { c: CertDraft; onChange: (c: CertDraft) => void; onRemove: () => void; problems: Problems }) {
  const file = useRef<HTMLInputElement>(null);
  const r = readOf(c);
  const info = r.info;
  const changed = rootChanged(c);
  const soon = info && info.notAfter.getTime() - Date.now() < 90 * 86_400_000;
  const pick = async (f: File | undefined) => {
    if (!f) return;
    const read = await readCertificateFile(f);
    onChange({ ...c, data: read.data, fileError: read.data ? null : read.error, confirmed: false });
  };
  return (
    <li className="space-y-3 px-4 py-4">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <RadioCards<Store> label="Store" value={c.store} onChange={(store) => onChange({ ...c, store, confirmed: false })}
            options={CERT_STORES.map((s) => ({ value: s.value, label: s.label, help: s.help }))} />
        </div>
        <IconButton size="sm" icon={Trash2} label="Remove this certificate" onClick={onRemove} />
      </div>
      <Field label="Certificate" required error={problems[`cert-${c.uid}`]}
        hint="Paste the PEM text (-----BEGIN CERTIFICATE-----) or the base64 of a .cer file, or choose a .cer, .crt, or .pem file. Never a file with a private key.">
        <div className="space-y-2">
          <Textarea rows={4} className="font-mono text-[12px]" value={c.data} placeholder="-----BEGIN CERTIFICATE-----"
            onChange={(e) => onChange({ ...c, data: e.target.value, fileError: null, confirmed: false })} />
          <input ref={file} type="file" accept=".cer,.crt,.pem,.der" className="hidden" onChange={(e) => { void pick(e.target.files?.[0]); e.target.value = ""; }} />
          <Button size="sm" icon={FileUp} onClick={() => file.current?.click()}>Choose file</Button>
        </div>
      </Field>
      {info && (
        <dl className="grid gap-x-4 gap-y-1 rounded-lg border border-ink-200 bg-ink-50/60 px-3 py-2 text-[12.5px] sm:grid-cols-[8rem_minmax(0,1fr)]">
          <dt className="text-ink-500">Subject</dt><dd className="break-words text-ink-900">{info.subject || "—"}</dd>
          <dt className="text-ink-500">Issued by</dt><dd className="break-words text-ink-800">{info.selfIssued ? "Itself (self-signed)" : info.issuer}</dd>
          <dt className="text-ink-500">Expires</dt>
          <dd className={cx(soon ? "font-medium text-amber-800" : "text-ink-800")}>
            {fmtDateTime(info.notAfter.toISOString())}
            {info.notBefore.getTime() > Date.now() && <span className="text-amber-800"> · not valid until {fmtDateTime(info.notBefore.toISOString())}</span>}
          </dd>
          <dt className="text-ink-500">Key</dt><dd className="text-ink-800">{keyText(info)}{info.ca ? " · certificate authority" : ""}</dd>
          <dt className="text-ink-500">Thumbprint</dt><dd className="font-mono text-[12px] break-all text-ink-900">{grouped(info.thumbprint)}</dd>
        </dl>
      )}
      <Field label="Name" hint="Optional: the friendly name Windows shows for a certificate the agent adds.">
        <Input value={c.name} maxLength={100} placeholder={info ? commonName(info.subject) : "Acme Root CA 2026"} onChange={(e) => onChange({ ...c, name: e.target.value })} />
      </Field>
      {c.store === "root" && info && (
        <div className={cx("rounded-lg border px-3 py-2.5 text-[13px]", changed && !c.confirmed ? "border-red-300 bg-red-50 text-red-900" : "border-amber-200 bg-amber-50 text-amber-900")}>
          <p className="flex items-start gap-2">
            <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
            <span>
              Every device this configuration reaches will trust whatever this root signs, including certificates for any web site. Whoever holds
              its private key can then read those devices' encrypted traffic. Add only a root your organization or the client controls.
            </span>
          </p>
          {changed && (
            <div className="mt-2 pl-6">
              <Checkbox checked={c.confirmed} onChange={(confirmed) => onChange({ ...c, confirmed })}
                label="I know who holds this root's private key, and these devices should trust it" />
              {problems[`confirm-${c.uid}`] && <p className="mt-1 text-xs text-red-700">{problems[`confirm-${c.uid}`]}</p>}
            </div>
          )}
        </div>
      )}
    </li>
  );
}

function CertificatesFields({ draft: d, set, problems }: PartFieldsProps<CertificatesDraft>) {
  const change = (next: CertDraft) => set((x) => ({ ...x, certs: x.certs.map((c) => (c.uid === next.uid ? next : c)) }));
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-ink-600">
        Added to the device's own certificate stores, for every user. Certificates already there, from Group Policy for example, are left in place
        when this part is removed; the ones the agent added are deleted.
      </p>
      {d.certs.length > 0 && (
        <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
          {d.certs.map((c) => (
            <CertCard key={c.uid} c={c} problems={problems} onChange={change} onRemove={() => set((x) => ({ ...x, certs: x.certs.filter((y) => y.uid !== c.uid) }))} />
          ))}
        </ul>
      )}
      <Button size="sm" icon={Plus} disabled={d.certs.length >= 20} onClick={() => set((x) => ({ ...x, certs: [...x.certs, blankCert()] }))}>Add a certificate</Button>
      {problems.certs && <p className="text-[13px] text-red-600">{problems.certs}</p>}
    </div>
  );
}

export const certificatesDef: PartDef<CertificatesDraft> = {
  blank: () => ({ certs: [blankCert()] }),
  draftOf: (s) => ({
    certs: ((s.certificates ?? []) as { store: Store; name?: string; data: string }[]).map((c) => ({
      uid: randomId("cert-"), store: c.store, name: c.name ?? "", data: c.data, original: c.data, originalStore: c.store, confirmed: true, fileError: null,
    })),
  }),
  settingsOf: (d) => ({
    certificates: d.certs.map((c) => {
      const r = readOf(c);
      return { store: c.store, ...(c.name.trim() ? { name: c.name.trim() } : {}), data: r.data || c.data.trim() };
    }),
  }),
  labelOf: (d) => {
    const first = d.certs[0];
    const info = first ? readOf(first).info : null;
    const name = first?.name.trim() || (info ? commonName(info.subject) : "New certificates");
    return d.certs.length > 1 ? `${name} and ${d.certs.length - 1} more` : name;
  },
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.certs.length < 1 || d.certs.length > 20) out.certs = "Add 1 to 20 certificates.";
    const seen = new Set<string>();
    for (const c of d.certs) {
      const r = readOf(c);
      const p = certProblem(c, r.info, r.error);
      if (p) out[`cert-${c.uid}`] = p;
      else if (r.info && seen.has(r.info.thumbprint)) out[`cert-${c.uid}`] = "This certificate is in the list twice.";
      if (r.info) seen.add(r.info.thumbprint);
      if (c.name && /[\u0000-\u001f\u007f]/.test(c.name)) out[`cert-${c.uid}`] = "The name cannot hold control characters.";
      if (rootChanged(c) && !c.confirmed && r.info) out[`confirm-${c.uid}`] = "Confirm that these devices should trust this root.";
    }
    return out;
  },
  conflictKeys: (d) => d.certs.flatMap((c) => { const i = readOf(c).info; return i ? [`cert:${c.store}:${i.thumbprint}`] : []; }),
  Fields: CertificatesFields,
};
