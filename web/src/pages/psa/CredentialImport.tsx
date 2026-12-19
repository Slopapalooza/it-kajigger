// Import credentials from a password manager's or browser's export. The file goes to the server twice (preview, then
// import) and stays in the browser in between; the preview never carries a secret.
import { AlertTriangle, ArrowLeft, CopyX, Search, ShieldAlert, Upload } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { Badge, Button, Checkbox, cx, ErrorNote, Field, HelpTip, Input, Modal, Select, Tooltip, useFeedback } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { fmtBytes, plural } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { ClientSelect } from "./pickers";
import { AuditNote } from "./SecretField";

/** The formats the server reads (credimport.Formats), in the same order. */
const FORMATS: [id: string, label: string][] = [
  ["bitwarden_json", "Bitwarden (JSON)"],
  ["bitwarden_csv", "Bitwarden (CSV)"],
  ["1password_1pux", "1Password (1PUX)"],
  ["1password_csv", "1Password (CSV)"],
  ["lastpass_csv", "LastPass (CSV)"],
  ["keepass_xml", "KeePass or KeePassXC (XML)"],
  ["keepassxc_csv", "KeePassXC (CSV)"],
  ["keepass_csv", "KeePass (CSV)"],
  ["dashlane_csv", "Dashlane (CSV or ZIP)"],
  ["keeper_csv", "Keeper (CSV)"],
  ["keeper_json", "Keeper (JSON)"],
  ["nordpass_csv", "NordPass (CSV)"],
  ["protonpass_json", "Proton Pass (JSON or ZIP)"],
  ["protonpass_csv", "Proton Pass (CSV)"],
  ["roboform_csv", "RoboForm (CSV)"],
  ["zohovault_csv", "Zoho Vault (CSV)"],
  ["enpass_json", "Enpass (JSON)"],
  ["chrome_csv", "Chrome, Edge, or another Chromium browser (CSV)"],
  ["firefox_csv", "Firefox (CSV)"],
  ["safari_csv", "Safari or Apple Passwords (CSV)"],
  ["generic_csv", "Other CSV (columns matched by name)"],
];

const MAX_BYTES = 20 * 1024 * 1024;
/** Rows drawn at once; the rest appear on request, so a 5,000-record export stays quick. */
const PAGE = 300;

type ImportRow = {
  index: number; kind: "login" | "note" | "payment" | "identity" | "other"; name: string; username: string; uri: string; folder: string;
  has_password: boolean; has_otp_secret: boolean; has_notes: boolean; fields: number; suggested: boolean; reason: string | null;
  warnings: string[]; duplicate: { id: number; name: string } | null;
};
type Preview = {
  format: string; format_label: string; items: ImportRow[]; total: number; duplicates: number; ignored: number; warnings: string[]; fingerprint: string;
};
type Result = { imported: number; skipped_duplicates: number; not_selected: number };

const KIND_LABEL: Record<ImportRow["kind"], string> = { login: "Login", note: "Secure note", payment: "Payment", identity: "Identity", other: "Other" };

export function CredentialImport({ open, onClose, onImported }: { open: boolean; onClose: () => void; onImported: () => void }) {
  const scope = useScope();
  const { toast } = useFeedback();
  const [clientId, setClientId] = useState<number | null>(scope.clientId ?? null);
  const [file, setFile] = useState<File | null>(null);
  const [format, setFormat] = useState("auto");
  const [preview, setPreview] = useState<Preview | null>(null);
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [duplicates, setDuplicates] = useState<"skip" | "import">("skip");
  const [q, setQ] = useState("");
  const [shown, setShown] = useState(PAGE);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    if (!open) return;
    setClientId(scope.clientId ?? null);
    setFile(null);
    setFormat("auto");
    setPreview(null);
    setError(null);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps

  const form = (extra: Record<string, string>) => {
    const f = new FormData();
    f.set("client_id", String(clientId));
    for (const [k, v] of Object.entries(extra)) f.set(k, v);
    f.set("file", file!, file!.name);
    return f;
  };

  const runPreview = async (e: FormEvent) => {
    e.preventDefault();
    if (!clientId) return setError(new Error("Choose the client these credentials belong to."));
    if (!file) return setError(new Error("Choose the export file."));
    if (file.size > MAX_BYTES) return setError(new Error("The file is larger than 20 MiB. Export fewer items at a time."));
    setBusy(true);
    setError(null);
    try {
      const p = await api.upload<Preview>("/credentials/import/preview", form({ format }));
      setPreview(p);
      setSelected(new Set(p.items.filter((r) => r.suggested).map((r) => r.index)));
      setDuplicates("skip");
      setQ("");
      setShown(PAGE);
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  const skipped = (r: ImportRow) => !!r.duplicate && duplicates === "skip";
  const toImport = preview ? preview.items.filter((r) => selected.has(r.index) && !skipped(r)).length : 0;

  const runImport = async () => {
    if (!preview || !toImport) return;
    setBusy(true);
    setError(null);
    try {
      const rows = preview.items.filter((r) => selected.has(r.index)).map((r) => r.index);
      const res = await api.upload<Result>("/credentials/import", form({
        format: preview.format, fingerprint: preview.fingerprint, duplicates, rows: JSON.stringify(rows),
      }));
      const parts = [`Imported ${plural(res.imported, "credential")}`];
      if (res.skipped_duplicates) parts.push(`skipped ${plural(res.skipped_duplicates, "likely duplicate")}`);
      toast(parts.join("; "));
      onImported();
      onClose();
    } catch (err) {
      if (err instanceof ApiError && err.status === 409) {
        setPreview(null);
        setError(new Error("The file changed after the preview. Preview it again."));
      } else {
        setError(new Error(errorMessage(err)));
      }
    } finally {
      setBusy(false);
    }
  };

  const filtered = useMemo(() => {
    if (!preview) return [];
    const needle = q.trim().toLowerCase();
    if (!needle) return preview.items;
    return preview.items.filter((r) => [r.name, r.username, r.uri, r.folder].some((v) => v.toLowerCase().includes(needle)));
  }, [preview, q]);
  const selectable = filtered.filter((r) => !skipped(r));
  const allOn = selectable.length > 0 && selectable.every((r) => selected.has(r.index));
  const setMany = (rows: ImportRow[], on: boolean) => setSelected((cur) => {
    const next = new Set(cur);
    for (const r of rows) {
      if (on) next.add(r.index);
      else next.delete(r.index);
    }
    return next;
  });

  const footer = preview ? (
    <>
      <Button icon={ArrowLeft} className="mr-auto" aria-label="Choose another file" onClick={() => { setPreview(null); setError(null); }} disabled={busy}>
        <span className="max-sm:hidden">Choose another file</span><span className="sm:hidden">Back</span>
      </Button>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="primary" icon={Upload} loading={busy} disabled={!toImport} onClick={() => void runImport()}>
        Import <span className="max-sm:hidden">{plural(toImport, "credential")}</span><span className="sm:hidden">{toImport}</span>
      </Button>
    </>
  ) : (
    <>
      <Button onClick={onClose}>Cancel</Button>
      <Button variant="primary" type="submit" form="credential-import-form" loading={busy} disabled={!file || !clientId}>Preview</Button>
    </>
  );

  return (
    <Modal
      open={open}
      onClose={onClose}
      size={preview ? "xl" : "lg"}
      title="Import credentials"
      description={preview ? `${preview.format_label} · ${file?.name ?? ""}` : "From a password manager's export or a web browser's saved passwords."}
      footer={footer}
    >
      {!preview ? (
        <form id="credential-import-form" onSubmit={runPreview} className="space-y-3.5" autoComplete="off">
          {!scope.clientId && (
            <Field label="Client" required>
              <ClientSelect value={clientId} required onChange={setClientId} />
            </Field>
          )}
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1.3fr)_minmax(0,1fr)]">
            <Field label="Export file" required hint={file ? `${file.name} · ${fmtBytes(file.size)}` : "CSV, JSON, XML, 1PUX, or ZIP, up to 20 MiB."}>
              <input
                type="file"
                accept=".csv,.json,.xml,.1pux,.zip,.txt"
                className="block w-full rounded-md border border-ink-200 bg-white text-sm text-ink-700 shadow-sm file:mr-3 file:border-0 file:border-r file:border-ink-200 file:bg-ink-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-ink-800"
                onChange={(e) => { setFile(e.target.files?.[0] ?? null); setError(null); }}
              />
            </Field>
            <Field label="Format" hint="Keeper's CSV has no header row, so choose it here.">
              <Select value={format} onChange={(e) => setFormat(e.target.value)}>
                <option value="auto">Detect automatically</option>
                {FORMATS.map(([id, label]) => <option key={id} value={id}>{label}</option>)}
              </Select>
            </Field>
          </div>
          <ul className="list-disc space-y-1 pl-5 text-[13px] text-ink-700 marker:text-ink-300">
            <li>Export without a password: an encrypted export cannot be read.</li>
            <li>The preview shows no passwords: names, usernames, and URLs only.</li>
            <li>Folders become the description; custom fields and extra URLs go into the encrypted notes.</li>
          </ul>
          <p className="flex items-start gap-1.5 text-[12.5px] text-amber-800">
            <ShieldAlert className="mt-px size-4 shrink-0" />
            <span>The export holds every password in plain text. The server reads it in memory and keeps no copy; delete it from your computer when you're done.</span>
          </p>
          <ErrorNote error={error} />
        </form>
      ) : (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[13px] text-ink-600">
            <span className="font-medium text-ink-800">{plural(preview.total, "record")}</span>
            {preview.duplicates > 0 && <span>{plural(preview.duplicates, "likely duplicate")} of existing credentials</span>}
            {preview.ignored > 0 && <span>{plural(preview.ignored, "empty record")} left out</span>}
          </div>
          {preview.warnings.map((w) => (
            <p key={w} className="flex items-start gap-1.5 rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-800">
              <AlertTriangle className="mt-px size-4 shrink-0" />{w}
            </p>
          ))}
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-48 flex-1">
              <Search className="pointer-events-none absolute top-1/2 left-2.5 size-4 -translate-y-1/2 text-ink-400" />
              <Input value={q} onChange={(e) => { setQ(e.target.value); setShown(PAGE); }} placeholder="Filter by name, username, URL, or folder" className="pl-8" aria-label="Filter records" />
            </div>
            {preview.duplicates > 0 && (
              <div className="flex items-center gap-2 text-[13px] text-ink-700">
                <span className="inline-flex items-center gap-1">
                  Likely duplicates
                  <HelpTip>Records with the same name, or the same website, as one of the client's credentials, and the same username.</HelpTip>
                </span>
                <Select value={duplicates} onChange={(e) => setDuplicates(e.target.value as "skip" | "import")} className="w-auto" aria-label="Likely duplicates">
                  <option value="skip">Skip them</option>
                  <option value="import">Import them anyway</option>
                </Select>
              </div>
            )}
          </div>

          <div className="overflow-x-auto rounded-lg border border-ink-200">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-ink-200 bg-ink-50 text-[12px] font-medium text-ink-500">
                <tr>
                  <th className="w-9 px-3 py-2">
                    <Checkbox checked={allOn} ariaLabel="Import all credentials" onChange={(v) => setMany(selectable, v)} disabled={!selectable.length} />
                  </th>
                  <th className="px-2 py-2">Name</th>
                  <th className="px-2 py-2">Username</th>
                  <th className="px-2 py-2 max-sm:hidden">URL</th>
                  <th className="px-2 py-2 max-sm:hidden">Folder</th>
                  <th className="px-2 py-2 max-sm:hidden">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-ink-100">
                {filtered.slice(0, shown).map((r) => {
                  const skip = skipped(r);
                  const status = r.duplicate ? (
                    <Tooltip content={`Looks like the existing credential "${r.duplicate.name}": same ${r.duplicate.name.toLowerCase() === r.name.toLowerCase() ? "name" : "website"}.`}>
                      <span className="inline-flex items-center gap-1 text-ink-600"><CopyX className="size-3.5" />{skip ? "Skipped: duplicate" : "Likely duplicate"}</span>
                    </Tooltip>
                  ) : r.reason ? <span className="text-ink-500">{r.reason}</span> : !r.has_password && r.kind === "login" ? <span className="text-ink-400">No password</span> : null;
                  return (
                    <tr key={r.index} className={cx(skip && "bg-ink-50 text-ink-400", !skip && !selected.has(r.index) && "text-ink-500")}>
                      <td className="px-3 py-1.5 align-top">
                        <Checkbox checked={!skip && selected.has(r.index)} disabled={skip} ariaLabel={`Import ${r.name}`} onChange={(v) => setMany([r], v)} />
                      </td>
                      <td className="max-w-64 px-2 py-1.5 align-top">
                        <div className="flex items-center gap-1.5">
                          <span className={cx("truncate", !skip && "font-medium text-ink-900")}>{r.name}</span>
                          {r.kind !== "login" && <Badge tone={r.kind === "payment" || r.kind === "identity" ? "yellow" : "gray"}>{KIND_LABEL[r.kind]}</Badge>}
                          {r.has_otp_secret && <Badge tone="blue">TOTP</Badge>}
                          {r.warnings.length > 0 && (
                            <Tooltip content={<ul className="space-y-1">{r.warnings.map((w) => <li key={w}>{w}</li>)}</ul>}>
                              <span><AlertTriangle className="size-3.5 text-amber-500" aria-label="Warnings" /></span>
                            </Tooltip>
                          )}
                        </div>
                        {status && <div className="text-[12px] sm:hidden">{status}</div>}
                      </td>
                      <td className="max-w-44 truncate px-2 py-1.5 align-top">{r.username || <span className="text-ink-300">None</span>}</td>
                      <td className="max-w-52 truncate px-2 py-1.5 align-top max-sm:hidden">{r.uri || <span className="text-ink-300">None</span>}</td>
                      <td className="max-w-40 truncate px-2 py-1.5 align-top max-sm:hidden">{r.folder}</td>
                      <td className="px-2 py-1.5 align-top text-[12px] whitespace-nowrap max-sm:hidden">{status}</td>
                    </tr>
                  );
                })}
                {!filtered.length && (
                  <tr><td colSpan={6} className="px-3 py-6 text-center text-ink-400">No records match.</td></tr>
                )}
              </tbody>
            </table>
          </div>
          {filtered.length > shown && (
            <div className="flex justify-center">
              <Button size="sm" onClick={() => setShown(filtered.length)}>Show all {filtered.length.toLocaleString()} records</Button>
            </div>
          )}
          <AuditNote>The import is recorded in the audit log with counts only.</AuditNote>
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}
