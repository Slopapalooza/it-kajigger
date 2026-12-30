// Client export: one encrypted ZIP with a client's passwords, documentation, and files, for the hand-off to another
// provider. The server deletes the file and the keys that open it after the chosen number of days.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Download, KeyRound, PackageOpen, Trash2, X } from "lucide-react";
import { useEffect, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { LookupSelect } from "@/components/form";
import { Badge, Button, Card, EmptyState, ErrorNote, Field, Input, Loading, MetaList, PageHeader, Spinner, Tooltip, useFeedback, type Tone } from "@/components/ui";
import { api, ApiError, errorMessage, noPage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useCanEdit, useInvalidate, useScope, useUser } from "@/lib/scope";
import { Segmented } from "../automation/shared";
import { RevealTimer, SecretField, useReveal } from "./SecretField";

const PATH = "/client-exports";
const MAX_DAYS = 30;
const DEFAULT_DAYS = 7;

type Status = "queued" | "building" | "ready" | "failed" | "expired" | "deleted";
type Export = {
  id: number; client_id: number | null; client_name: string; status: Status; days: number; include_notes: boolean;
  created_by_name: string; created_at: string; ready_at: string | null; expires_at: string | null;
  /** When it expired, was deleted, or failed; `ended_by_name` is null when the server did it. */
  ended_at: string | null; ended_by_name: string | null;
  error: string | null; warnings: string[] | null; contents: Record<string, number> | null;
  size: number | null; downloads: number; last_download_at: string | null;
  /** The file is not on the server, for example after it was restored from a backup. The keys still are. */
  file_missing: boolean;
};
/** `infrastructure` says only whether the client has NetBox records; the export itself counts them. */
type Preview = Record<string, number | boolean> & { files: number; file_bytes: number; infrastructure: boolean };

/** What an export holds, by the part of the ZIP it goes in. */
const KINDS = [
  { part: "passwords", key: "credentials", one: "credential", many: "credentials" },
  { part: "passwords", key: "recovery_keys", one: "BitLocker recovery key", many: "BitLocker recovery keys" },
  { part: "passwords", key: "admin_passwords", one: "local administrator password", many: "local administrator passwords" },
  { part: "passwords", key: "license_keys", one: "license key", many: "license keys" },
  { part: "passwords", key: "wifi_keys", one: "Wi-Fi key", many: "Wi-Fi keys" },
  { part: "passwords", key: "secret_fields", one: "secret custom field", many: "secret custom fields" },
  { part: "documentation", key: "articles", one: "article", many: "articles" },
  { part: "documentation", key: "contacts", one: "contact", many: "contacts" },
  { part: "documentation", key: "vendors", one: "vendor", many: "vendors" },
  { part: "documentation", key: "domains", one: "domain", many: "domains" },
  { part: "documentation", key: "certificates", one: "certificate", many: "certificates" },
  { part: "documentation", key: "licenses", one: "license", many: "licenses" },
  { part: "documentation", key: "devices", one: "device", many: "devices" },
  { part: "documentation", key: "infrastructure", one: "infrastructure record", many: "infrastructure records" },
  { part: "files", key: "files", one: "file", many: "files" },
] as const;

function counted(counts: Record<string, unknown>, part: (typeof KINDS)[number]["part"]): string[] {
  return KINDS.filter((k) => k.part === part && typeof counts[k.key] === "number" && (counts[k.key] as number) > 0)
    .map((k) => plural(counts[k.key] as number, k.one, k.many));
}

const STATUS: Record<Status, { label: string; tone: Tone }> = {
  queued: { label: "Waiting", tone: "gray" }, building: { label: "Being made", tone: "blue" }, ready: { label: "Ready", tone: "green" },
  failed: { label: "Failed", tone: "red" }, expired: { label: "Expired", tone: "gray" }, deleted: { label: "Deleted", tone: "gray" },
};
const running = (e: Export) => e.status === "queued" || e.status === "building";

/** "in 6 days", from the time left. */
function timeLeft(at: string): string {
  const minutes = Math.max(1, Math.round((new Date(at).getTime() - Date.now()) / 60_000));
  if (minutes < 60) return `in ${plural(minutes, "minute")}`;
  const hours = Math.round(minutes / 60);
  return hours < 48 ? `in ${plural(hours, "hour")}` : `in ${plural(Math.round(hours / 24), "day")}`;
}

// ---------------------------------------------------------------- making one

function Part({ name, children }: { name: string; children: ReactNode }) {
  return (
    <div className="grid gap-x-3 gap-y-0.5 py-2 first:pt-0 last:pb-0 sm:grid-cols-[180px_minmax(0,1fr)]">
      <dt className="text-[13px] font-medium text-ink-800">{name}</dt>
      <dd className="text-[13px] text-ink-600">{children}</dd>
    </div>
  );
}

function Contents({ clientId }: { clientId: number }) {
  const { data, error } = useQuery({
    queryKey: ["record", `${PATH}/preview`, clientId],
    queryFn: () => api.get<Preview>(`${PATH}/preview`, { client_id: clientId }),
  });
  if (error) return <ErrorNote error={error} />;
  if (!data) return <Loading label="Counting" />;
  const passwords = counted(data, "passwords");
  const documentation = [...counted(data, "documentation"), ...(data.infrastructure ? ["the client's NetBox records"] : [])];
  return (
    <dl className="divide-y divide-ink-100">
      <Part name="KeePass vault">{passwords.join(", ") || "No passwords stored"}</Part>
      <Part name="Markdown documents">{documentation.join(", ") || "No documentation stored"}</Part>
      <Part name="Folder with files">{data.files ? `${plural(data.files, "file")}, ${fmtBytes(data.file_bytes)}` : "No files stored"}</Part>
      <Part name="Not included">Tickets, projects, billing, monitoring data, and archived records</Part>
    </dl>
  );
}

function NewExport({ clientId, busyWith, onCreated }: { clientId: number; busyWith?: Export; onCreated: () => void }) {
  const user = useUser();
  const [days, setDays] = useState(String(DEFAULT_DAYS));
  const [notes, setNotes] = useState<"yes" | "no">("no");
  // The file opens everything stored for the client, so the server asks for the password again (or, without one, a
  // recent single sign-on).
  const [password, setPassword] = useState("");
  const [reauth, setReauth] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const n = Number(days);
    if (!Number.isInteger(n) || n < 1 || n > MAX_DAYS) return setError(new Error(`Choose between 1 and ${MAX_DAYS} days.`));
    if (user.has_password && !password) return setError(new Error("Enter your password to make an export."));
    setBusy(true);
    setError(null);
    setReauth(false);
    try {
      await api.post<Export>(PATH, { client_id: clientId, days: n, include_notes: notes === "yes", ...(password ? { password } : {}) });
      setPassword("");
      onCreated();
    } catch (err) {
      if (err instanceof ApiError && err.code === "reauth_required") setReauth(true);
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit} className="space-y-4">
      <Contents clientId={clientId} />
      <div className="grid gap-4 border-t border-ink-100 pt-4 sm:grid-cols-2">
        <Field label="Days until the file and its keys are deleted" required hint={`1 to ${MAX_DAYS}. The days count from when the file is ready.`}>
          <Input type="number" inputMode="numeric" min={1} max={MAX_DAYS} step={1} value={days} onChange={(e) => setDays(e.target.value)} className="w-24" />
        </Field>
        <div>
          <div className="mb-1 text-[13px] font-medium text-ink-700">Include technicians' notes</div>
          <Segmented label="Include technicians' notes" value={notes} onChange={setNotes} options={[{ value: "yes", label: "Yes" }, { value: "no", label: "No" }]} />
          <p className="mt-1 text-xs text-ink-500">The notes on records such as contacts, vendors, and devices. Notes in a credential always go along.</p>
        </div>
      </div>
      {user.has_password ? (
        <Field label="Your password" required hint="Confirms it is you: the file holds every password of this client.">
          <Input type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} className="w-full sm:max-w-xs" />
        </Field>
      ) : (
        <p className="text-[12.5px] text-ink-600">You sign in with single sign-on, so an export can be made only within 10 minutes of signing in.</p>
      )}
      <ErrorNote error={error} />
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" type="submit" icon={PackageOpen} loading={busy} disabled={!!busyWith}>Make export</Button>
        {reauth && <Button onClick={() => { window.location.href = "/api/v1/auth/sso/start?next=" + encodeURIComponent(window.location.pathname); }}>Sign in again</Button>}
        {busyWith && <span className="text-[12.5px] text-ink-500">An export of this client is being made.</span>}
      </div>
    </form>
  );
}

// ---------------------------------------------------------------- one that can be opened

/** The download and the two keys that open it. */
function Handover({ e, onDownload }: { e: Export; onDownload: () => void }) {
  const { secret, left, busy, error, reveal, hide } = useReveal<{ zip_key: string; vault_key: string }>(`${PATH}/${e.id}/reveal`);
  const { toast } = useFeedback();
  const [starting, setStarting] = useState(false);
  // The browser downloads the file by itself, so that a large one is not held in memory. It would show an error as a
  // page in place of the app, so ask first whether the file can still be had.
  const download = async () => {
    setStarting(true);
    try {
      const now = await api.get<Export>(`${PATH}/${e.id}`);
      if (now.status !== "ready") throw new Error("This export has expired or was deleted.");
      if (now.file_missing) throw new Error("The file of this export is not on the server.");
      const a = document.createElement("a");
      a.href = `/api/v1${PATH}/${e.id}/download`;
      a.download = "";
      document.body.appendChild(a);
      a.click();
      a.remove();
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setStarting(false);
      onDownload();
    }
  };
  return (
    <div className="space-y-3">
      {e.file_missing && (
        <p className="text-[13px] text-red-700">The file is not on the server, so it cannot be downloaded now. The keys still open a copy that was downloaded before. If there is none, make a new export.</p>
      )}
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="primary" icon={Download} loading={starting} disabled={e.file_missing} onClick={() => void download()}>Download ZIP{e.size ? ` (${fmtBytes(e.size)})` : ""}</Button>
        {!secret && <Button icon={KeyRound} loading={busy} onClick={() => void reveal()}>Show both keys</Button>}
      </div>
      <ErrorNote error={error} />
      {secret && (
        <>
          <div className="max-w-xl space-y-3">
            <SecretField label="ZIP file key" value={secret.zip_key} startVisible />
            <SecretField label="KeePass vault key" value={secret.vault_key} startVisible />
          </div>
          <p className="text-[12.5px] text-ink-600">Send the keys another way than the file, for example by phone. The dashes are part of the keys.</p>
          <RevealTimer left={left} onHide={hide} />
        </>
      )}
    </div>
  );
}

function Warnings({ items }: { items: string[] }) {
  const [all, setAll] = useState(false);
  const shown = all ? items : items.slice(0, 5);
  return (
    <div className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
      <div className="flex items-center gap-2 font-semibold"><AlertTriangle className="size-4 shrink-0" />Check before you hand it over</div>
      <ul className="mt-1 list-disc space-y-0.5 pl-10">{shown.map((w, i) => <li key={i} className="break-words">{w}</li>)}</ul>
      {items.length > shown.length && <button type="button" onClick={() => setAll(true)} className="mt-1 pl-6 font-medium underline">Show all {items.length}</button>}
    </div>
  );
}

function OpenExport({ e, showClient, canEdit, onChanged }: { e: Export; showClient: boolean; canEdit: boolean; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState(false);
  const making = running(e);
  const remove = async () => {
    if (!(await confirm(making
      ? { title: `Stop the export of ${e.client_name}?`, message: "Nothing is kept. You can make another one at any time.", confirmLabel: "Stop export", danger: true }
      : { title: `Delete the export of ${e.client_name}?`, message: "The file and both keys are deleted from the server now, and cannot be brought back. A copy that was downloaded opens only with the keys, so make sure whoever has it also has them.", confirmLabel: "Delete export", danger: true }))) return;
    setBusy(true);
    try {
      await api.del(`${PATH}/${e.id}`);
      toast(making ? "Export stopped" : "Export deleted");
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setBusy(false);
      onChanged();
    }
  };
  const holds = e.contents ? [...counted(e.contents, "passwords"), ...counted(e.contents, "documentation"), ...counted(e.contents, "files")] : [];
  return (
    <Card
      title={<span className="flex flex-wrap items-center gap-2">{showClient ? e.client_name : "Export"}<Badge tone={STATUS[e.status].tone} dot>{STATUS[e.status].label}</Badge></span>}
      actions={canEdit && <Button size="sm" icon={making ? X : Trash2} loading={busy} onClick={() => void remove()}>{making ? "Stop" : "Delete now"}</Button>}
    >
      <div className="space-y-4">
        <MetaList className="text-[13px] text-ink-600">
          <span>Made by {e.created_by_name} <Tooltip content={fmtDateTime(e.created_at)}><span>{timeAgo(e.created_at)}</span></Tooltip></span>
          {e.include_notes && <span>With technicians' notes</span>}
          {making
            ? <span>Kept for {plural(e.days, "day")} once it is ready</span>
            : e.expires_at && <Tooltip content={fmtDateTime(e.expires_at)}><span className="font-medium text-ink-800">Will be deleted {timeLeft(e.expires_at)}</span></Tooltip>}
          {!making && <span>{e.downloads ? `${plural(e.downloads, "download")}, last ${timeAgo(e.last_download_at)}` : "Not downloaded yet"}</span>}
        </MetaList>
        {making ? (
          <div className="flex items-center gap-2.5 text-[13px] text-ink-600"><Spinner className="size-4" />Gathering, encrypting, and packing. You can leave this page.</div>
        ) : (
          <>
            {!!e.warnings?.length && <Warnings items={e.warnings} />}
            {holds.length > 0 && <p className="text-[13px] text-ink-600">Holds {holds.join(", ")}.</p>}
            <Handover e={e} onDownload={() => setTimeout(onChanged, 1500)} />
            <p className="text-[12.5px] text-ink-500">Windows cannot open this kind of ZIP by itself: use 7-Zip, or another program that opens AES-256 ZIP files. The vault opens in KeePass and KeePassXC.</p>
          </>
        )}
      </div>
    </Card>
  );
}

// ---------------------------------------------------------------- earlier ones

function outcome(e: Export): ReactNode {
  if (e.status === "failed") return <span className="text-red-700">{e.error || "It could not be made."}</span>;
  if (e.status === "deleted") return `Deleted${e.ended_by_name ? ` by ${e.ended_by_name}` : ""} ${timeAgo(e.ended_at)}`;
  return `Expired ${timeAgo(e.ended_at ?? e.expires_at)}`;
}

function Earlier({ rows, showClient }: { rows: Export[]; showClient: boolean }) {
  return (
    <Card title="Earlier exports" pad={false}>
      <div className="overflow-x-auto">
        <table className="w-full border-collapse text-left text-[13.5px]">
          <thead>
            <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
              {showClient && <th className="px-4 py-2">Client</th>}<th className={showClient ? "px-3 py-2" : "px-4 py-2"}>Made</th><th className="px-3 py-2 max-sm:hidden">By</th>
              <th className="px-3 py-2">Outcome</th><th className="px-3 py-2 max-sm:hidden">Downloads</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id} className="border-b border-ink-100 last:border-0">
                {showClient && <td className="px-4 py-2.5 font-medium text-ink-900">{e.client_name}</td>}
                <td className={`${showClient ? "px-3" : "px-4"} py-2.5 whitespace-nowrap text-ink-600`}>{fmtDateTime(e.created_at)}</td>
                <td className="px-3 py-2.5 max-sm:hidden">{e.created_by_name}</td>
                <td className="px-3 py-2.5 text-ink-700">{outcome(e)}</td>
                <td className="px-3 py-2.5 text-ink-600 max-sm:hidden">{e.downloads || <span className="text-ink-300">None</span>}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </Card>
  );
}

export default function ClientExport() {
  const { clientId, client, query } = useScope();
  const canEdit = useCanEdit("clients.export");
  const invalidate = useInvalidate();
  const [chosen, setChosen] = useState<number | null>(null);
  useEffect(() => setChosen(null), [clientId]);
  const target = clientId ?? chosen;
  const { data, error } = useQuery({
    queryKey: ["list", PATH, query],
    queryFn: () => api.get<List<Export>>(PATH, { ...query, limit: 200 }),
    refetchInterval: (q) => (q.state.data?.items.some(running) ? 2_000 : 60_000),
  });
  const refresh = () => invalidate(PATH);
  if (noPage(error, data)) return <ErrorNote error={error} />;
  const rows = data?.items ?? [];
  const open = rows.filter((e) => running(e) || e.status === "ready");
  const earlier = rows.filter((e) => !running(e) && e.status !== "ready");
  return (
    <>
      <PageHeader icon={PackageOpen} title="Client export" subtitle={client?.name ?? "Everything stored for a client in one encrypted file, for the hand-off to another provider"} />
      {!data ? <Loading /> : (
        <div className="max-w-4xl space-y-4">
          {open.map((e) => <OpenExport key={e.id} e={e} showClient={!clientId} canEdit={canEdit} onChanged={refresh} />)}
          {canEdit && (
            <Card title="New export" help="One ZIP file, encrypted with AES-256. The names of the client, files, folders, and articles can be read without its key; what is in them cannot. Making an export changes nothing about the client.">
              <div className="space-y-4">
                {!clientId && (
                  <Field label="Client" required>
                    <LookupSelect lookup={{ path: "/clients/" }} value={chosen} onChange={setChosen} placeholder="Choose a client" />
                  </Field>
                )}
                {target && <NewExport key={target} clientId={target} busyWith={rows.find((e) => e.client_id === target && running(e))} onCreated={refresh} />}
              </div>
            </Card>
          )}
          {earlier.length > 0 && <Earlier rows={earlier} showClient={!clientId} />}
          {!canEdit && !rows.length && <EmptyState icon={PackageOpen} title="No exports" />}
        </div>
      )}
      {clientId && open.some((e) => e.status === "ready") && canEdit && (
        <p className="mt-4 max-w-4xl text-[12.5px] text-ink-500">
          After the hand-off, archive the client in <Link to={`/c/${clientId}/settings`} className="text-brand-700 hover:underline">Client settings</Link>.
        </p>
      )}
    </>
  );
}
