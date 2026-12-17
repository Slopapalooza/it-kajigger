// Server backups > Off-host copies: where each scheduled backup is copied (S3-compatible storage or an SFTP server),
// as an archive encrypted with the master key, and downloads of a backup as the same archive
// (docs/self-update.md, "Off-host copies"). Administrators only.
import { AlertTriangle, CheckCircle2, CloudUpload, KeyRound, Loader2, XCircle } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, Button, Card, Checkbox, DL, ErrorNote, Field, Input, Modal, Switch, Tooltip, useFeedback } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import { CopyField, Segmented } from "../shared";

export type OffsiteStatus = {
  target: string; checked_at?: string; error?: string;
  last_copy?: { name: string; at: string; ok: boolean; error?: string; size?: number; seconds: number; scheduled?: boolean };
  last_success?: string; archives: { backup: string; size: number; modified: string }[];
};
type OffsiteSettings = {
  kind: "s3" | "sftp"; endpoint?: string; region?: string; bucket?: string; path_style?: boolean; host?: string; port?: number; user?: string;
  auth?: "key" | "password"; host_key?: string; folder?: string; keep_daily: number; keep_weekly: number; keep_monthly: number;
  saved_at?: string; saved_by?: string;
};
export type OffsiteView = {
  settings: OffsiteSettings | null; label?: string; has_secret?: boolean; access_key_hint?: string; host_key_fingerprint?: string;
  host_key_type?: string; public_key?: string; updater_has_settings?: boolean;
};

const KIND_LABEL = { s3: "S3-compatible storage", sftp: "SFTP server" };

/** Where backups go besides this host, and how the last copy went. */
export function OffsiteCard({ view, status, onChanged }: { view: OffsiteView; status?: OffsiteStatus; onChanged: () => void }) {
  const { toast, confirm } = useFeedback();
  const [editing, setEditing] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const s = view.settings;
  const lc = status?.last_copy;
  const total = status?.archives.reduce((n, a) => n + a.size, 0) ?? 0;
  const turnOff = async () => {
    const ok = await confirm({
      title: "Stop copying backups off-host?", danger: true, confirmLabel: "Turn off",
      message: <p>New backups stay on this host only. The copies already at <strong>{view.label}</strong> stay there; delete them there if you no longer want them.</p>,
    });
    if (!ok) return;
    setErr(null);
    try {
      await api.del("/system/backups/offsite");
      toast("Off-host copies turned off");
      onChanged();
    } catch (e) {
      setErr(e);
    }
  };
  let badge: [string, "green" | "red" | "yellow" | "gray"] = ["Not set up", "yellow"];
  if (s) {
    if (lc && !lc.ok) badge = ["Last copy failed", "red"];
    else if (status?.error) badge = ["Unreachable", "red"];
    else if (lc?.ok) badge = ["Copying", "green"];
    else badge = ["Set up", "gray"];
  }
  return (
    <Card title={<span className="flex items-center gap-2"><CloudUpload className="size-4 text-ink-500" />Off-host copies</span>}
      actions={<Badge tone={badge[1]} dot>{badge[0]}</Badge>}>
        <div className="space-y-3 text-sm">
          {!s ? (
            <>
              <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
                Every backup is on this host only, so losing the host loses them too. Copy each scheduled backup to S3-compatible storage or an SFTP server, encrypted with the master key.
              </p>
              <Button variant="primary" icon={CloudUpload} onClick={() => setEditing(true)}>Set up off-host copies…</Button>
            </>
          ) : (
            <>
              {!view.updater_has_settings && (
                <p className="flex items-start gap-2 rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
                  <Loader2 className="mt-0.5 size-3.5 shrink-0 animate-spin" />
                  Waiting for the updater to take these settings. If this stays, the updater is older than off-host copies: update it from Server updates.
                </p>
              )}
              {status?.error && <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">The updater cannot reach the target: {status.error}</p>}
              <DL items={[
                ["To", <span key="t"><span className="font-medium text-ink-900 [overflow-wrap:anywhere]">{view.label}</span><span className="block text-[12px] text-ink-500">{KIND_LABEL[s.kind]}</span></span>],
                ["Last copy", lc
                  ? <span key="l" className={lc.ok ? "text-ink-800" : "text-red-700"}>{lc.ok ? `Copied ${timeAgo(lc.at)}` : `Failed ${timeAgo(lc.at)}: ${lc.error}`}</span>
                  : "None yet: after the next scheduled backup"],
                ["Copies there", !status ? "Unknown" : status.archives.length === 0 ? "None yet"
                  : `${plural(status.archives.length, "backup")} · ${fmtBytes(total)}`],
                ["Keeps", `${s.keep_daily} daily, ${s.keep_weekly} weekly, ${s.keep_monthly} monthly`],
                ...(view.host_key_fingerprint ? [["Host key", <span key="h">{view.host_key_type} <code className="text-[12px] break-all">{view.host_key_fingerprint}</code></span>] as [string, ReactNode]] : []),
              ]} />
              <div className="flex flex-wrap gap-2">
                <Button onClick={() => setEditing(true)}>Change…</Button>
                <Button variant="ghost" onClick={() => void turnOff()}>Turn off…</Button>
              </div>
            </>
          )}
          <ErrorNote error={err} />
          <p className="text-[12px] text-ink-500">
            Copies follow each scheduled backup and keep their own retention. They are encrypted with the master key: without it, nobody can read them, you included.
          </p>
        </div>
      <OffsiteModal open={editing} view={view} onClose={() => setEditing(false)} onSaved={() => { setEditing(false); toast("Off-host copies saved"); onChanged(); }} />
    </Card>
  );
}

type Form = {
  kind: "s3" | "sftp"; endpoint: string; region: string; bucket: string; path_style: boolean; host: string; port: number; user: string;
  auth: "key" | "password"; folder: string; keep_daily: number; keep_weekly: number; keep_monthly: number;
  access_key: string; secret_key: string; password: string;
};

function formFrom(s: OffsiteSettings | null): Form {
  return {
    kind: s?.kind ?? "s3", endpoint: s?.endpoint ?? "", region: s?.region ?? "", bucket: s?.bucket ?? "", path_style: s?.path_style ?? false,
    host: s?.host ?? "", port: s?.port ?? 22, user: s?.user ?? "", auth: s?.auth ?? "key", folder: s?.folder ?? "it-kajigger",
    keep_daily: s?.keep_daily ?? 7, keep_weekly: s?.keep_weekly ?? 4, keep_monthly: s?.keep_monthly ?? 12,
    access_key: "", secret_key: "", password: "",
  };
}

type TestResult =
  | { ok: true; label: string; probe: { host_key?: string; fingerprint?: string; key_type?: string; archives: number; warning?: string } }
  | { ok: false; failure: { error: string; host_key_changed?: boolean; fingerprint?: string; key_type?: string } };

/** The settings: where to, how to sign in, how many to keep. Tested before they are saved. */
function OffsiteModal({ open, view, onClose, onSaved }: { open: boolean; view: OffsiteView; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState<Form>(formFrom(view.settings));
  const [publicKey, setPublicKey] = useState(view.public_key ?? "");
  const [test, setTest] = useState<TestResult | null>(null);
  const [accept, setAccept] = useState("");
  const [busy, setBusy] = useState<"" | "test" | "save" | "key">("");
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setF(formFrom(view.settings));
    setPublicKey(view.public_key ?? "");
    setTest(null);
    setAccept("");
    setErr(null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open]);
  const set = (patch: Partial<Form>) => {
    setF({ ...f, ...patch });
    setTest(null);
  };
  const stored = view.settings;
  const keptSecret = !!view.has_secret && stored?.kind === f.kind && (f.kind === "s3" || stored?.auth === f.auth);
  const body = { ...f, accept_host_key: accept };

  const runTest = async () => {
    setBusy("test");
    setErr(null);
    try {
      setTest(await api.post<TestResult>("/system/backups/offsite/test", body));
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const save = async () => {
    setBusy("save");
    setErr(null);
    try {
      await api.put("/system/backups/offsite", body);
      onSaved();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        // The SFTP server's host key changed: the test shows the new fingerprint, to pin it on purpose.
        setTest(await api.post<TestResult>("/system/backups/offsite/test", body).catch(() => null));
      }
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const makeKey = async (replace: boolean) => {
    setBusy("key");
    setErr(null);
    try {
      const r = await api.post<{ public_key: string }>("/system/backups/offsite/key", { replace });
      setPublicKey(r.public_key);
      setTest(null);
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const num = (k: "keep_daily" | "keep_weekly" | "keep_monthly", label: string, max: number) => (
    <Field label={label}><Input type="number" min={1} max={max} value={f[k]} onChange={(e) => set({ [k]: Number(e.target.value) })} /></Field>
  );
  const kept = (what: string) => (keptSecret ? `Kept as saved: leave empty to keep the ${what}` : undefined);

  return (
    <Modal open={open} onClose={onClose} title="Off-host copies" size="lg"
      description="Each scheduled backup is copied here as one archive, encrypted with this server's master key."
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button loading={busy === "test"} disabled={!!busy} onClick={() => void runTest()}>Test</Button>
        <Button variant="primary" loading={busy === "save"} disabled={!!busy || (test?.ok === false && test.failure.host_key_changed && !accept)}
          onClick={() => void save()}>Test and save</Button>
      </>}>
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); void save(); }}>
        <Segmented label="Where to" value={f.kind} onChange={(kind) => set({ kind })}
          options={[{ value: "s3", label: KIND_LABEL.s3 }, { value: "sftp", label: KIND_LABEL.sftp }]} />
        {f.kind === "s3" ? (
          <div className="grid gap-3 sm:grid-cols-2">
            <Field label="Endpoint" required hint="The storage's address" className="sm:col-span-2">
              <Input value={f.endpoint} placeholder="https://storage.example.com" onChange={(e) => set({ endpoint: e.target.value })} />
            </Field>
            <Field label="Bucket" required><Input value={f.bucket} onChange={(e) => set({ bucket: e.target.value })} /></Field>
            <Field label="Region" hint="Leave empty for us-east-1"><Input value={f.region} placeholder="us-east-1" onChange={(e) => set({ region: e.target.value })} /></Field>
            <Field label="Access key" required hint={kept("access key")}>
              <Input value={f.access_key} autoComplete="off" placeholder={keptSecret && view.access_key_hint ? view.access_key_hint : ""} onChange={(e) => set({ access_key: e.target.value })} />
            </Field>
            <Field label="Secret key" required hint={kept("secret key")}>
              <Input type="password" value={f.secret_key} autoComplete="new-password" placeholder={keptSecret ? "••••••••" : ""} onChange={(e) => set({ secret_key: e.target.value })} />
            </Field>
            <div className="sm:col-span-2">
              <Switch checked={f.path_style} onChange={(path_style) => set({ path_style })}
                label="Address the bucket in the path (storage.example.com/bucket), as most self-hosted storage needs" />
            </div>
          </div>
        ) : (
          <div className="grid gap-3 sm:grid-cols-[1fr_7rem]">
            <Field label="Server" required><Input value={f.host} placeholder="backup.example.com" onChange={(e) => set({ host: e.target.value })} /></Field>
            <Field label="Port"><Input type="number" min={1} max={65535} value={f.port} onChange={(e) => set({ port: Number(e.target.value) })} /></Field>
            <Field label="User" required className="sm:col-span-2"><Input value={f.user} autoComplete="off" onChange={(e) => set({ user: e.target.value })} /></Field>
            <div className="space-y-2 sm:col-span-2">
              <Segmented label="Sign in with" value={f.auth} onChange={(auth) => set({ auth })}
                options={[{ value: "key", label: "A key made by this server" }, { value: "password", label: "A password" }]} />
              {f.auth === "key" ? (
                publicKey ? (
                  <>
                    <CopyField label="Public key" value={publicKey} hint="Add this line to the account's ~/.ssh/authorized_keys on the SFTP server. The private key stays sealed on this server." />
                    <Button variant="ghost" size="sm" icon={KeyRound} loading={busy === "key"} onClick={() => void makeKey(true)}>Make a new key</Button>
                  </>
                ) : (
                  <div className="rounded-md border border-ink-200 bg-ink-50 px-3 py-2.5 text-[13px] text-ink-700">
                    <p className="mb-2">This server makes a key pair and shows the public key, for the SFTP account's authorized_keys. The private key never leaves the server.</p>
                    <Button size="sm" icon={KeyRound} loading={busy === "key"} onClick={() => void makeKey(false)}>Make a key</Button>
                  </div>
                )
              ) : (
                <Field label="Password" required hint={kept("password")}>
                  <Input type="password" value={f.password} autoComplete="new-password" placeholder={keptSecret ? "••••••••" : ""} onChange={(e) => set({ password: e.target.value })} />
                </Field>
              )}
            </div>
          </div>
        )}
        <Field label="Folder" hint={f.kind === "s3" ? "Archives go under this prefix in the bucket" : "Relative to the account's home folder, or a full path; made if missing"}>
          <Input value={f.folder} placeholder="it-kajigger" onChange={(e) => set({ folder: e.target.value })} />
        </Field>
        <div>
          <p className="mb-1.5 text-[13px] font-medium text-ink-800">Keep copies there</p>
          <div className="grid grid-cols-3 gap-2">
            {num("keep_daily", "Days", 60)}
            {num("keep_weekly", "Weeks", 52)}
            {num("keep_monthly", "Months", 36)}
          </div>
          <p className="mt-1.5 text-[12px] text-ink-500">The newest copy of each of the last days, weeks, and months is kept; older ones are deleted there. Nothing else in the folder is touched.</p>
        </div>
        {test && <TestNote test={test} accept={accept} setAccept={setAccept} />}
        <ErrorNote error={err} />
      </form>
    </Modal>
  );
}

function TestNote({ test, accept, setAccept }: { test: TestResult; accept: string; setAccept: (v: string) => void }) {
  if (test.ok) {
    const p = test.probe;
    return (
      <div className="space-y-1.5 rounded-md border border-emerald-200 bg-emerald-50 px-3 py-2.5 text-[13px] text-emerald-900">
        <p className="flex items-start gap-2"><CheckCircle2 className="mt-0.5 size-4 shrink-0" />
          <span>It works: a test file was written, read back, listed, and deleted at {test.label}. {p.archives > 0 && <>{plural(p.archives, "copy is", "copies are")} already there.</>}</span>
        </p>
        {p.fingerprint && <p className="pl-6">The server's {p.key_type} host key is <code className="text-[12px] break-all">{p.fingerprint}</code>. Saving pins it: copies go only to a server with this key. Check it against the server if you can.</p>}
        {p.warning && <p className="flex items-start gap-2 text-amber-900"><AlertTriangle className="mt-0.5 size-4 shrink-0" />{p.warning}</p>}
      </div>
    );
  }
  const fl = test.failure;
  if (fl.host_key_changed && fl.fingerprint) {
    return (
      <div className="space-y-2 rounded-md border border-amber-300 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
        <p className="flex items-start gap-2"><AlertTriangle className="mt-0.5 size-4 shrink-0" />{fl.error}</p>
        <div className="pl-6">
          <Checkbox checked={accept === fl.fingerprint} onChange={(v) => setAccept(v ? fl.fingerprint! : "")}
            label={<>The server was replaced on purpose: pin its new {fl.key_type} key <code className="text-[12px] break-all">{fl.fingerprint}</code></>} />
        </div>
      </div>
    );
  }
  return <p className="flex items-start gap-2 rounded-md border border-red-200 bg-red-50 px-3 py-2.5 text-[13px] text-red-800"><XCircle className="mt-0.5 size-4 shrink-0" />{fl.error}</p>;
}

/** The updater's off-host report, if it is about the current settings: right after a change it still describes the
 * previous target until the updater lists the new one. */
export function offsiteStatusOf(d: { status?: { offsite?: OffsiteStatus } | null; offsite: OffsiteView }) {
  const st = d.status?.offsite;
  return st && d.offsite.settings && st.target === d.offsite.label ? st : undefined;
}

/** Whether a backup has a copy off-host, for its row and panel. */
export function offsiteCopy(status: OffsiteStatus | undefined, name: string) {
  return status?.archives.find((a) => a.backup === name);
}

export function OffsiteMark({ status, name }: { status?: OffsiteStatus; name: string }) {
  const a = offsiteCopy(status, name);
  if (!a) return null;
  return (
    <Tooltip content={`Copied to ${status!.target} (${fmtBytes(a.size)}, ${fmtDateTime(a.modified)})`}>
      <span className="inline-flex items-center gap-1 text-[12.5px] text-emerald-700"><CloudUpload className="size-3.5" />Off-host</span>
    </Tooltip>
  );
}
