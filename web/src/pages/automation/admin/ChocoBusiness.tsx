// Chocolatey for Business: one license for every client, and the package sources Chocolatey uses. Devices get both
// with each Chocolatey job (agent 0.1.35 and later). The license file and source passwords are never shown again.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { FileKey2, Pencil, Plus, Trash2, Upload } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Badge, Button, Card, Checkbox, ErrorNote, Field, Input, Loading, Modal, Switch, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDate } from "@/lib/format";

type License = { id: string; name: string; type: string; expires: string | null };
type Source = { name: string; url: string; priority: number; username: string; has_password: boolean };
/** license_unreadable: a license is stored, but the server cannot open it. problem: why Chocolatey jobs fail, a source's
 * password included. */
type Business = { license: License | null; license_unreadable?: boolean; problem?: string | null; sources: Source[]; community: boolean };
/** A source as sent: the password left out keeps it, "" clears it. */
type SourceIn = { name: string; url: string; priority: number; username: string; password?: string };

const KEY = ["rmm-choco-business"];
/** The license and the package sources: own sources work without a license too. */
const TITLE = "License and package sources";
const toIn = (s: Source): SourceIn => ({ name: s.name, url: s.url, priority: s.priority, username: s.username });

function SourceDialog({ open, source, others, onClose, onSave }: {
  open: boolean; source: Source | null; others: Source[]; onClose: () => void; onSave: (s: SourceIn) => Promise<boolean>;
}) {
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [priority, setPriority] = useState("1");
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (!open) return;
    setName(source?.name ?? ""); setUrl(source?.url ?? ""); setPriority(String(source?.priority ?? 1)); setUsername(source?.username ?? "");
    setPassword(""); setClearPassword(false);
  }, [open, source]);
  const taken = others.some((o) => o.name.toLowerCase() === name.trim().toLowerCase());
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const out: SourceIn = { name: name.trim(), url: url.trim(), priority: Number(priority) || 0, username: username.trim() };
    if (password) out.password = password;
    else if (clearPassword || !source?.has_password) out.password = "";
    const ok = await onSave(out);
    setBusy(false);
    if (ok) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title={source ? `Edit ${source.name}` : "Add package source"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="choco-source-form" loading={busy} disabled={!name.trim() || !url.trim() || taken}>Save</Button>
        </>
      }
    >
      <form id="choco-source-form" onSubmit={submit} className="space-y-3.5">
        <Field label="Name" required error={taken ? "Another source has this name." : undefined} hint="How Chocolatey lists it, such as internal.">
          <Input autoFocus value={name} onChange={(e) => setName(e.target.value)} maxLength={50} />
        </Field>
        <Field label="Address" required hint="The repository's package feed, such as https://repo.example.com/repository/chocolatey/.">
          <Input value={url} onChange={(e) => setUrl(e.target.value)} className="font-mono" />
        </Field>
        <Field label="Priority" hint="1 is tried first. 0 means no priority.">
          <Input type="number" min={0} max={100} value={priority} onChange={(e) => setPriority(e.target.value)} className="w-24" />
        </Field>
        <Field label="User name" hint="Leave empty when the repository needs no sign-in. Use an account that can only read packages, never publish them: every device of every client that runs Chocolatey jobs gets this sign-in, and its administrators can read it.">
          <Input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="off" />
        </Field>
        <Field label="Password" hint={source?.has_password ? "Leave empty to keep the saved password." : undefined}>
          <Input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" disabled={clearPassword} />
        </Field>
        {source?.has_password && <Checkbox checked={clearPassword} onChange={setClearPassword} label="Remove the saved password" />}
      </form>
    </Modal>
  );
}

export function ChocoBusinessCard() {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const data = useQuery({ queryKey: KEY, queryFn: () => api.get<Business>("/rmm/choco/business") });
  const file = useRef<HTMLInputElement>(null);
  const [editing, setEditing] = useState<{ source: Source | null } | null>(null);
  const [busy, setBusy] = useState(false);
  const b = data.data;

  const save = async (sources: SourceIn[], community: boolean, done: string) => {
    setBusy(true);
    try {
      await api.put("/rmm/choco/business", { sources, community });
      await qc.invalidateQueries({ queryKey: KEY });
      toast(done);
      return true;
    } catch (e) {
      toast(errorMessage(e), "error");
      return false;
    } finally {
      setBusy(false);
    }
  };
  const upload = async (f: File | undefined) => {
    if (!f) return;
    setBusy(true);
    try {
      const lic = await api.put<License>("/rmm/choco/business/license", { license: await f.text() });
      await qc.invalidateQueries({ queryKey: KEY });
      toast(`License added: ${lic.name || "unnamed"}${lic.type ? ` (${lic.type})` : ""}`);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
      if (file.current) file.current.value = "";
    }
  };
  const removeLicense = async () => {
    if (!(await confirm({ title: "Remove the Chocolatey license?", message: "Devices remove the license IT-Kajigger put in place with their next Chocolatey job.", confirmLabel: "Remove license", danger: true }))) return;
    try {
      await api.del("/rmm/choco/business/license");
      await qc.invalidateQueries({ queryKey: KEY });
      toast("License removed");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const removeSource = async (s: Source) => {
    if (!b || !(await confirm({
      title: `Remove the package source ${s.name}?`,
      message: `Devices stop using it with their next Chocolatey job, and packages only it offers can no longer be installed or updated.${s.has_password ? " Its saved password is deleted." : ""}`,
      confirmLabel: "Remove source", danger: true,
    }))) return;
    await save(b.sources.filter((x) => x !== s).map(toIn), b.community, `${s.name} removed. Devices remove it with their next Chocolatey job.`);
  };
  const setCommunity = async (on: boolean) => {
    if (!b) return;
    if (!on && !(await confirm({
      title: "Stop using the community repository?",
      message: b.sources.length
        ? "Devices then install and update packages only from your own sources. Packages that are not in them can no longer be installed or updated."
        : "You have no package sources of your own, so devices can no longer install or update any package.",
      confirmLabel: "Stop using it", danger: true,
    }))) return;
    await save(b.sources.map(toIn), on, on ? "The community repository is on" : "The community repository is off");
  };

  if (data.error) return <Card title={TITLE}><ErrorNote error={data.error} /></Card>;
  if (!b) return <Card title={TITLE}><Loading /></Card>;
  // The license runs to a calendar day: compare days, and show that day wherever the browser is.
  const expiresDay = b.license?.expires?.slice(0, 10) ?? null;
  const expired = !!expiresDay && expiresDay < new Date().toLocaleDateString("sv-SE");
  const others = (s: Source | null) => b.sources.filter((x) => x !== s);
  return (
    <Card
      title={TITLE}
      className="mb-4"
      help="For organizations with a Chocolatey for Business license, or their own package repository. Before each Chocolatey job, devices (agent 0.1.35 and later) put the license in place, install Chocolatey's licensed extension, and use these package sources. Nothing changes on devices until something here is set."
    >
      <div className="space-y-4 text-[13px]">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
          <FileKey2 className="size-4 text-ink-400" />
          {b.license ? (
            <span className="text-ink-800">
              Licensed to <span className="font-medium">{b.license.name || "an unnamed organization"}</span>
              {b.license.type && <> · {b.license.type}</>}
              {expiresDay && <> · {expired ? "expired" : "expires"} {fmtDate(expiresDay)}</>}
              {expired && <Badge tone="red" className="ml-2">Expired</Badge>}
            </span>
          ) : b.license_unreadable ? (
            <span className="text-red-700">The saved license could not be read, so Chocolatey jobs fail. Upload it again, or remove it.</span>
          ) : (
            <span className="text-ink-600">No Chocolatey for Business license. Devices use Chocolatey's free edition.</span>
          )}
          <input ref={file} type="file" accept=".xml,text/xml,application/xml" className="hidden" onChange={(e) => void upload(e.target.files?.[0])} />
          <span className="ml-auto inline-flex gap-1.5">
            <Button size="sm" icon={Upload} loading={busy} onClick={() => file.current?.click()}>{b.license ? "Replace license" : "Upload license"}</Button>
            {(b.license || b.license_unreadable) && <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void removeLicense()}>Remove</Button>}
          </span>
        </div>

        {b.problem && !b.license_unreadable && <p className="text-red-700">Chocolatey jobs fail: {b.problem}.</p>}

        <div>
          <div className="mb-1.5 flex items-center justify-between">
            <span className="text-[12px] font-semibold tracking-wider text-ink-500 uppercase">Package sources</span>
            <Button size="sm" icon={Plus} onClick={() => setEditing({ source: null })}>Add source</Button>
          </div>
          {b.sources.length === 0 ? (
            <p className="text-ink-500">None of your own. Devices use {b.community ? "Chocolatey's community repository" : "no repository (turn the community repository on or add a source)"}.</p>
          ) : (
            <div className="overflow-hidden rounded-lg border border-ink-200">
              <table className="w-full text-left text-[13px]">
                <thead>
                  <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                    <th className="px-3 py-2">Name</th><th className="px-3 py-2">Address</th><th className="px-3 py-2">Priority</th><th className="px-3 py-2">Sign-in</th><th className="w-20 px-3 py-2" />
                  </tr>
                </thead>
                <tbody>
                  {b.sources.map((s) => (
                    <tr key={s.name} className="border-b border-ink-100 last:border-0">
                      <td className="px-3 py-2 font-medium text-ink-900">{s.name}</td>
                      <td className="px-3 py-2 font-mono text-[12px] break-all text-ink-700">{s.url}</td>
                      <td className="px-3 py-2 tabular-nums">{s.priority || "None"}</td>
                      <td className="px-3 py-2 text-ink-600">{s.username ? `${s.username}${s.has_password ? ", password saved" : ""}` : "None"}</td>
                      <td className="px-3 py-2 text-right whitespace-nowrap">
                        <Button size="sm" variant="ghost" icon={Pencil} aria-label={`Edit ${s.name}`} onClick={() => setEditing({ source: s })} />
                        <Button
                          size="sm" variant="ghost" icon={Trash2} aria-label={`Remove ${s.name}`}
                          onClick={() => void removeSource(s)}
                        />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <Switch
          checked={b.community}
          disabled={busy}
          onChange={(v) => void setCommunity(v)}
          label="Use Chocolatey's community repository"
          help={b.community ? "Packages come from the community repository and your own sources." : "Packages come only from your own sources."}
        />
      </div>
      <SourceDialog
        open={!!editing}
        source={editing?.source ?? null}
        others={others(editing?.source ?? null)}
        onClose={() => setEditing(null)}
        onSave={(s) => {
          const list = editing?.source ? b.sources.map((x) => (x === editing.source ? s : toIn(x))) : [...b.sources.map(toIn), s];
          return save(list, b.community, editing?.source ? `${s.name} saved` : `${s.name} added. Devices use it from their next Chocolatey job.`);
        }}
      />
    </Card>
  );
}
