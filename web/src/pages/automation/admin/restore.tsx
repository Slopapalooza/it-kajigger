// Restoring a server backup (Server backups) and rolling an update back (Server updates > History), and the agents
// a restore let in or turned away (docs/self-update.md, section 7). Administrators only.
import { useQuery } from "@tanstack/react-query";
import { RotateCcw, Undo2, UserX } from "lucide-react";
import { useEffect, useState } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, ErrorNote, Field, Input, Loading, Modal, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { ClientSelect } from "../../psa/pickers";
import type { ServerBackup } from "./ServerBackups";

type Preview = {
  backup: ServerBackup; running: string; confirm: string; blocked: string; older: boolean;
  lost: { label: string; count: number }[];
};

/**
 * Asks before restoring a backup: what goes, which version comes back, and the server's name typed to confirm.
 * rollbackOf: the update run whose backup this is, to roll that update back (History).
 */
export function RestoreModal({ name, rollbackOf, onClose, onStarted }: {
  name: string | null; rollbackOf?: string; onClose: () => void; onStarted: () => void;
}) {
  const { toast } = useFeedback();
  const [typed, setTyped] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    setTyped("");
    setErr(null);
  }, [name]);
  const { data: p, error, isLoading } = useQuery({
    queryKey: ["restore-preview", name],
    queryFn: () => api.get<Preview>(`/system/backups/${encodeURIComponent(name!)}/restore`),
    enabled: !!name,
    staleTime: 0,
  });
  const rollback = !!rollbackOf;
  const ok = !!p && !p.blocked && typed.trim().toLowerCase() === p.confirm.toLowerCase();
  const start = async () => {
    if (!ok || !name) return;
    setBusy(true);
    setErr(null);
    try {
      if (rollback) await api.post(`/system/update/runs/${rollbackOf}/rollback`, { confirm: typed.trim() });
      else await api.post(`/system/backups/${encodeURIComponent(name)}/restore`, { confirm: typed.trim() });
      toast(rollback ? "Roll back started" : "Restore started");
      onStarted();
    } catch (e) {
      setErr(e);
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  const b = p?.backup;
  return (
    <Modal open={!!name} onClose={onClose} size="md"
      title={rollback && b ? `Roll back to ${b.from}?` : "Restore this backup?"}
      description={b && <>The backup from <strong>{fmtDateTime(b.created_at)}</strong> ({timeAgo(b.created_at)}), version {b.from}.</>}
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="danger" icon={rollback ? Undo2 : RotateCcw} loading={busy} disabled={!ok} onClick={() => void start()}>
          {rollback ? "Roll back" : "Restore"}
        </Button>
      </>}>
      {isLoading ? <Loading /> : !p ? <ErrorNote error={error} /> : (
        <form className="space-y-3 text-sm text-ink-700" onSubmit={(e) => { e.preventDefault(); void start(); }}>
          {p.blocked && <p className="rounded-md bg-amber-50 px-3 py-2 text-[13px] text-amber-900">{p.blocked}</p>}
          <p>
            Everything since the backup is replaced by it: the database and the files.
            {p.lost.length > 0
              ? <> Created since then and lost: {p.lost.map((l) => `${l.count.toLocaleString()} ${l.label}`).join(", ")}, and every change made since.</>
              : <> Changes made since then are lost.</>}
          </p>
          {p.older
            ? <p>The server goes back to <strong>{p.backup.from}</strong> (it runs {p.running} now). The newer version is offered again by the next release check.</p>
            : p.backup.from !== p.running && <p>The server runs version <strong>{p.backup.from}</strong> afterwards (it runs {p.running} now).</p>}
          <p>IT-Kajigger goes into maintenance mode and restarts. A fresh backup of the server as it is now is taken first, so this can be undone, and if the restored server does not start, it is put back by itself.</p>
          <p className="text-ink-500">Agents reconnect by themselves. Devices enrolled after the backup enroll again; what needs a look (devices removed before the backup, clients created after it) is listed on Server backups. The master key stays as it is; credentials stored after it was last changed need the same key.</p>
          <Field label={<>Type <strong className="font-mono">{p.confirm}</strong> to confirm</>}>
            <Input value={typed} autoComplete="off" spellCheck={false} disabled={!!p.blocked} onChange={(e) => setTyped(e.target.value)} />
          </Field>
          <ErrorNote error={err} />
        </form>
      )}
    </Modal>
  );
}

type RestoreAgent = {
  id: number; what: "readmitted" | "unknown_deploy_id"; deploy_id?: string | null; client_id?: number | null; client_name?: string | null;
  device_id?: number | null; device_hostname?: string | null; machine_id: string; hostname: string; ip: string; attempts: number;
  first_at: string; last_at: string; resolved_at?: string | null; resolution: string;
};
type RestoreAgents = {
  restore: { run_id: string; backup: string; backup_taken_at: string; restored_at: string; from: string; to: string; fixups?: Record<string, string> } | null;
  items: RestoreAgent[]; readmit_days: number; unknown_days: number;
};

const FIXUP: Record<string, string> = {
  signing_list: "signed publisher list renumbered",
  jobs: "unfinished jobs canceled",
  library: "file library numbers moved on",
  agent_updates: "pending agent updates dropped",
  ghost_shell: "open Ghost Shell workspaces closed",
  jit_policy: "Admin access policies reissued",
};

/** After a restore: when it was, what the server did for agents, and the agents that need a look. */
export function AfterRestoreCard() {
  const { toast, confirm } = useFeedback();
  const scope = useScope();
  const { data, refetch } = useQuery({
    queryKey: ["restore-agents"],
    queryFn: () => api.get<RestoreAgents>("/system/restore-agents"),
    refetchInterval: 60_000,
  });
  const [assign, setAssign] = useState<RestoreAgent | null>(null);
  const r = data?.restore;
  if (!data || !r || Date.now() - new Date(r.restored_at).getTime() > data.unknown_days * 86_400_000) return null;
  const open = data.items.filter((i) => !i.resolved_at);
  const failed = Object.entries(r.fixups ?? {}).filter(([, e]) => e);
  const dismiss = async (i: RestoreAgent) => {
    if (!(await confirm({ title: "Take this off the list?", message: i.what === "readmitted" ? "The device stays." : "Its agents give the ID up after 30 days.", confirmLabel: "Dismiss" }))) return;
    try {
      await api.post(`/system/restore-agents/${i.id}/dismiss`);
      void refetch();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Card title="After the restore" actions={<Badge tone={open.length ? "yellow" : "green"} dot>{open.length ? `${open.length} to look at` : "Nothing to look at"}</Badge>}>
      <div className="space-y-3 text-sm text-ink-700">
        <p>
          Restored {fmtDateTime(r.restored_at)} from the backup of {fmtDateTime(r.backup_taken_at)} (version {r.to}).
          {" "}For agents: {Object.keys(r.fixups ?? {}).map((k) => FIXUP[k] ?? k).join(", ") || "nothing needed"}.
        </p>
        {failed.length > 0 && (
          <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">Not done: {failed.map(([k, e]) => `${FIXUP[k] ?? k} (${e})`).join("; ")}</p>
        )}
        <p className="text-[13px] text-ink-500">
          For {data.readmit_days} days, devices removed before the backup may enroll again (they may have been installed again since). For {data.unknown_days} days,
          agents whose deployment ID this server does not know (a client created after the backup) keep trying every 6 hours: create the client again and give it the ID.
        </p>
        {data.items.length > 0 && (
          <ul className="divide-y divide-ink-100 rounded-md border border-ink-100">
            {data.items.map((i) => (
              <li key={i.id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2">
                <span className="min-w-0 flex-1">
                  <span className="font-medium text-ink-900">{i.hostname || i.machine_id}</span>
                  <span className="block text-[12px] text-ink-500">
                    {i.what === "readmitted"
                      ? <>Removed before the backup, enrolled again{i.client_name && <> into {i.client_name}</>}</>
                      : <>Unknown deployment ID <code className="rounded bg-ink-100 px-1">{i.deploy_id}</code> · {plural(i.attempts, "try", "tries")}, last {timeAgo(i.last_at)}{i.ip && <> from {i.ip}</>}</>}
                    {i.resolved_at && <> · {i.resolution}</>}
                  </span>
                </span>
                {!i.resolved_at && (
                  <span className="flex gap-2">
                    {i.what === "readmitted" && i.device_id && <Link to={scope.forClient(i.client_id ?? undefined, `/devices/${i.device_id}`)} className="text-[13px] font-medium text-brand-700 hover:underline">Open device</Link>}
                    {i.what === "unknown_deploy_id" && <Button size="sm" onClick={() => setAssign(i)}>Give to a client</Button>}
                    <Button size="sm" variant="ghost" icon={UserX} onClick={() => void dismiss(i)}>Dismiss</Button>
                  </span>
                )}
              </li>
            ))}
          </ul>
        )}
      </div>
      <AssignModal item={assign} onClose={() => setAssign(null)} onDone={() => { setAssign(null); void refetch(); }} />
    </Card>
  );
}

function AssignModal({ item, onClose, onDone }: { item: RestoreAgent | null; onClose: () => void; onDone: () => void }) {
  const { toast } = useFeedback();
  const [client, setClient] = useState<number | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => setClient(null), [item]);
  const save = async () => {
    if (!item || !client) return;
    setBusy(true);
    try {
      await api.post(`/system/restore-agents/${item.id}/assign`, { client_id: client });
      toast("Deployment ID given to the client");
      onDone();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={!!item} onClose={onClose} size="sm" title="Give the deployment ID to a client"
      description={item && <>Agents installed with <code className="rounded bg-ink-100 px-1">{item.deploy_id}</code> enroll into the client on their next try (within 6 hours), then use its own ID.</>}
      footer={<>
        <Button variant="ghost" onClick={onClose}>Cancel</Button>
        <Button variant="primary" loading={busy} disabled={!client} onClick={() => void save()}>Give to client</Button>
      </>}>
      <Field label="Client" hint="The client this ID belonged to, created again after the restore.">
        <ClientSelect value={client} onChange={setClient} placeholder="Choose a client" />
      </Field>
    </Modal>
  );
}
