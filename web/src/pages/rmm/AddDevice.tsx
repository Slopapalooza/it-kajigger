// Add device: the install command for a client, or for one of its folders, by its deployment ID (docs/api/rmm.md).
// The dialog sits over whatever page opened it, through the add_device=1 query parameter, so any button, link, or menu
// item can open it.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Building2, Check } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { SearchInput } from "@/components/table";
import { Button, cx, ErrorNote, Field, Loading, Modal, useDebounced } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { useMode, useScope, type Client } from "@/lib/scope";
import { CopyField } from "@/pages/automation/shared";
import { FolderIndex, FolderSelect, useFolders } from "./folders";

type Install = {
  folder_id: number; kind: "client" | "folder"; name: string; deploy_id: string; client_id: number; client_name: string;
  device_approval: "automatic" | "manual"; install_command: string; manual_command: string; download_url: string;
  agent_published: boolean; plain_http: boolean;
};

const PARAM = "add_device";

/** Opens the Add device dialog over the current page. */
export function useAddDevice() {
  const [, setParams] = useSearchParams();
  return () => setParams((p) => { p.set(PARAM, "1"); return p; });
}

/** Search and pick a client, for when no client is selected. */
function ClientSearch({ onPick }: { onPick: (c: Client) => void }) {
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 150);
  const { data, isLoading, error } = useQuery({
    queryKey: ["client-switcher", dq],
    queryFn: () => api.get<List<Client>>("/clients/", { q: dq, limit: 30, sort: "name" }),
  });
  return (
    <div>
      <SearchInput value={q} onChange={setQ} placeholder="Search clients…" className="w-full" />
      <div className="mt-2 max-h-64 overflow-y-auto rounded-md border border-ink-200">
        {error ? <div className="p-3"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : !data?.items.length ? (
          <p className="px-3 py-4 text-center text-[13px] text-ink-500">No client matches.</p>
        ) : data.items.map((c) => (
          <button key={c.id} type="button" onClick={() => onPick(c)}
            className="flex w-full items-center gap-2 border-b border-ink-100 px-3 py-2 text-left text-sm text-ink-800 last:border-0 hover:bg-brand-50">
            <Building2 className="size-4 shrink-0 text-ink-400" />
            <span className="truncate">{c.name}</span>
          </button>
        ))}
      </div>
    </div>
  );
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <div className="flex items-start gap-2.5 rounded-lg border border-red-200 bg-red-50 px-3 py-2.5 text-[13px] text-red-800">
      <AlertTriangle className="mt-0.5 size-4 shrink-0" />
      <span>{children}</span>
    </div>
  );
}

/** The dialog itself, mounted once by the app shell. */
export function AddDeviceDialog() {
  const [params, setParams] = useSearchParams();
  const open = params.get(PARAM) === "1";
  const close = () => setParams((p) => { p.delete(PARAM); return p; }, { replace: true });
  const scope = useScope();
  const { single } = useMode();
  const [client, setClient] = useState<{ id: number; name: string } | null>(null);
  const [folder, setFolder] = useState("");
  useEffect(() => {
    if (!open) return;
    setClient(scope.clientId ? { id: scope.clientId, name: scope.client?.name ?? "" } : null);
    setFolder("");
  }, [open, scope.clientId]); // eslint-disable-line react-hooks/exhaustive-deps

  const list = useFolders(client?.id ?? null, open && !!client);
  const folders = useMemo(() => new FolderIndex(list.data?.items ?? [], single), [list.data, single]);
  const root = client ? folders.root(client.id) : undefined;
  const chosen = folder || (root ? String(root.id) : "");
  const install = useQuery({
    queryKey: ["device-install", chosen],
    queryFn: () => api.get<Install>(`/rmm/device-folders/${chosen}/install`),
    enabled: open && !!chosen,
    staleTime: 60_000,
  });
  const res = install.data;
  const clientName = res?.client_name ?? client?.name ?? scope.client?.name ?? "";

  return (
    <Modal open={open} onClose={close} size="lg" title="Add a device"
      description="Run one command on the computer. It installs the agent and puts the device in the client and folder you pick here."
      footer={<Button variant="primary" onClick={close}>Done</Button>}>
      <div className="space-y-4">
        {!single && (
          <Field label="Client">
            {client ? (
              <div className="flex items-center justify-between gap-3 rounded-md border border-ink-200 bg-ink-50/60 px-3 py-2">
                <span className="flex min-w-0 items-center gap-2 text-sm font-medium text-ink-900"><Building2 className="size-4 shrink-0 text-ink-400" /><span className="truncate">{clientName}</span></span>
                <button type="button" className="text-[13px] font-medium text-brand-700 hover:underline" onClick={() => { setClient(null); setFolder(""); }}>Change</button>
              </div>
            ) : <ClientSearch onPick={(c) => { setClient({ id: c.id, name: c.name }); setFolder(""); }} />}
          </Field>
        )}
        {client && (
          <Field label="Folder" hint={res?.kind === "folder"
            ? `Devices join ${res.name} and get its policies.`
            : "Devices join the client and land in the folder that takes their class (workstations, servers), else the client root."}>
            {list.isLoading ? <Loading /> : list.error ? <ErrorNote error={list.error} /> : (
              <FolderSelect folders={folders} clientId={client.id} value={chosen} onChange={setFolder} />
            )}
          </Field>
        )}
        {client && chosen && (install.error ? <ErrorNote error={install.error} /> : !res ? <Loading /> : (
          <div className="space-y-4 border-t border-ink-100 pt-4">
            {!res.agent_published && <Warning>No agent build is published on this server yet, so the install command has nothing to download. Administration, Agent updates shows why.</Warning>}
            {res.plain_http && (
              <Warning>
                This server's address starts with <code className="font-mono">http://</code>, so anyone on the network path between a device and the server can read and change what the
                agent receives. The agent refuses to install unless you add <code className="font-mono">-AllowHttp</code> to the command (<code className="font-mono">--allow-http</code> for the manual one). Use this for test setups only.
              </Warning>
            )}
            <CopyField label="Install command" value={res.install_command}
              hint="On the computer, open PowerShell as administrator, paste this line, and press Enter." />
            <CopyField label="Manual command" value={res.manual_command}
              hint={<>If you copied <code className="font-mono">itkj-agent.exe</code> to the computer yourself, run this from its folder in an elevated prompt. <a className="text-brand-700 underline" href={res.download_url}>Download the agent</a>.</>} />
            <CopyField label="Deployment ID" value={res.deploy_id}
              hint={`It never changes, so the same command works for every computer of ${res.kind === "folder" ? `this folder` : clientName}. Anyone who has it can add computers here.`} />
            {res.device_approval === "manual" ? (
              <p className="flex items-start gap-2 rounded-lg bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
                <Check className="mt-0.5 size-4 shrink-0 text-emerald-600" />
                <span>{clientName} approves new devices by hand: each one waits under <Link to={scope.forClient(res.client_id, "/devices?approval=pending")} onClick={close} className="font-medium text-brand-700 hover:underline">Devices awaiting approval</Link> until a technician approves it.</span>
              </p>
            ) : (
              <p className="rounded-lg bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
                {clientName} approves new devices automatically. To check each one first, set new devices to manual approval in the <Link to={scope.forClient(res.client_id, "/settings")} onClick={close} className={cx("font-medium text-brand-700 hover:underline")}>client's settings</Link>.
              </p>
            )}
          </div>
        ))}
      </div>
    </Modal>
  );
}
