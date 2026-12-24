// The IT folder (docs/api/rmm.md, "IT folder"): the folder every device creates and locks, where library files go.
// One setting for all clients (Administration › Settings › IT folder), which a client's settings page can override.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Button, Card, ErrorNote, Field, Input, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { DEFAULT_IT_FOLDER, folderPathProblem, type ItFolder } from "@/lib/library";
import { useMode } from "@/lib/scope";
import { useUnsavedGuard } from "../shared";

const IT_FOLDER_KEY = ["it-folder"];

export function useItFolder(enabled = true) {
  return useQuery({ queryKey: IT_FOLDER_KEY, queryFn: () => api.get<ItFolder>("/rmm/it-folder"), enabled, staleTime: 30_000 });
}

const PATH_HINT = (
  <>
    A folder on a local drive, such as <code className="font-mono">C:\IT</code>, or one that starts with <code className="font-mono">%ProgramData%</code>,{" "}
    <code className="font-mono">%ProgramFiles%</code>, or <code className="font-mono">%SystemDrive%</code>. Not a network path, the root of a drive, the Windows
    folder, <code className="font-mono">C:\Users</code>, or the agent's own folders.
  </>
);

const MOVE_NOTE = "Devices create the new folder, move their library files into it, and delete the old Library folder. Anything else in the old folder stays where it is.";

/** Administration › Settings › IT folder. */
export function ItFolderTab() {
  const qc = useQueryClient();
  const { single } = useMode();
  const { toast, confirm } = useFeedback();
  const { data, error, isLoading } = useItFolder();
  const [path, setPath] = useState("");
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  useEffect(() => {
    if (data) setPath(data.path);
  }, [data]);
  const def = data?.default || DEFAULT_IT_FOLDER;
  const wanted = path.trim() || def;
  const dirty = !!data && wanted !== data.path;
  useUnsavedGuard(dirty, { guardQuery: true });

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const problem = path.trim() ? folderPathProblem(path) : null;
    if (problem) return setSaveError(new Error(problem));
    if (!(await confirm({ title: "Change the IT folder?", message: <>Devices use <code className="font-mono">{wanted}</code> from now on. {MOVE_NOTE}</>, confirmLabel: "Change it" }))) return;
    setBusy(true);
    setSaveError(null);
    try {
      const res = await api.put<{ path: string; default: string }>("/rmm/it-folder", { path: path.trim() });
      qc.setQueryData<ItFolder>(IT_FOLDER_KEY, (cur) => (cur ? { ...cur, ...res } : cur));
      void qc.invalidateQueries({ queryKey: IT_FOLDER_KEY });
      toast("IT folder saved. Devices move to it within minutes.");
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  const clients = data.clients ?? [];
  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_360px]">
      <Card title="IT folder" className="min-w-0">
        <form onSubmit={submit} className="space-y-4">
          <div className="space-y-2 text-[13px] leading-relaxed text-ink-600">
            <p>
              Every device creates this folder and keeps it locked: only SYSTEM and Administrators can change what is in it, and users can read and run it. Library
              files go in its <code className="font-mono">Library</code> subfolder; keep your own tools and logs beside it.
            </p>
            <p>Changes reach devices within minutes.</p>
          </div>
          <Field label="Folder" hint={<>{PATH_HINT} Empty uses the default, <code className="font-mono">{def}</code>.</>}>
            <div className="flex gap-2">
              <Input className="font-mono" value={path} placeholder={def} spellCheck={false} onChange={(e) => setPath(e.target.value)} />
              {path.trim() !== def && <Button onClick={() => setPath(def)}>Use the default</Button>}
            </div>
          </Field>
          <ErrorNote error={saveError} />
          <div className="flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
            {dirty && <Button onClick={() => { setPath(data.path); setSaveError(null); }}>Discard</Button>}
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
          </div>
        </form>
      </Card>
      {(!single || clients.length > 0) && (
        <Card title={single ? "Company folder" : "Clients with their own folder"} pad={false}>
          {clients.length === 0 ? (
            <p className="px-4 py-3 text-[13px] text-ink-500">No client has its own folder. A client's settings page can set one.</p>
          ) : (
            <ul className="divide-y divide-ink-100">
              {clients.map((c) => (
                <li key={c.client_id} className="px-4 py-2.5 text-[13px]">
                  <Link to={single ? "/settings" : `/c/${c.client_id}/settings`} className="font-medium text-ink-900 hover:text-brand-700">{c.client_name}</Link>
                  <code className="block font-mono text-[12.5px] break-all text-ink-600">{c.path}</code>
                </li>
              ))}
            </ul>
          )}
        </Card>
      )}
    </div>
  );
}

/** A client's own IT folder, on its settings page. Administrators only. */
export function ClientItFolderCard({ clientId }: { clientId: number }) {
  const qc = useQueryClient();
  const { single } = useMode();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useItFolder();
  const own = data?.clients?.find((c) => c.client_id === clientId)?.path ?? "";
  const [path, setPath] = useState(own);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  useEffect(() => setPath(own), [own]);
  const dirty = !!data && path.trim() !== own;
  useUnsavedGuard(dirty);
  const save = async (value: string) => {
    const problem = value ? folderPathProblem(value) : null;
    if (problem) return setSaveError(new Error(problem));
    setBusy(true);
    setSaveError(null);
    try {
      await api.put(`/rmm/clients/${clientId}/it-folder`, { path: value });
      await qc.invalidateQueries({ queryKey: IT_FOLDER_KEY });
      toast(value ? "IT folder saved. Devices move to it within minutes." : `Devices use the folder for ${single ? "all devices" : "all clients"} again`);
    } catch (err) {
      setSaveError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };
  const global = data?.path || DEFAULT_IT_FOLDER;
  return (
    <Card title="IT folder" help={`The folder this ${single ? "company's" : "client's"} devices create and lock for library files and your tools. ${MOVE_NOTE}`}>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <form onSubmit={(e) => { e.preventDefault(); void save(path.trim()); }} className="space-y-3">
          <Field
            label={single ? "Folder" : "Folder for this client"}
            hint={<>Empty uses the folder for {single ? "all devices" : "all clients"}, <code className="font-mono">{global}</code> (Administration › Settings › IT folder).</>}
          >
            <Input className="font-mono" value={path} placeholder={global} spellCheck={false} onChange={(e) => setPath(e.target.value)} />
          </Field>
          <ErrorNote error={saveError} />
          <div className="flex flex-wrap items-center justify-end gap-2">
            {own && !dirty && <Button loading={busy} onClick={() => { setPath(""); void save(""); }}>Use the folder for {single ? "all devices" : "all clients"}</Button>}
            {dirty && <Button onClick={() => { setPath(own); setSaveError(null); }}>Discard</Button>}
            <Button variant="primary" type="submit" loading={busy} disabled={!dirty}>Save</Button>
          </div>
        </form>
      )}
    </Card>
  );
}
