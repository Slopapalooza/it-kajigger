// Settings > Device folders: the folder structure every new client starts with, and applying it to existing clients.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, Folder as FolderIcon, FolderPlus, Layers, Plus, Settings2, Sparkles, X } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, Button, Card, Checkbox, ErrorNote, IconButton, Input, Loading, Modal, Switch, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate, useMode } from "@/lib/scope";
import { AutoClassPicker, PolicyListEditor, REPLACE_HINT } from "@/pages/rmm/folders";
import { classPlural } from "../policy/types";
import { isJsonEqual, useUnsavedGuard } from "../shared";

type Node = { key: string; name: string; replace_inherited: boolean; auto_classes: string[]; policy_ids: number[]; children: Node[] };
type ServerNode = { id?: number; name: string; replace_inherited: boolean; auto_classes: string[]; policy_ids: number[]; children: ServerNode[] };

let seq = 0;
const newKey = () => `n${++seq}`;
const fromServer = (list: ServerNode[]): Node[] => list.map((n) => ({
  key: newKey(), name: n.name, replace_inherited: n.replace_inherited, auto_classes: n.auto_classes ?? [], policy_ids: n.policy_ids ?? [], children: fromServer(n.children ?? []),
}));
const toServer = (list: Node[]): ServerNode[] => list.map((n) => ({
  name: n.name.trim(), replace_inherited: n.replace_inherited, auto_classes: n.auto_classes, policy_ids: n.policy_ids, children: toServer(n.children),
}));
const blank = (name = ""): Node => ({ key: newKey(), name, replace_inherited: false, auto_classes: [], policy_ids: [], children: [] });

/** The example structure: Workstations (Remote, Local) and Servers (Windows, Linux), placing new devices by class. */
const example = (): Node[] => [
  { ...blank("Workstations"), auto_classes: ["windows_workstation", "macos"], children: [blank("Remote"), blank("Local")] },
  { ...blank("Servers"), children: [{ ...blank("Windows"), auto_classes: ["windows_server"] }, { ...blank("Linux"), auto_classes: ["linux"] }] },
];

/** Applies fn to the list that holds the node with this key (and its index there). */
function withParentList(list: Node[], key: string, fn: (list: Node[], i: number) => Node[]): Node[] {
  const i = list.findIndex((n) => n.key === key);
  if (i >= 0) return fn(list, i);
  return list.map((n) => ({ ...n, children: withParentList(n.children, key, fn) }));
}
const update = (list: Node[], key: string, patch: Partial<Node>) => withParentList(list, key, (l, i) => l.map((n, j) => (j === i ? { ...n, ...patch } : n)));
const count = (list: Node[]): number => list.reduce((n, x) => n + 1 + count(x.children), 0);

export function FolderTemplateTab() {
  const qc = useQueryClient();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const { single } = useMode(); // one company: the template is the company's own starting structure
  const key = ["rmm-folder-template"];
  const { data, error, isLoading } = useQuery({ queryKey: key, queryFn: () => api.get<{ folders: ServerNode[] }>("/rmm/folder-template") });
  const [tree, setTree] = useState<Node[]>([]);
  const [saved, setSaved] = useState<string>("[]");
  const [editing, setEditing] = useState<string | null>(null);
  const [applying, setApplying] = useState(false);
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<unknown>(null);
  useEffect(() => {
    if (!data) return;
    const t = fromServer(data.folders);
    setTree(t);
    setSaved(JSON.stringify(toServer(t)));
  }, [data]);
  const dirty = !isJsonEqual(JSON.parse(saved), toServer(tree));
  useUnsavedGuard(dirty);

  const save = async () => {
    setBusy(true);
    setSaveError(null);
    try {
      const res = await api.put<{ folders: ServerNode[] }>("/rmm/folder-template", { folders: toServer(tree) });
      qc.setQueryData(key, res);
      toast(single ? "Default folders saved. Use Apply to add them to the company." : "Default folders saved. New clients get them; use Apply to give them to existing clients.");
      invalidate("rmm-folders");
    } catch (e) {
      setSaveError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };

  const find = (list: Node[], k: string): Node | undefined => {
    for (const n of list) {
      if (n.key === k) return n;
      const c = find(n.children, k);
      if (c) return c;
    }
    return undefined;
  };
  const editingNode = editing ? find(tree, editing) : undefined;

  const row = (n: Node, depth: number, i: number, siblings: number): ReactNode => (
    <li key={n.key}>
      <div className="flex items-center gap-1.5 py-1" style={{ paddingLeft: depth * 22 }}>
        <FolderIcon className="size-4 shrink-0 text-ink-400" />
        <Input aria-label="Folder name" value={n.name} maxLength={100} placeholder="Folder name" className="h-8 max-w-56"
          onChange={(e) => setTree((t) => update(t, n.key, { name: e.target.value }))} />
        <span className="hidden min-w-0 flex-1 flex-wrap items-center gap-1 md:flex">
          {n.auto_classes.map((c) => <Tooltip key={c} content={`New ${classPlural(c)} enroll into this folder`}><span><Badge tone="blue">{classPlural(c)}</Badge></span></Tooltip>)}
          {n.policy_ids.length > 0 && <Badge><Layers className="size-3" />{plural(n.policy_ids.length, "policy", "policies")}</Badge>}
          {n.replace_inherited && <Badge>Replaces inherited</Badge>}
        </span>
        <span className="ml-auto flex shrink-0 items-center">
          <IconButton size="sm" label="Settings" icon={Settings2} onClick={() => setEditing(n.key)} />
          <IconButton size="sm" label="Add subfolder" icon={FolderPlus} disabled={depth >= 7}
            onClick={() => setTree((t) => update(t, n.key, { children: [...n.children, blank()] }))} />
          <IconButton size="sm" label="Move up" icon={ArrowUp} disabled={i === 0}
            onClick={() => setTree((t) => withParentList(t, n.key, (l, j) => { const c = [...l]; [c[j - 1], c[j]] = [c[j], c[j - 1]]; return c; }))} />
          <IconButton size="sm" label="Move down" icon={ArrowDown} disabled={i === siblings - 1}
            onClick={() => setTree((t) => withParentList(t, n.key, (l, j) => { const c = [...l]; [c[j + 1], c[j]] = [c[j], c[j + 1]]; return c; }))} />
          <IconButton size="sm" label="Remove" icon={X} onClick={() => setTree((t) => withParentList(t, n.key, (l, j) => l.filter((_, k) => k !== j)))} />
        </span>
      </div>
      {n.children.length > 0 && <ul>{n.children.map((c, j) => row(c, depth + 1, j, n.children.length))}</ul>}
    </li>
  );

  return (
    <div className="space-y-4">
      <Card
        title="Default device folders"
        help={<>
          {single ? "The folder structure the company's devices are sorted into." : "Every new client starts with these folders under its root."}{" "}
          A folder can hold policies (the first listed wins) and take new devices of chosen classes; a device enrolls into the deepest folder that takes its class.
        </>}
        actions={<Button icon={Sparkles} onClick={() => setApplying(true)} disabled={dirty}>{single ? "Apply to the company…" : "Apply to existing clients…"}</Button>}
      >
        {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
          <>
            {tree.length === 0 ? (
              <div className="rounded-md border border-dashed border-ink-200 px-4 py-5 text-center text-[13px] text-ink-500">
                {single ? "No default folders." : "New clients start with no folders."}
                <div className="mt-3 flex flex-wrap justify-center gap-2">
                  <Button icon={Sparkles} onClick={() => setTree(example())}>Start from Workstations and Servers</Button>
                  <Button icon={Plus} onClick={() => setTree([blank()])}>Add a folder</Button>
                </div>
              </div>
            ) : (
              <>
                <ul className="rounded-md border border-ink-200 px-2 py-1">{tree.map((n, i) => row(n, 0, i, tree.length))}</ul>
                <Button className="mt-2" size="sm" icon={Plus} onClick={() => setTree((t) => [...t, blank()])}>Add a top-level folder</Button>
              </>
            )}
            <ErrorNote error={saveError} className="mt-3" />
            <div className="mt-4 flex items-center justify-end gap-2 border-t border-ink-100 pt-3.5">
              <span className="mr-auto text-[12.5px] text-ink-500">{plural(count(tree), "folder")}</span>
              {dirty && <Button onClick={() => { setTree(fromServer(JSON.parse(saved))); setSaveError(null); }}>Discard</Button>}
              <Button variant="primary" loading={busy} disabled={!dirty} onClick={() => void save()}>Save</Button>
            </div>
          </>
        )}
      </Card>

      <Modal open={!!editingNode} onClose={() => setEditing(null)} title={editingNode?.name || "Folder"} description={single ? "Settings the company's copy of this folder starts with." : "Settings each new client's copy of this folder starts with."}
        footer={<Button variant="primary" onClick={() => setEditing(null)}>Done</Button>}>
        {editingNode && (
          <div className="space-y-5">
            <section>
              <h3 className="text-[13px] font-semibold text-ink-900">Policies</h3>
              <p className="mb-2 text-[12.5px] text-ink-500">The first policy wins over those below it.</p>
              <PolicyListEditor value={editingNode.policy_ids} onChange={(ids) => setTree((t) => update(t, editingNode.key, { policy_ids: ids }))} />
            </section>
            <section className="space-y-1">
              <Switch checked={editingNode.replace_inherited} onChange={(v) => setTree((t) => update(t, editingNode.key, { replace_inherited: v }))} label="Replace inherited policies" />
              <p className="pl-11 text-[12.5px] text-ink-500">{REPLACE_HINT}</p>
            </section>
            <section>
              <h3 className="mb-2 text-[13px] font-semibold text-ink-900">New devices</h3>
              <AutoClassPicker value={editingNode.auto_classes} onChange={(v) => setTree((t) => update(t, editingNode.key, { auto_classes: v }))} />
            </section>
          </div>
        )}
      </Modal>
      <ApplyDialog open={applying} onClose={() => setApplying(false)} single={single} />
    </div>
  );
}

function ApplyDialog({ open, onClose, single }: { open: boolean; onClose: () => void; single: boolean }) {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [place, setPlace] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setPlace(true); setError(null); } }, [open]);
  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const res = await api.post<{ clients: number; folders_created: number; devices_placed: number }>("/rmm/folder-template/apply", { place_devices: place });
      toast(`${single ? "" : `${plural(res.clients, "client")}: `}${plural(res.folders_created, "folder")} created${place ? `, ${plural(res.devices_placed, "device")} placed` : ""}`);
      invalidate("rmm-", "list");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} size="sm" title={single ? "Apply to the company" : "Apply to existing clients"}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>Apply</Button></>}>
      <div className="space-y-3 text-[13px] text-ink-700">
        <p>{single ? "The company gets" : "Every active client gets"} the default folders it does not have yet (matched by name), with their policies and settings. Folders {single ? "it" : "a client"} already has are left as they are.</p>
        <Checkbox checked={place} onChange={setPlace} label={single ? "Also move devices that sit in the root into the folder their class belongs in" : "Also move devices that sit in a client's root into the folder their class belongs in"} />
        <p className="text-[12.5px] text-ink-500">Moved devices get the policies of their new folder. Devices already in a folder are not moved.</p>
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}
