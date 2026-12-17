import { EyeOff } from "lucide-react";
import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, cx, ErrorNote, Loading, Modal } from "@/components/ui";
import { fmtBytes } from "@/lib/format";
import { scopeLabel, useLibraryFiles, uuid, type LibraryFile } from "@/lib/library";
import { useScope } from "@/lib/scope";
import { IdListView, ListInheritanceNote, PanelHeader, useIdList, WindowsOnlyNote } from "../frame";
import { clone } from "../inherit";
import type { PolicyFile } from "../types";

/** Devices of only some clients get a file: a policy applies to devices of every client, so the rest go without. */
function ScopeWarning({ file }: { file: LibraryFile }) {
  if (file.all_clients) return null;
  return (
    <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
      Only devices of {scopeLabel(file)} get this file. Devices of other clients under this policy do not.
    </p>
  );
}

function FileDialog({ open, onClose, initial, isNew, asOverride, parentName, others, onSave }: {
  open: boolean; onClose: () => void; initial: PolicyFile | null; isNew: boolean; asOverride: boolean; parentName: string;
  /** Files already in the list, which cannot be added twice. */ others: PolicyFile[]; onSave: (f: PolicyFile) => void;
}) {
  const library = useLibraryFiles(open);
  const [fileId, setFileId] = useState(0);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!open) return;
    setFileId(initial?.file_id ?? 0);
    setQ("");
    setError(null);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const taken = useMemo(() => new Set(others.filter((o) => o.id !== initial?.id).map((o) => o.file_id)), [others, initial]);
  const files = library.data?.items ?? [];
  const needle = q.trim().toLowerCase();
  const shown = files.filter((f) => !needle || `${f.name} ${f.file_name} ${f.description ?? ""}`.toLowerCase().includes(needle));
  const chosen = files.find((f) => f.id === fileId);

  const submit = () => {
    if (!fileId) return setError("Choose a file.");
    if (taken.has(fileId)) return setError("This policy already keeps that file.");
    onSave({ ...(initial ?? { id: uuid() }), file_id: fileId });
    onClose();
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={isNew ? "Keep a file on devices" : asOverride ? "Override the file" : "Change the file"}
      description={asOverride ? `Saving creates this policy's own version. ${parentName} is not changed.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit}>{isNew ? "Add file" : asOverride ? "Override" : "Apply"}</Button>
        </>
      }
    >
      <div className="space-y-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search the library…" className="w-full" />
        {library.error ? <ErrorNote error={library.error} /> : library.isLoading ? <Loading /> : files.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-ink-500">The library has no files yet. Upload one in the file library first.</p>
        ) : (
          <div className="max-h-[46vh] overflow-y-auto rounded-lg border border-ink-200">
            {shown.length === 0 ? <p className="px-3 py-6 text-center text-[13px] text-ink-500">No files match.</p> : (
              <ul className="divide-y divide-ink-100">
                {shown.map((f) => {
                  const on = f.id === fileId;
                  const used = taken.has(f.id);
                  return (
                    <li key={f.id}>
                      <button
                        type="button"
                        disabled={used}
                        aria-pressed={on}
                        onClick={() => { setFileId(f.id); setError(null); }}
                        className={cx("flex w-full items-start gap-3 px-3 py-2 text-left", used ? "cursor-not-allowed opacity-50" : "hover:bg-ink-50", on && "bg-brand-50 hover:bg-brand-50")}
                      >
                        <span className={cx("mt-1 flex size-4 shrink-0 items-center justify-center rounded-full border", on ? "border-brand-600" : "border-ink-300")}>
                          {on && <span className="size-2 rounded-full bg-brand-600" />}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <span className="text-sm font-medium text-ink-900">{f.name}</span>
                            {f.hidden && <Badge><EyeOff className="size-3" />Hidden</Badge>}
                            {used && <span className="text-[12px] text-ink-500">Already in this policy</span>}
                          </span>
                          <span className="block truncate text-[12.5px] text-ink-500">
                            <code className="font-mono">{f.file_name}</code>
                            {f.current_version && <> · v{f.current_version.version}, {fmtBytes(f.current_version.size)}</>}
                          </span>
                        </span>
                        <span className={cx("max-w-48 shrink-0 truncate text-right text-[12.5px]", f.all_clients ? "text-ink-500" : "text-amber-800")}>{scopeLabel(f, 2)}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
        {chosen && <ScopeWarning file={chosen} />}
        {error && <ErrorNote error={new Error(error)} />}
      </div>
    </Modal>
  );
}

export default function FilesSection() {
  const scope = useScope();
  const list = useIdList<PolicyFile>(["files"]);
  const library = useLibraryFiles();
  const byId = useMemo(() => new Map((library.data?.items ?? []).map((f) => [f.id, f])), [library.data]);
  const [editing, setEditing] = useState<{ item: PolicyFile | null; isNew: boolean; asOverride: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const start = (item: PolicyFile | null, isNew: boolean, asOverride: boolean) => {
    setEditing({ item, isNew, asOverride });
    setOpen(true);
  };
  return (
    <>
      <PanelHeader
        title="Files"
        description="Devices keep these files in the IT folder's Library and replace them when a new version becomes current."
      >
        <Link to={scope.to("/file-library")} className="text-[13px] font-medium text-brand-700 hover:underline">Open the file library</Link>
      </PanelHeader>
      <WindowsOnlyNote what="Keeping library files" />
      {list.hasParent && <ListInheritanceNote parentName={list.parentName} noun="files" />}
      <IdListView<PolicyFile>
        list={list}
        noun="file"
        addLabel="Add file"
        onAdd={() => start(null, true, false)}
        onEdit={(entry, asOverride) => start(clone(entry.item), false, asOverride)}
        empty="This policy keeps no library files on its devices."
        render={(p) => {
          const f = byId.get(p.file_id);
          if (!f) {
            return {
              title: `File #${p.file_id}`,
              meta: library.data ? <Badge tone="red">Not in the library</Badge> : undefined,
              summary: library.data ? "Deleted, or not available to you. Devices keep nothing for this entry." : undefined,
            };
          }
          return {
            title: f.name,
            meta: f.hidden ? <Badge><EyeOff className="size-3" />Hidden</Badge> : undefined,
            summary: (
              <>
                <Link to={scope.to(`/file-library/${f.id}`)} className="font-mono text-[12px] text-ink-600 hover:text-brand-700">{f.file_name}</Link>
                {f.current_version && <> · version {f.current_version.version}</>}
                {!f.all_clients && <span className="text-amber-800"> · only devices of {scopeLabel(f)} get it</span>}
              </>
            ),
          };
        }}
      />
      <FileDialog
        open={open}
        onClose={() => setOpen(false)}
        initial={editing?.item ?? null}
        isNew={editing?.isNew ?? false}
        asOverride={editing?.asOverride ?? false}
        parentName={list.parentName}
        others={list.entries.map((e) => e.item)}
        onSave={list.save}
      />
    </>
  );
}
