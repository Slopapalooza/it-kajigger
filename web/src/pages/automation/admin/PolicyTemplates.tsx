// Administration > Policy templates: the administrative templates (.admx and .adml files) whose Group Policy settings
// technicians pick from in configurations. Shapes: docs/api/rmm.md "Policy templates".
import { useQueryClient } from "@tanstack/react-query";
import { FileUp, LibraryBig, Trash2 } from "lucide-react";
import { useRef, useState } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, EmptyState, ErrorNote, Modal, PageHeader, Tooltip, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtBytes, fmtDateTime, plural, timeAgo } from "@/lib/format";
import type { PolicyImport, PolicyTemplate } from "@/lib/policyTemplates";
import { useScope } from "@/lib/scope";
import { AdminOnly, RowMenu } from "../shared";

const MAX_UPLOAD = 64 * 1024 * 1024;

function ProblemList({ items }: { items: { name: string; reason: string }[] }) {
  return (
    <ul className="max-h-72 divide-y divide-ink-100 overflow-y-auto rounded-lg border border-ink-200">
      {items.map((p, i) => (
        <li key={i} className="px-3 py-2 text-[13px]">
          <span className="font-medium break-all text-ink-900">{p.name}</span>
          <span className="block break-words text-ink-600">{p.reason}</span>
        </li>
      ))}
    </ul>
  );
}

function ImportDialog({ open, onClose, onImported }: { open: boolean; onClose: () => void; onImported: () => void }) {
  const inputRef = useRef<HTMLInputElement>(null);
  const [files, setFiles] = useState<File[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [result, setResult] = useState<PolicyImport | null>(null);
  const close = () => {
    if (busy) return;
    setFiles([]);
    setError(null);
    setResult(null);
    onClose();
  };
  const size = files.reduce((n, f) => n + f.size, 0);
  const submit = async () => {
    if (size > MAX_UPLOAD) return setError(new Error("These files are over the limit of 64 MB for one import."));
    const form = new FormData();
    for (const f of files) form.append("file", f);
    setBusy(true);
    setError(null);
    try {
      setResult(await api.upload<PolicyImport>("/rmm/policy-templates", form));
      onImported();
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={close} title="Import policy templates"
      footer={result
        ? <Button variant="primary" onClick={close}>Done</Button>
        : <><Button onClick={close} disabled={busy}>Cancel</Button><Button variant="primary" disabled={!files.length} loading={busy} onClick={() => void submit()}>Import</Button></>}>
      {result ? (
        <div className="space-y-3 text-sm text-ink-700">
          <p>Imported {plural(result.imported.length, "template")} with {plural(result.settings, "setting")}.</p>
          {result.refused.length > 0 && (
            <>
              <p>{plural(result.refused.length, "file")} could not be imported:</p>
              <ProblemList items={result.refused.map((r) => ({ name: r.file_name, reason: r.reason }))} />
            </>
          )}
        </div>
      ) : (
        <div className="space-y-3 text-sm text-ink-700">
          <p>
            Choose a .zip file of a PolicyDefinitions folder with its language folders, or an .admx file together with its .adml file. A template that is already
            here is replaced. Configurations take what a newer template changes the next time they are saved.
          </p>
          <input ref={inputRef} type="file" multiple accept=".zip,.admx,.adml" className="sr-only" tabIndex={-1} aria-hidden
            onChange={(e) => { setFiles([...(e.target.files ?? [])]); setError(null); e.target.value = ""; }} />
          <div className="flex flex-wrap items-center gap-3 rounded-lg border border-dashed border-ink-300 bg-ink-50/50 px-4 py-3">
            <Button icon={FileUp} disabled={busy} onClick={() => inputRef.current?.click()}>{files.length ? "Choose others" : "Choose files"}</Button>
            {files.length > 0 && (
              <span className="min-w-0 text-[13px] break-all">{files.length === 1 ? files[0]!.name : plural(files.length, "file")} <span className="text-ink-500">({fmtBytes(size)})</span></span>
            )}
          </div>
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

function Templates() {
  const scope = useScope();
  const qc = useQueryClient();
  const { confirm, toast } = useFeedback();
  const [importing, setImporting] = useState(false);
  const [problemsOf, setProblemsOf] = useState<PolicyTemplate | null>(null);
  const list = useList<PolicyTemplate>("/rmm/policy-templates");
  const refresh = () => {
    list.refetch();
    void qc.invalidateQueries({ queryKey: ["policy-settings"] });
    void qc.invalidateQueries({ queryKey: ["policy-setting"] });
  };
  const remove = async (t: PolicyTemplate) => {
    const ok = await confirm({
      title: `Remove ${t.file_name}?`, danger: true, confirmLabel: "Remove",
      message: t.used_by_count > 0
        ? `${plural(t.used_by_count, "configuration")} ${t.used_by_count === 1 ? "uses" : "use"} its settings. Devices keep them, but nobody can change them until the template is imported again.`
        : "Its settings can no longer be chosen in configurations.",
    });
    if (!ok) return;
    try {
      await api.del(`/rmm/policy-templates/${t.id}`);
      toast(`${t.file_name} removed`);
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const columns: Column<PolicyTemplate>[] = [
    {
      key: "file_name", header: "Template", sort: true,
      cell: (t) => (
        <div className="min-w-0">
          <span className="font-medium break-all text-ink-900">{t.file_name}</span>
          <p className="text-[12.5px] break-all text-ink-500">{t.namespace}</p>
          {t.problems.length > 0 && (
            <button type="button" className="text-[12.5px] text-amber-800 underline-offset-2 hover:underline" onClick={() => setProblemsOf(t)}>
              {plural(t.problems.length, "setting")} cannot be used
            </button>
          )}
        </div>
      ),
    },
    { key: "settings", header: "Settings", sort: true, className: "text-right tabular-nums", cell: (t) => t.settings || <span className="text-ink-300">0</span> },
    { key: "language", header: "Language", className: "max-lg:hidden", cell: (t) => t.language || <span className="text-ink-300">—</span> },
    { key: "used_by_count", header: "Configurations", className: "text-right tabular-nums max-md:hidden", help: "Configurations that use its settings.", cell: (t) => t.used_by_count || <span className="text-ink-300">0</span> },
    {
      key: "imported_at", header: "Imported", sort: true, className: "whitespace-nowrap max-md:hidden",
      cell: (t) => <Tooltip content={fmtDateTime(t.imported_at)}><span className="text-ink-600">{timeAgo(t.imported_at)}{t.imported_by_name && <span className="text-ink-400"> by {t.imported_by_name}</span>}</span></Tooltip>,
    },
    { key: "menu", header: "", className: "w-10 text-right", cell: (t) => <RowMenu label={`Actions for ${t.file_name}`} items={[{ label: "Remove", icon: Trash2, danger: true, onSelect: () => void remove(t) }]} /> },
  ];
  const button = <Button variant="primary" icon={FileUp} onClick={() => setImporting(true)}>Import templates</Button>;
  return (
    <>
      <PageHeader icon={LibraryBig} title="Policy templates" actions={button}
        subtitle={<span>The templates behind the Group Policy settings section of <Link to={scope.to("/configurations")} className="text-brand-700 hover:underline">configurations</Link>.</span>} />
      <DataTable columns={columns} list={list} searchPlaceholder="Search templates…"
        empty={
          <EmptyState icon={LibraryBig} title={list.q ? "No templates match" : "No templates yet"} action={list.q ? undefined : button}>
            {list.q ? "Try a different search."
              : "Every Windows PC has Microsoft's templates in C:\\Windows\\PolicyDefinitions. Upload a .zip file of that folder, or the templates a software vendor provides."}
          </EmptyState>
        } />
      <ImportDialog open={importing} onClose={() => setImporting(false)} onImported={refresh} />
      <Modal open={!!problemsOf} onClose={() => setProblemsOf(null)} title={`Settings of ${problemsOf?.file_name ?? ""} that cannot be used`}>
        <ProblemList items={(problemsOf?.problems ?? []).map((p) => ({ name: p.policy, reason: p.reason }))} />
      </Modal>
    </>
  );
}

export default function PolicyTemplates() {
  return <AdminOnly><Templates /></AdminOnly>;
}
