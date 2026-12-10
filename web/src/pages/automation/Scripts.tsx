// Script library: grouped by category, with run, edit, duplicate, and archive.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { Archive, Copy, Pencil, Play, Plus, RotateCcw, SquareTerminal } from "lucide-react";
import { Fragment, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router";
import { JobDrawer, RunScriptDialog } from "@/components/jobs";
import { SearchInput } from "@/components/table";
import { Badge, Button, Checkbox, EmptyState, ErrorNote, IconButton, Loading, PageHeader, Select, Spinner, Tooltip, useDebounced, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import { useCan, useCanWrite, useInvalidate, useScope } from "@/lib/scope";
import { deviceLabel, DevicePickerDialog, type PickedDevice } from "./DevicePicker";
import { languageLabel, LANGUAGES, type ScriptDetail, type ScriptRow } from "./ScriptPicker";
import { RowMenu } from "./shared";

export default function Scripts() {
  const scope = useScope();
  const navigate = useNavigate();
  // The server checks automation.edit for library changes and devices.run for running a script.
  const writable = useCanWrite();
  const canWrite = useCan("automation.edit") && writable;
  const canRun = useCan("devices.run") && writable;
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [q, setQ] = useState("");
  const [language, setLanguage] = useState("");
  const [archived, setArchived] = useState(false);
  const dq = useDebounced(q);
  const query = { q: dq, language, archived: archived ? "1" : undefined };
  const { data, error, isLoading, isFetching } = useQuery({
    queryKey: ["list", "/rmm/scripts", query],
    queryFn: () => api.get<List<ScriptRow>>("/rmm/scripts", query),
    placeholderData: keepPreviousData,
  });

  // Run flow: pick devices, then the shared run dialog, then the job drawer for a single device.
  const [runScript, setRunScript] = useState<ScriptRow | null>(null);
  const [targets, setTargets] = useState<PickedDevice[] | null>(null);
  const [jobId, setJobId] = useState<number | null>(null);
  const [busyId, setBusyId] = useState<number | null>(null);

  const groups = useMemo(() => {
    const m = new Map<string, ScriptRow[]>();
    for (const s of data?.items ?? []) m.set(s.category, [...(m.get(s.category) ?? []), s]);
    return [...m.entries()];
  }, [data]);

  const refresh = () => invalidate("list", "scripts-picker");
  const archive = async (s: ScriptRow) => {
    if (!(await confirm({
      title: `Archive ${s.name}?`,
      message: "The script leaves the library and can no longer be picked. Policies and scheduled tasks that already use it stop running it until it is restored.",
      confirmLabel: "Archive", danger: true,
    }))) return;
    try {
      await api.del(`/rmm/scripts/${s.id}`);
      toast("Script archived");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const restore = async (s: ScriptRow) => {
    try {
      await api.post(`/rmm/scripts/${s.id}/restore`);
      toast("Script restored");
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const duplicate = async (s: ScriptRow) => {
    setBusyId(s.id);
    try {
      const full = await api.get<ScriptDetail>(`/rmm/scripts/${s.id}`);
      const copy = await api.post<{ id: number }>("/rmm/scripts", {
        name: `${full.name} (copy)`, description: full.description ?? "", category: full.category, language: full.language, os: full.os,
        content: full.content, default_run_as: full.default_run_as, timeout_seconds: full.timeout_seconds, variables: full.variables ?? [],
      });
      toast("Script duplicated");
      refresh();
      navigate(scope.to(`/scripts/${copy.id}`));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusyId(null);
    }
  };

  const total = data?.items.length ?? 0;
  const filtered = !!dq || !!language;
  const newButton = canWrite && <Link to={scope.to("/scripts/new")}><Button variant="primary" icon={Plus}>New script</Button></Link>;

  return (
    <>
      <PageHeader
        icon={SquareTerminal}
        title="Scripts"
        subtitle={<span>{isLoading ? "Loading…" : `${plural(total, archived ? "archived script" : "script")} in ${plural(groups.length, "category", "categories")}`}</span>}
        actions={newButton}
      />
      <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <SearchInput value={q} onChange={setQ} placeholder="Search names, descriptions, and code…" className="w-80" />
          <Select className="w-44" aria-label="Language" value={language} onChange={(e) => setLanguage(e.target.value)}>
            <option value="">All languages</option>
            {LANGUAGES.map((l) => <option key={l.value} value={l.value}>{l.label}</option>)}
          </Select>
          <span className="ml-1"><Checkbox checked={archived} onChange={setArchived} label="Show archived" /></span>
          {isFetching && !isLoading && <Spinner className="ml-auto size-4" />}
        </div>
        {error ? <div className="p-4"><ErrorNote error={error} /></div> : isLoading ? <Loading /> : total === 0 ? (
          <EmptyState icon={SquareTerminal} title={filtered ? "No scripts match" : archived ? "No archived scripts" : "No scripts yet"} action={!filtered && !archived ? newButton || undefined : undefined}>
            {filtered ? "Try a different search or language." : archived ? "Archived scripts appear here and can be restored." : "Write a script once, then run it on demand, on a schedule, or from a policy."}
          </EmptyState>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full border-collapse text-left text-[13.5px]">
              <thead>
                <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                  <th className="px-3 py-2">Script</th>
                  {/* On phones only the name, last run, and actions are shown, and beside the sidebar at 1024px the variables and update columns go, so the table fits without scrolling. */}
                  <th className="px-3 py-2 max-md:hidden">Language</th>
                  <th className="px-3 py-2 max-md:hidden">Runs as</th>
                  <th className="px-3 py-2 text-right max-xl:hidden">Variables</th>
                  <th className="px-3 py-2 text-right max-md:hidden">Runs (30 days)</th>
                  <th className="px-3 py-2">Last run</th>
                  <th className="hidden px-3 py-2 xl:table-cell">Updated</th>
                  <th className="w-20 px-3 py-2" />
                </tr>
              </thead>
              <tbody>
                {groups.map(([category, items]) => (
                  <Fragment key={category}>
                    <tr className="border-b border-ink-100 bg-ink-50/40">
                      <th colSpan={8} scope="colgroup" className="px-3 py-1.5 text-left text-[12px] font-semibold text-ink-700">
                        {category} <span className="ml-1 font-normal text-ink-400">{items.length}</span>
                      </th>
                    </tr>
                    {items.map((s) => {
                      const href = scope.to(`/scripts/${s.id}`);
                      const menu: MenuItem[] = s.archived_at
                        ? [{ label: "View", icon: Pencil, onSelect: () => navigate(href) }, ...(canWrite ? [{ label: "Restore", icon: RotateCcw, onSelect: () => void restore(s) }] : [])]
                        : [
                          ...(canRun ? [{ label: "Run…", icon: Play, onSelect: () => setRunScript(s) }] : []),
                          { label: canWrite ? "Edit" : "View", icon: Pencil, onSelect: () => navigate(href) },
                          ...(canWrite ? [
                            { label: "Duplicate", icon: Copy, onSelect: () => void duplicate(s) },
                            "separator" as const,
                            { label: "Archive", icon: Archive, danger: true, onSelect: () => void archive(s) },
                          ] : []),
                        ];
                      return (
                        <tr
                          key={s.id}
                          className="cursor-pointer border-b border-ink-100 last:border-0 hover:bg-ink-50"
                          onClick={(e) => {
                            if ((e.target as HTMLElement).closest("a,button,[role=menu]")) return;
                            navigate(href);
                          }}
                        >
                          <td className="max-w-md px-3 py-2.5">
                            <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                              <Link to={href} className="font-medium text-ink-900 hover:text-brand-700">{s.name}</Link>
                              {s.builtin && <Badge tone="blue">Built-in</Badge>}
                              {s.archived_at && <Badge>Archived</Badge>}
                            </div>
                            {s.description && <p className="mt-0.5 line-clamp-2 text-[12.5px] text-ink-500">{s.description}</p>}
                          </td>
                          <td className="px-3 py-2.5 whitespace-nowrap max-md:hidden">{languageLabel(s.language)}</td>
                          <td className="px-3 py-2.5 whitespace-nowrap max-md:hidden">{s.default_run_as === "user" ? "Signed-in user" : "System"}</td>
                          <td className="px-3 py-2.5 text-right tabular-nums max-xl:hidden">
                            {s.variables?.length ? (
                              <Tooltip content={s.variables.map((v) => v.label || v.name).join(", ")}><span>{s.variables.length}</span></Tooltip>
                            ) : <span className="text-ink-300">0</span>}
                          </td>
                          <td className="px-3 py-2.5 text-right tabular-nums max-md:hidden">{s.runs_30d || <span className="text-ink-300">0</span>}</td>
                          <td className="px-3 py-2.5 whitespace-nowrap text-ink-600">
                            {s.last_run_at ? <Tooltip content={fmtDateTime(s.last_run_at)}><span>{timeAgo(s.last_run_at)}</span></Tooltip> : <span className="text-ink-300">Never</span>}
                          </td>
                          <td className="hidden px-3 py-2.5 whitespace-nowrap text-ink-600 xl:table-cell">
                            <Tooltip content={fmtDateTime(s.updated_at)}><span>{timeAgo(s.updated_at)}</span></Tooltip>
                            {s.updated_by_name && <span className="text-ink-400"> by {s.updated_by_name}</span>}
                          </td>
                          <td className="px-3 py-2.5">
                            <div className="flex items-center justify-end gap-0.5">
                              {canRun && !s.archived_at && <IconButton size="sm" label="Run on devices" icon={Play} onClick={() => setRunScript(s)} />}
                              <RowMenu label={`Actions for ${s.name}`} items={menu} loading={busyId === s.id} />
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </Fragment>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <DevicePickerDialog
        open={!!runScript && !targets}
        multiple
        title={runScript ? `Run "${runScript.name}"` : undefined}
        confirmLabel="Next"
        onClose={() => setRunScript(null)}
        onPick={setTargets}
      />
      <RunScriptDialog
        open={!!runScript && !!targets}
        onClose={() => { setRunScript(null); setTargets(null); }}
        deviceIds={(targets ?? []).map((d) => d.id)}
        targetLabel={targets?.length === 1 ? deviceLabel(targets[0]!) : plural(targets?.length ?? 0, "device")}
        initialScriptId={runScript?.id}
        onStarted={(id) => { if (id) setJobId(id); refresh(); }}
      />
      <JobDrawer jobId={jobId} onClose={() => setJobId(null)} />
    </>
  );
}
