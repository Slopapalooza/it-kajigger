// Administration > Chocolatey packages: the package list technicians pick from when they install a package on a device or
// add one to a policy. Administrators add, edit, and remove packages, and decide about packages found on devices.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { EyeOff, PackageCheck, PackagePlus, Pencil, Plus, RotateCcw, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { SoftwareIcon, SoftwareName } from "@/components/SoftwareIcon";
import { Badge, Button, Card, Checkbox, cx, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, Switch, Textarea, useFeedback, type MenuItem } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { plural } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { ChocoPackageInput } from "@/pages/rmm/ChocoPackageInput";
import { AdminOnly, RowMenu } from "../shared";
import { ChocoBusinessCard } from "./ChocoBusiness";

type Entry = { id: number; package_id: string; name: string; category: string | null; installed_as: string[]; hidden: boolean };
type Known = { id: string; name: string; category: string | null; listed: boolean; devices: number; seen_as: string | null };

const devicesText = (n: number) => (n > 0 ? `On ${plural(n, "device")}` : "");

function EntryDialog({ open, onClose, entry, entries, prefill, onSaved }: {
  open: boolean;
  onClose: () => void;
  /** The entry being edited, or null to add one. */
  entry: Entry | null;
  entries: Entry[];
  prefill?: Known | null;
  onSaved: () => void;
}) {
  const { toast } = useFeedback();
  const [form, setForm] = useState({ package_id: "", name: "", category: "", installed_as: "" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (!open) return;
    setError(null);
    setForm(entry
      ? { package_id: entry.package_id, name: entry.name, category: entry.category ?? "", installed_as: entry.installed_as.join("\n") }
      : { package_id: prefill?.id ?? "", name: prefill?.name ?? "", category: "", installed_as: prefill?.seen_as && prefill.seen_as !== prefill.name ? prefill.seen_as : "" });
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const categories = useMemo(() => [...new Set(entries.map((e) => e.category).filter((c): c is string => !!c))].sort(), [entries]);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    const id = form.package_id.trim().toLowerCase();
    if (!/^[a-z0-9._-]{1,100}$/.test(id)) return setError(new Error("Enter the package ID as Chocolatey shows it, such as googlechrome."));
    if (!form.name.trim()) return setError(new Error("Enter the name technicians see."));
    const body = {
      package_id: id,
      name: form.name.trim(),
      category: form.category.trim(),
      installed_as: form.installed_as.split("\n").map((s) => s.trim()).filter(Boolean),
      hidden: false,
    };
    const same = entries.find((x) => x.package_id === id && x.id !== entry?.id);
    if (same && !same.hidden) return setError(new Error(`${id} is already in the list, as ${same.name}.`));
    setBusy(true);
    setError(null);
    try {
      // A package that was removed earlier comes back with what was entered now.
      const target = entry ?? same;
      if (target) await api.patch(`/rmm/choco/catalog/${target.id}`, body);
      else await api.post("/rmm/choco/catalog", body);
      toast(entry ? "Package saved" : `${body.name} added to the list`);
      onSaved();
      onClose();
    } catch (err) {
      setError(new Error(errorMessage(err)));
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title={entry ? `Edit ${entry.name}` : "Add a package"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" type="submit" form="choco-entry-form" loading={busy}>{entry ? "Save changes" : "Add to the list"}</Button>
        </>
      }
    >
      <form id="choco-entry-form" onSubmit={submit} className="space-y-3.5">
        <Field label="Package ID" required hint="Type a name or ID to search your list, your devices, and the Chocolatey community repository.">
          <ChocoPackageInput
            required
            autoFocus={!entry && !prefill}
            value={form.package_id}
            onChange={(package_id) => setForm((f) => ({ ...f, package_id }))}
            onPick={(p) => setForm((f) => ({ ...f, name: f.name.trim() ? f.name : p.name }))}
          />
        </Field>
        <div className="grid gap-3.5 sm:grid-cols-2">
          <Field label="Name" required hint="What technicians see in the list.">
            <Input value={form.name} maxLength={120} onChange={(e) => setForm((f) => ({ ...f, name: e.target.value }))} />
          </Field>
          <Field label="Category" hint="Optional.">
            <Input value={form.category} maxLength={60} list="choco-categories" autoFocus={!entry && !!prefill} onChange={(e) => setForm((f) => ({ ...f, category: e.target.value }))} />
            <datalist id="choco-categories">{categories.map((c) => <option key={c} value={c} />)}</datalist>
          </Field>
        </div>
        <Field
          label="Installed as"
          hint="Names Windows lists the program under in installed apps, one per line, when they differ from the name above, so devices that have it count toward it. End a name with * to match every name that starts with it, such as Java 8 Update*. Versions, architectures, and languages are ignored."
        >
          <Textarea rows={3} className="font-mono text-[13px]" value={form.installed_as} onChange={(e) => setForm((f) => ({ ...f, installed_as: e.target.value }))} />
        </Field>
        <ErrorNote error={error} />
      </form>
    </Modal>
  );
}

function LookupCard() {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const setting = useQuery({ queryKey: ["settings", "choco"], queryFn: () => api.get<{ lookup_installed?: boolean }>("/settings/choco") });
  const [busy, setBusy] = useState(false);
  const on = setting.data?.lookup_installed !== false;
  const toggle = async (next: boolean) => {
    setBusy(true);
    try {
      const saved = await api.put<{ lookup_installed?: boolean }>("/settings/choco", { ...(setting.data ?? {}), lookup_installed: next });
      qc.setQueryData(["settings", "choco"], saved);
      toast(next ? "Installed programs are looked up in the repository" : "Installed programs are no longer looked up");
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <Card title="Suggestions">
      <div className="space-y-1.5 text-[13px] leading-relaxed text-ink-600">
        {setting.error ? <ErrorNote error={setting.error} /> : (
          <Switch checked={on} disabled={busy || setting.isLoading} onChange={(v) => void toggle(v)} label="Look up other installed programs" />
        )}
        <p className="text-xs text-ink-500">
          Installed programs that match nothing in the list are looked up in the Chocolatey community repository so their packages can be suggested. Only program names are sent.
        </p>
      </div>
    </Card>
  );
}

export function ChocoPackagesTab() {
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const catalog = useQuery({ queryKey: ["choco-catalog"], queryFn: () => api.get<List<Entry>>("/rmm/choco/catalog", { limit: 1000 }) });
  const found = useQuery({ queryKey: ["choco-packages", 0], queryFn: ({ signal }) => api.get<{ items: Known[] }>("/rmm/choco/packages", {}, signal) });
  const [filter, setFilter] = useState("");
  const [editing, setEditing] = useState<{ entry: Entry | null; prefill?: Known | null } | null>(null);
  const [working, setWorking] = useState<string | null>(null);
  // Checked rows of the package list and of the removed packages. Checks stay while the filter changes.
  const [picked, setPicked] = useState<Set<number>>(() => new Set());
  const [pickedRemoved, setPickedRemoved] = useState<Set<number>>(() => new Set());
  const [showRemoved, setShowRemoved] = useState(false);

  const entries = catalog.data?.items ?? [];
  const byPackage = useMemo(() => new Map((found.data?.items ?? []).map((k) => [k.id, k])), [found.data]);
  const visible = useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return entries
      .filter((e) => !e.hidden)
      .filter((e) => !needle || [e.package_id, e.name, e.category ?? "", ...e.installed_as].some((s) => s.toLowerCase().includes(needle)))
      .sort((a, b) => (a.category ?? "￿").localeCompare(b.category ?? "￿") || a.name.localeCompare(b.name));
  }, [entries, filter]);
  const hidden = entries.filter((e) => e.hidden);
  const unlisted = (found.data?.items ?? []).filter((k) => !k.listed);
  const refresh = () => invalidate("choco-catalog", "choco-packages");

  // Only rows that are still where they were checked count (a row removed on its own drops out).
  const pickedIds = entries.filter((e) => !e.hidden && picked.has(e.id)).map((e) => e.id);
  const pickedOutOfView = pickedIds.filter((id) => !visible.some((e) => e.id === id)).length;
  const allShownPicked = visible.length > 0 && visible.every((e) => picked.has(e.id));
  const pickedRemovedIds = hidden.filter((e) => pickedRemoved.has(e.id)).map((e) => e.id);
  const toggle = (set: (f: (s: Set<number>) => Set<number>) => void, ids: number[], on: boolean) =>
    set((s) => {
      const next = new Set(s);
      for (const id of ids) {
        if (on) next.add(id);
        else next.delete(id);
      }
      return next;
    });
  const bulk = async (ids: number[], hide: boolean) => {
    setWorking(hide ? "bulk-remove" : "bulk-back");
    try {
      const res = await api.post<{ changed: number }>("/rmm/choco/catalog/bulk", { ids, hidden: hide });
      toast(hide ? `${plural(res.changed, "package")} removed from the list` : `${plural(res.changed, "package")} added back to the list`);
      (hide ? setPicked : setPickedRemoved)(new Set());
      refresh();
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setWorking(null);
    }
  };

  const run = async (key: string, fn: () => Promise<unknown>, done: string) => {
    setWorking(key);
    try {
      await fn();
      toast(done);
      refresh();
    } catch (err) {
      toast(errorMessage(err), "error");
    } finally {
      setWorking(null);
    }
  };
  const setHidden = (e: Entry, hide: boolean) =>
    run(`entry:${e.id}`, () => api.patch(`/rmm/choco/catalog/${e.id}`, { hidden: hide }), hide ? `${e.name} removed from the list` : `${e.name} is back in the list`);
  const forget = async (e: Entry) => {
    if (!(await confirm({
      title: `Delete ${e.name}?`,
      message: "IT-Kajigger forgets the package. If it is found on devices, it is suggested again; to keep it out, leave it removed instead.",
      confirmLabel: "Delete", danger: true,
    }))) return;
    await run(`entry:${e.id}`, () => api.del(`/rmm/choco/catalog/${e.id}`), `${e.name} deleted`);
  };
  const dontSuggest = (k: Known) =>
    run(`found:${k.id}`, () => api.post("/rmm/choco/catalog", { package_id: k.id, name: k.name, hidden: true }), `${k.name} is no longer suggested`);

  if (catalog.error) return <ErrorNote error={catalog.error} />;
  if (catalog.isLoading) return <Loading />;

  return (
    <div className="grid items-start gap-4 lg:grid-cols-[minmax(0,1fr)_320px]">
      <div className="min-w-0 space-y-4">
        <Card
          title={`Package list (${visible.length === entries.length - hidden.length ? entries.length - hidden.length : `${visible.length} of ${entries.length - hidden.length}`})`}
          pad={false}
          actions={
            // Selection controls take the place of Add package, so checking a row never moves the rows.
            <>
              {pickedIds.length > 0 && (
                <span className="mr-1 text-[13px] whitespace-nowrap text-ink-700" title={pickedOutOfView > 0 ? `${pickedOutOfView} of them not shown by the filter` : undefined}>
                  {pickedIds.length} selected{pickedOutOfView > 0 ? ` (${pickedOutOfView} filtered out)` : ""}
                </span>
              )}
              <Input className="h-8 w-48" placeholder="Filter" value={filter} onChange={(e) => setFilter(e.target.value)} aria-label="Filter the package list" />
              {pickedIds.length > 0 ? (
                <>
                  <Button size="sm" variant="ghost" onClick={() => setPicked(new Set())}>Clear</Button>
                  <Button size="sm" variant="primary" icon={EyeOff} loading={working === "bulk-remove"} onClick={() => void bulk(pickedIds, true)}>Remove from the list</Button>
                </>
              ) : (
                <Button size="sm" variant="primary" icon={Plus} onClick={() => setEditing({ entry: null })}>Add package</Button>
              )}
            </>
          }
        >
          {visible.length === 0 ? (
            <p className="px-4 py-6 text-center text-[13px] text-ink-500">{filter ? "No package in the list matches." : "The list is empty. Add the packages your technicians install most."}</p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full border-collapse text-left text-[13.5px]">
                <thead>
                  <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider whitespace-nowrap text-ink-500 uppercase">
                    <th className="w-9 py-2 pl-4">
                      <Checkbox
                        checked={allShownPicked}
                        onChange={(on) => toggle(setPicked, visible.map((e) => e.id), on)}
                        label={<span className="sr-only">{filter ? "Select all packages shown" : "Select all packages"}</span>}
                      />
                    </th>
                    <th className="px-3 py-2">Package</th><th className="px-3 py-2 max-sm:hidden">Category</th><th className="px-3 py-2 max-sm:hidden"><span className="inline-flex items-center gap-1">Installed as<HelpTip>The names Windows lists the program under in installed apps, when they differ from the package name. Devices with any of them count toward the package.</HelpTip></span></th>
                    <th className="px-3 py-2">Devices</th><th className="w-12 px-3 py-2" />
                  </tr>
                </thead>
                <tbody>
                  {visible.map((e) => {
                    const menu: MenuItem[] = [
                      { label: "Edit", icon: Pencil, onSelect: () => setEditing({ entry: e }) },
                      { label: "Remove from the list", icon: EyeOff, onSelect: () => void setHidden(e, true) },
                    ];
                    const k = byPackage.get(e.package_id);
                    return (
                      <tr key={e.id} className={cx("cursor-pointer border-b border-ink-100 last:border-0 hover:bg-ink-50", picked.has(e.id) && "bg-ink-50")} onClick={(ev) => { if (!(ev.target as HTMLElement).closest("a,button")) setEditing({ entry: e }); }}>
                        <td className="py-2 pl-4" onClick={(ev) => ev.stopPropagation()}>
                          <Checkbox checked={picked.has(e.id)} onChange={(on) => toggle(setPicked, [e.id], on)} label={<span className="sr-only">Select {e.name}</span>} />
                        </td>
                        <td className="px-3 py-2">
                          <SoftwareName name={e.name} packageId={e.package_id}>
                            <span className="min-w-0">
                              <span className="block font-medium text-ink-900">{e.name}</span>
                              <span className="block font-mono text-[12px] text-ink-500">{e.package_id}</span>
                            </span>
                          </SoftwareName>
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap text-ink-600 max-sm:hidden">{e.category ?? <span className="text-ink-300">None</span>}</td>
                        <td className="px-3 py-2 max-sm:hidden">
                          <div className="flex flex-wrap gap-1">{e.installed_as.map((s) => <Badge key={s} className="font-mono font-normal">{s}</Badge>)}</div>
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap text-ink-600" title={k?.seen_as ? `Installed as ${k.seen_as}` : undefined}>{k && k.devices > 0 ? plural(k.devices, "device") : <span className="text-ink-300">None</span>}</td>
                        <td className="px-3 py-2 text-right"><RowMenu label={`Actions for ${e.name}`} items={menu} loading={working === `entry:${e.id}`} /></td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </Card>

        {found.error ? <ErrorNote error={found.error} /> : unlisted.length > 0 && (
          <Card title={`Found on your devices, not in the list (${unlisted.length})`} pad={false}
            help="These are suggested to technicians too. Add one to give it a name and category, or stop suggesting it.">
            <ul className="divide-y divide-ink-100">
              {unlisted.map((k) => (
                <li key={k.id} className="flex flex-wrap items-center gap-3 px-4 py-2">
                  <SoftwareIcon name={k.name} packageId={k.id} />
                  <div className="min-w-0 flex-1">
                    <div className="font-medium text-ink-900">{k.name}</div>
                    <div className="truncate text-[12px] text-ink-500">
                      <span className="font-mono">{k.id}</span>
                      {k.seen_as && k.seen_as !== k.name && <> · installed as {k.seen_as}</>}
                    </div>
                  </div>
                  <span className="text-[12.5px] whitespace-nowrap text-ink-500">{devicesText(k.devices)}</span>
                  <Button size="sm" icon={PackagePlus} onClick={() => setEditing({ entry: null, prefill: k })}>Add to the list</Button>
                  <Button size="sm" variant="ghost" icon={EyeOff} loading={working === `found:${k.id}`} onClick={() => void dontSuggest(k)}>Don't suggest</Button>
                </li>
              ))}
            </ul>
          </Card>
        )}

        {hidden.length > 0 && (
          <Card title={`Removed from the list (${hidden.length})`} pad={false} help="Not suggested, even when found on devices. Technicians can still type the package ID."
            actions={<Button size="sm" variant="ghost" onClick={() => setShowRemoved(!showRemoved)}>{showRemoved ? "Hide" : "Show"}</Button>}>
            {showRemoved && <>
            <div className="flex min-h-11 flex-wrap items-center gap-x-3 gap-y-2 border-b border-ink-100 bg-ink-50/60 px-4 py-1.5 text-[13px]">
              <Checkbox
                checked={hidden.length > 0 && pickedRemovedIds.length === hidden.length}
                onChange={(on) => toggle(setPickedRemoved, hidden.map((e) => e.id), on)}
                label={<span className="text-ink-700">{pickedRemovedIds.length > 0 ? `${plural(pickedRemovedIds.length, "package")} selected` : "Select all"}</span>}
              />
              <span className="flex-1" />
              {pickedRemovedIds.length > 0 && (
                <Button size="sm" icon={RotateCcw} loading={working === "bulk-back"} onClick={() => void bulk(pickedRemovedIds, false)}>Add back</Button>
              )}
            </div>
            <ul className="divide-y divide-ink-100">
              {hidden.map((e) => (
                <li key={e.id} className="flex flex-wrap items-center gap-3 px-4 py-2">
                  <Checkbox checked={pickedRemoved.has(e.id)} onChange={(on) => toggle(setPickedRemoved, [e.id], on)} label={<span className="sr-only">Select {e.name}</span>} />
                  <div className="min-w-0 flex-1">
                    <div className="text-ink-700">{e.name}</div>
                    <div className="font-mono text-[12px] text-ink-500">{e.package_id}</div>
                  </div>
                  <Button size="sm" icon={RotateCcw} loading={working === `entry:${e.id}`} onClick={() => void setHidden(e, false)}>Add back</Button>
                  <Button size="sm" variant="ghost" icon={Trash2} onClick={() => void forget(e)}>Delete</Button>
                </li>
              ))}
            </ul>
            </>}
          </Card>
        )}
      </div>
      <LookupCard />
      <EntryDialog open={!!editing} onClose={() => setEditing(null)} entry={editing?.entry ?? null} prefill={editing?.prefill} entries={entries} onSaved={refresh} />
    </div>
  );
}

/** Administration > Chocolatey packages. Technicians pick from this list when installing a package or adding one to a
 * policy, and can still type any package ID. */
export default function ChocoCatalog() {
  return (
    <AdminOnly>
      <PageHeader icon={PackageCheck} title="Chocolatey packages" subtitle="Offered to technicians when they install a package or add one to a policy." />
      <ChocoBusinessCard />
      <ChocoPackagesTab />
    </AdminOnly>
  );
}
