import { useEffect, useMemo, useState } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, cx, ErrorNote, Loading, Modal } from "@/components/ui";
import { bundleSummary, DEVICE_CLASS_LABEL, useConfigurationList, type Configuration, type PolicyConfiguration } from "@/lib/configurations";
import { TypeChips } from "../../configurations/parts";
import { uuid } from "@/lib/library";
import { useScope } from "@/lib/scope";
import { IdListView, ListInheritanceNote, PanelHeader, useIdList, WindowsOnlyNote } from "../frame";
import { clone } from "../inherit";

const scopeText = (c: Configuration) => (c.all_clients ? "All clients" : c.clients.map((x) => x.name).join(", ") || "No clients");

function PickDialog({ open, onClose, initial, isNew, asOverride, parentName, others, onSave }: {
  open: boolean; onClose: () => void; initial: PolicyConfiguration | null; isNew: boolean; asOverride: boolean; parentName: string;
  /** Configurations already in the list, which cannot be added twice. */ others: PolicyConfiguration[]; onSave: (c: PolicyConfiguration) => void;
}) {
  const scope = useScope();
  const all = useConfigurationList(open);
  const [chosenId, setChosenId] = useState(0);
  const [q, setQ] = useState("");
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (!open) return;
    setChosenId(initial?.configuration_id ?? 0);
    setQ("");
    setError(null);
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  const taken = useMemo(() => new Set(others.filter((o) => o.id !== initial?.id).map((o) => o.configuration_id)), [others, initial]);
  const items = all.data?.items ?? [];
  const needle = q.trim().toLowerCase();
  const shown = items.filter((c) => !needle || `${c.name} ${c.description ?? ""} ${bundleSummary(c.parts)}`.toLowerCase().includes(needle));
  const chosen = items.find((c) => c.id === chosenId);

  const submit = () => {
    if (!chosenId) return setError("Choose a configuration.");
    if (taken.has(chosenId)) return setError("This policy already applies that configuration.");
    onSave({ ...(initial ?? { id: uuid() }), configuration_id: chosenId });
    onClose();
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      size="lg"
      title={isNew ? "Apply a configuration" : asOverride ? "Override the configuration" : "Change the configuration"}
      description={asOverride ? `Saving creates this policy's own version. ${parentName} is not changed.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit}>{isNew ? "Add configuration" : asOverride ? "Override" : "Apply"}</Button>
        </>
      }
    >
      <div className="space-y-3">
        <SearchInput value={q} onChange={setQ} placeholder="Search configurations…" className="w-full" />
        {all.error ? <ErrorNote error={all.error} /> : all.isLoading ? <Loading /> : items.length === 0 ? (
          <p className="py-8 text-center text-[13px] text-ink-500">
            There are no configurations yet. <Link to={scope.to("/configurations/new")} className="font-medium text-brand-700 hover:underline">Create one</Link> first.
          </p>
        ) : (
          <div className="max-h-[46vh] overflow-y-auto rounded-lg border border-ink-200">
            {shown.length === 0 ? <p className="px-3 py-6 text-center text-[13px] text-ink-500">No configurations match.</p> : (
              <ul className="divide-y divide-ink-100">
                {shown.map((c) => {
                  const on = c.id === chosenId;
                  const used = taken.has(c.id);
                  return (
                    <li key={c.id}>
                      <button
                        type="button"
                        disabled={used}
                        aria-pressed={on}
                        onClick={() => { setChosenId(c.id); setError(null); }}
                        className={cx("flex w-full items-start gap-3 px-3 py-2 text-left", used ? "cursor-not-allowed opacity-50" : "hover:bg-ink-50", on && "bg-brand-50 hover:bg-brand-50")}
                      >
                        <span className={cx("mt-1 flex size-4 shrink-0 items-center justify-center rounded-full border", on ? "border-brand-600" : "border-ink-300")}>
                          {on && <span className="size-2 rounded-full bg-brand-600" />}
                        </span>
                        <span className="min-w-0 flex-1">
                          <span className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <span className="text-sm font-medium text-ink-900">{c.name}</span>
                            {used && <span className="text-[12px] text-ink-500">Already in this policy</span>}
                          </span>
                          <span className="mt-0.5 flex min-w-0 items-center gap-2">
                            <TypeChips parts={c.parts} className="shrink-0" />
                            <span className="truncate text-[12.5px] text-ink-500">{bundleSummary(c.parts)}</span>
                          </span>
                        </span>
                        <span className={cx("max-w-48 shrink-0 truncate text-right text-[12.5px]", c.all_clients ? "text-ink-500" : "text-amber-800")}>{scopeText(c)}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        )}
        {chosen && !chosen.all_clients && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
            Only devices of {scopeText(chosen)} get it. Devices of other clients under this policy do not.
          </p>
        )}
        {error && <ErrorNote error={new Error(error)} />}
      </div>
    </Modal>
  );
}

export default function ConfigurationsSection() {
  const scope = useScope();
  const list = useIdList<PolicyConfiguration>(["configurations"]);
  const all = useConfigurationList();
  const byId = useMemo(() => new Map((all.data?.items ?? []).map((c) => [c.id, c])), [all.data]);
  const [editing, setEditing] = useState<{ item: PolicyConfiguration | null; isNew: boolean; asOverride: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const start = (item: PolicyConfiguration | null, isNew: boolean, asOverride: boolean) => {
    setEditing({ item, isNew, asOverride });
    setOpen(true);
  };
  return (
    <>
      <PanelHeader
        title="Configurations"
        description="Named bundles of Windows settings, such as Wi-Fi networks and Chrome and Edge settings. Devices apply them, keep them applied, and undo them when they leave this list. Where two set the same thing, the stronger policy wins; in this policy, its own configurations beat inherited ones, then the first in the list wins."
      >
        <Link to={scope.to("/configurations")} className="text-[13px] font-medium text-brand-700 hover:underline">Open configurations</Link>
      </PanelHeader>
      <WindowsOnlyNote what="Applying configurations" />
      {list.hasParent && <ListInheritanceNote parentName={list.parentName} noun="configurations" />}
      <IdListView<PolicyConfiguration>
        list={list}
        noun="configuration"
        addLabel="Add configuration"
        onAdd={() => start(null, true, false)}
        onEdit={(entry, asOverride) => start(clone(entry.item), false, asOverride)}
        empty="This policy applies no configurations."
        render={(p) => {
          const c = byId.get(p.configuration_id);
          if (!c) {
            return {
              title: `Configuration #${p.configuration_id}`,
              meta: all.data ? <Badge tone="red">Not found</Badge> : undefined,
              summary: all.data ? "Deleted, or not available to you. Devices apply nothing for this entry." : undefined,
            };
          }
          return {
            title: c.name,
            meta: <>
              <TypeChips parts={c.parts} />
              {(c.devices?.failed ?? 0) > 0 && <Badge tone="red">{c.devices.failed} failed</Badge>}
            </>,
            summary: (
              <>
                <Link to={scope.to(`/configurations/${c.id}`)} className="text-ink-600 hover:text-brand-700">{bundleSummary(c.parts)}</Link>
                {c.device_class !== "all" && <> · {DEVICE_CLASS_LABEL[c.device_class]} only</>}
                {!c.all_clients && <span className="text-amber-800"> · only devices of {scopeText(c)} get it</span>}
              </>
            ),
          };
        }}
      />
      <PickDialog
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
