// Building blocks for policy sections: the editor context, the "inherited / overridden" frame for object
// sections, per-setting rows, and the item list used by the id-keyed lists.
import { CornerUpLeft, GitBranch, Pencil, PenLine, Plus, Trash2, Undo2 } from "lucide-react";
import { createContext, useContext, type ReactNode } from "react";
import { Badge, Button, cx, HelpTip, IconButton, Input, Select, Switch, Tooltip, useFeedback } from "@/components/ui";
import { ScheduleEditor, type Schedule, type ScheduleType } from "../ScheduleEditor";
import { isJsonEqual, NumberInput, Segmented, SettingRow, StringList, TimeInput, type SegOption } from "../shared";
import { clone, deletePath, getPath, isObj, listEntries, mergeConfig, removeById, setPath, upsertById, type ListEntry, type Obj } from "./inherit";

export type PolicyContext = {
  /** What this policy itself sets. */
  config: Obj;
  setConfig: (fn: (c: Obj) => Obj) => void;
  /** The merged settings of the parent chain, or null for a policy without a parent. */
  parentEffective: Obj | null;
  parentName: string;
  canWrite: boolean;
  deviceClass: string;
};

const Ctx = createContext<PolicyContext | null>(null);
export const PolicyProvider = Ctx.Provider;
export function usePolicy(): PolicyContext {
  const v = useContext(Ctx);
  if (!v) throw new Error("PolicyProvider is missing");
  return v;
}

// ---------------------------------------------------------------- object sections

type SectionContext = {
  /** Effective values of the section (inherited values with this policy's on top). */
  value: Obj;
  inherited: Obj | null;
  editable: boolean;
  overridden: boolean;
  parentName: string;
  set: (path: string[], v: unknown) => void;
  /** The policy (with its parents) sets nothing in this section. */
  empty: boolean;
};

const NOT_SET_SECTION = "This policy sets nothing here. Devices take these settings from the other policies of their folders, or the defaults shown.";
const NOT_SET_ROW = "This policy does not set it. Devices take it from the other policies of their folders, or the default shown. Changing it sets it here.";
const SectionCtx = createContext<SectionContext | null>(null);
function useSection(): SectionContext {
  const v = useContext(SectionCtx);
  if (!v) throw new Error("Setting used outside a Section");
  return v;
}

/** Read one effective value of the enclosing section, for conditional rendering. */
export function useSectionValue<T = unknown>(path: string): T | undefined {
  return getPath(useSection().value, path.split(".")) as T | undefined;
}

/** Title of the selected policy section. `help` explains a term the title cannot carry; `description` stays visible. */
export function PanelHeader({ title, help, description, children }: { title: string; help?: ReactNode; description?: ReactNode; children?: ReactNode }) {
  return (
    <div className="mb-4 flex flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h2 className="flex items-center gap-1.5 text-lg font-semibold text-ink-900">{title}{help && <HelpTip>{help}</HelpTip>}</h2>
        {description && <p className="mt-0.5 max-w-3xl text-[13px] text-ink-500">{description}</p>}
      </div>
      {children && <div className="flex items-center gap-2">{children}</div>}
    </div>
  );
}

/**
 * One top-level object of the policy config (for example `patching`). With a parent policy the section is either
 * inherited (read-only, with Override) or overridden (editable, with Revert to inherited). Without one it just edits.
 */
export function Section({ sectionKey, title, description, children }: { sectionKey: string; title: string; description?: ReactNode; children: ReactNode }) {
  const p = usePolicy();
  const { confirm } = useFeedback();
  const own = p.config[sectionKey];
  const hasParent = p.parentEffective !== null;
  const inherited = hasParent ? (isObj(p.parentEffective![sectionKey]) ? (p.parentEffective![sectionKey] as Obj) : {}) : null;
  const overridden = hasParent && sectionKey in p.config;
  const value = inherited ? (isObj(own) ? mergeConfig(inherited, own) : inherited) : isObj(own) ? own : {};
  const editable = p.canWrite && (!hasParent || overridden);

  const override = () => p.setConfig((c) => ({ ...c, [sectionKey]: clone(inherited ?? {}) }));
  const revert = async () => {
    if (!(await confirm({
      title: `Revert ${title.toLowerCase()} to inherited?`,
      message: `This policy's own ${title.toLowerCase()} settings are removed and it follows ${p.parentName} again. The change applies when you save.`,
      confirmLabel: "Revert to inherited",
    }))) return;
    p.setConfig((c) => deletePath(c, [sectionKey]));
  };
  const set = (path: string[], v: unknown) =>
    p.setConfig((c) => (v === undefined ? deletePath(c, [sectionKey, ...path]) : setPath(isObj(c[sectionKey]) ? c : { ...c, [sectionKey]: {} }, [sectionKey, ...path], v)));
  // Policies of a device's folders combine setting by setting, so one this policy leaves out comes from the others.
  const empty = Object.keys(value).length === 0;

  return (
    <section className="rounded-xl border border-ink-200 bg-white shadow-card">
      <header className="border-b border-ink-100 px-4 py-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 className="text-[15px] font-semibold text-ink-900">{title}</h3>
            {description && <p className="mt-0.5 max-w-3xl text-[12.5px] text-ink-500">{description}</p>}
          </div>
          {hasParent && (
            <div className="flex items-center gap-2">
              {overridden ? (
                <>
                  <span className="inline-flex items-center gap-1">
                    <Badge tone="brand" dot>Overridden</Badge>
                    <HelpTip>This policy sets its own values here, starting from {p.parentName}&apos;s. Settings marked Changed differ from {p.parentName}.</HelpTip>
                  </span>
                  {p.canWrite && <Button size="sm" icon={Undo2} onClick={revert}>Revert to inherited</Button>}
                </>
              ) : (
                <>
                  <span className="inline-flex items-center gap-1">
                    <Badge tone="gray"><GitBranch className="size-3" />Inherited from {p.parentName}</Badge>
                    <HelpTip>These settings come from {p.parentName} and change when it changes. Override to set them for this policy only.</HelpTip>
                  </span>
                  {p.canWrite && <Button size="sm" icon={PenLine} onClick={override}>Override</Button>}
                </>
              )}
            </div>
          )}
        </div>
      </header>
      <div className={cx("divide-y divide-ink-100 px-4 py-1", hasParent && !overridden && "bg-ink-50/40")}>
        {empty && <p className="py-2.5 text-[12.5px] text-ink-500">{NOT_SET_SECTION}</p>}
        <SectionCtx.Provider value={{ value, inherited, editable, overridden, parentName: p.parentName, set, empty }}>{children}</SectionCtx.Provider>
      </div>
    </section>
  );
}

function describeValue(v: unknown): string {
  if (v === undefined || v === null || v === "") return "not set";
  if (typeof v === "boolean") return v ? "on" : "off";
  if (Array.isArray(v)) return v.length ? v.join(", ") : "none";
  if (isObj(v)) return "different settings";
  return String(v);
}

/**
 * One setting inside a Section. `path` is relative to the section ("reboot.mode"). The render function gets the
 * effective value, a setter (undefined removes the key), and whether the control should be disabled.
 * In an overridden section, a setting that differs from the parent's value is marked and can be reset.
 * `fallback` is what the server uses when the policy does not set the value; it is shown in its place.
 * As with Field, `help` is a "?" tip that explains what the setting changes on the device, and `hint` a line that is
 * always visible, for warnings, consequences and facts needed while editing.
 * `keys` limits an object setting to some of its keys, for two settings that share one object: only those keys are
 * compared with the parent's and taken back from it.
 */
export function Setting<T = unknown>({ path, label, help, hint, stack, children, describe, fallback, keys }: {
  path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; stack?: boolean; describe?: (v: T) => string; fallback?: T;
  keys?: readonly string[];
  children: (value: T | undefined, set: (v: T | undefined) => void, disabled: boolean) => ReactNode;
}) {
  const s = useSection();
  const parts = path.split(".");
  const own = getPath(s.value, parts) as T | undefined;
  const value = own ?? fallback;
  const inheritedValue = s.inherited ? ((getPath(s.inherited, parts) as T | undefined) ?? fallback) : undefined;
  const pick = (v: unknown) => (keys && isObj(v) ? Object.fromEntries(keys.filter((k) => k in v).map((k) => [k, v[k]])) : v);
  const differs = s.overridden && !isJsonEqual(pick(value) ?? null, pick(inheritedValue) ?? null);
  const inheritedOnly = (): unknown => {
    if (!keys) return clone(inheritedValue);
    const out: Obj = isObj(value) ? { ...value } : {};
    for (const k of keys) {
      if (isObj(inheritedValue) && k in inheritedValue) out[k] = clone(inheritedValue[k]);
      else delete out[k];
    }
    return out;
  };
  const shown = inheritedValue === undefined || inheritedValue === null ? "not set" : describe ? describe(inheritedValue) : describeValue(inheritedValue);
  const marker = differs ? (
    <span className="inline-flex items-center gap-1">
      <Tooltip content={`Changed here. ${s.parentName} has: ${shown}`}>
        <span className="inline-flex items-center gap-1 rounded-full bg-brand-50 px-1.5 py-0.5 text-[11px] font-medium text-brand-700">
          <span className="size-1.5 rounded-full bg-brand-500" />Changed
        </span>
      </Tooltip>
      {s.editable && (
        <Tooltip content={`Use the value from ${s.parentName}`}>
          <button type="button" aria-label="Use the inherited value" className="rounded p-0.5 text-ink-400 hover:bg-ink-100 hover:text-ink-800" onClick={() => s.set(parts, inheritedOnly())}>
            <CornerUpLeft className="size-3.5" />
          </button>
        </Tooltip>
      )}
    </span>
  ) : own === undefined && !s.empty ? (
    <Tooltip content={NOT_SET_ROW}>
      <span className="rounded-full bg-ink-100 px-1.5 py-0.5 text-[11px] font-medium text-ink-500">Not set</span>
    </Tooltip>
  ) : null;
  return (
    <SettingRow label={label} tip={help} help={hint} marker={marker} stack={stack} alignStart>
      {children(value, (v) => s.set(parts, v), !s.editable)}
    </SettingRow>
  );
}

/** `yesNo` for a label that says what is done ("Scan the disks every night"), where On and Off would read two ways. */
export function BoolSetting({ path, label, help, hint, fallback, yesNo }: { path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; fallback?: boolean; yesNo?: boolean }) {
  const [yes, no] = yesNo ? ["Yes", "No"] : ["On", "Off"];
  return (
    <Setting<boolean> path={path} label={label} help={help} hint={hint} fallback={fallback} describe={yesNo ? (v) => (v ? "Yes" : "No") : undefined}>
      {(v, set, disabled) => <Switch checked={!!v} onChange={set} disabled={disabled} label={<span className="w-6 text-[13px] text-ink-600">{v ? yes : no}</span>} />}
    </Setting>
  );
}

export function ChoiceSetting<T extends string>({ path, label, help, hint, options, as = "segmented", fallback }: {
  path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; options: (SegOption<T> & { help?: string })[]; as?: "segmented" | "select"; fallback?: T;
}) {
  const describe = (v: T) => options.find((o) => o.value === v)?.label ?? String(v);
  // What the chosen option does goes under the label, where it reads as a sentence, next to any fixed hint.
  const current = options.find((o) => o.value === (useSectionValue<T>(path) ?? fallback));
  const shown = current?.help && hint ? <>{current.help} {hint}</> : current?.help ?? hint;
  return (
    <Setting<T> path={path} label={label} help={help} hint={shown} describe={describe} fallback={fallback}>
      {(v, set, disabled) => (
        <div className={as === "select" ? "w-full" : undefined}>
          {as === "select" ? (
            <Select className="w-full max-w-72" value={v ?? ""} disabled={disabled} onChange={(e) => set(e.target.value as T)}>
              {v === undefined && <option value="">Not set</option>}
              {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
            </Select>
          ) : (
            <Segmented value={v} onChange={set} options={options} disabled={disabled} />
          )}
        </div>
      )}
    </Setting>
  );
}

export function NumberSetting({ path, label, help, hint, min, max, suffix, fallback }: {
  path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; min?: number; max?: number; suffix?: string; fallback?: number;
}) {
  return (
    <Setting<number> path={path} label={label} help={help} hint={hint} describe={(v) => `${v}${suffix ? " " + suffix : ""}`} fallback={fallback}>
      {(v, set, disabled) => (
        <NumberInput
          value={v}
          min={min}
          max={max}
          suffix={suffix}
          disabled={disabled}
          keepWhenEmpty
          onChange={(n) => set(n === undefined ? undefined : Math.round(n))}
        />
      )}
    </Setting>
  );
}

export function TextSetting({ path, label, help, hint, placeholder, multiline, type = "text" }: {
  path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; placeholder?: string; multiline?: boolean; type?: string;
}) {
  return (
    <Setting<string> path={path} label={label} help={help} hint={hint} stack={multiline}>
      {(v, set, disabled) => multiline ? (
        <textarea
          rows={3}
          value={v ?? ""}
          disabled={disabled}
          placeholder={placeholder}
          onChange={(e) => set(e.target.value)}
          className="w-full rounded-md border border-ink-200 bg-white px-3 py-2 text-sm leading-relaxed text-ink-900 shadow-sm placeholder:text-ink-400 focus:border-brand-500 focus:ring-2 focus:ring-brand-500/20 focus:outline-none disabled:bg-ink-50 disabled:text-ink-600"
        />
      ) : (
        <Input type={type} className="md:max-w-sm" value={v ?? ""} disabled={disabled} placeholder={placeholder} onChange={(e) => set(e.target.value)} />
      )}
    </Setting>
  );
}

export function TimeSetting({ path, label, help, fallback }: { path: string; label: ReactNode; help?: ReactNode; fallback?: string }) {
  return (
    <Setting<string> path={path} label={label} help={help} fallback={fallback}>
      {(v, set, disabled) => <TimeInput value={v} disabled={disabled} onChange={(t) => set(t || undefined)} />}
    </Setting>
  );
}

export function ListSetting({ path, label, help, hint, placeholder, validate, emptyText }: {
  path: string; label: ReactNode; help?: ReactNode; hint?: ReactNode; placeholder?: string; validate?: (v: string) => string | null; emptyText?: string;
}) {
  return (
    <Setting<string[]> path={path} label={label} help={help} hint={hint} stack>
      {(v, set, disabled) => <StringList value={Array.isArray(v) ? v : []} onChange={set} disabled={disabled} placeholder={placeholder} validate={validate} emptyText={emptyText} />}
    </Setting>
  );
}

export function ScheduleSetting({ path, label, help, types, offlineNote }: { path: string; label: ReactNode; help?: ReactNode; types?: ScheduleType[]; offlineNote?: string }) {
  return (
    <Setting<Schedule> path={path} label={label} help={help} describe={() => "a different schedule"}>
      {(v, set, disabled) => <div className="w-full md:max-w-md"><ScheduleEditor value={v} onChange={set} disabled={disabled} types={types} offlineNote={offlineNote} /></div>}
    </Setting>
  );
}

/** Heading that groups related settings inside a Section. `help` is a "?" tip; `description` stays visible. */
export function SettingGroup({ title, help, description }: { title: string; help?: ReactNode; description?: ReactNode }) {
  return (
    <div className="pt-4 pb-2">
      <div className="flex items-center gap-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">{title}{help && <HelpTip>{help}</HelpTip>}</div>
      {description && <p className="mt-0.5 max-w-3xl text-[12.5px] text-ink-500">{description}</p>}
    </div>
  );
}

/** A notice shown at the top of sections that only Windows agents act on, when the policy is for another platform. */
export function WindowsOnlyNote({ what }: { what: string }) {
  const { deviceClass } = usePolicy();
  if (deviceClass.startsWith("windows")) return null;
  // An all-devices policy covers Windows devices too, so this is a fact rather than a warning.
  if (deviceClass === "all") return <p className="mb-3 text-[12.5px] text-ink-500">Only Windows devices act on these settings.</p>;
  return (
    <div className="mb-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
      {what} is carried out by the Windows agent. Devices on this policy's platform keep these settings but do not act on them.
    </div>
  );
}

// ---------------------------------------------------------------- id-keyed lists

export type IdItem = { id: string; disabled?: boolean };

/** State and actions for one id-keyed list of the policy (`path` is its place in the config). */
export function useIdList<T extends IdItem>(path: string[]) {
  const p = usePolicy();
  const hasParent = p.parentEffective !== null;
  const rawOwn = getPath(p.config, path);
  const own = Array.isArray(rawOwn) ? (rawOwn as T[]) : undefined;
  const rawParent = hasParent ? getPath(p.parentEffective, path) : undefined;
  const inherited = Array.isArray(rawParent) ? (rawParent as T[]) : undefined;
  const entries = listEntries<T>(inherited, own);

  const write = (next: T[]) =>
    p.setConfig((c) => {
      // A child with nothing of its own drops the key so the list is purely inherited again.
      if (hasParent && next.length === 0) {
        let out = deletePath(c, path);
        if (path.length > 1 && isObj(out[path[0]!]) && Object.keys(out[path[0]!] as Obj).length === 0) out = deletePath(out, [path[0]!]);
        return out;
      }
      return setPath(c, path, next);
    });

  return {
    entries,
    hasParent,
    canWrite: p.canWrite,
    parentName: p.parentName,
    /** Add a new item, or save an edit. Saving an inherited item's id makes it an override. */
    save: (item: T) => write(upsertById(own, item)),
    /** Delete an own item, or revert an override back to the inherited item. */
    remove: (id: string) => write(removeById(own, id)),
    /** Switch an item on or off. Switching an inherited item back to its inherited state removes the override. */
    setDisabled: (entry: ListEntry<T>, disabled: boolean) => {
      const { disabled: _was, ...rest } = entry.item;
      const next = (disabled ? { ...rest, disabled: true } : rest) as T;
      if (entry.inherited) {
        const { disabled: parentOff, ...parentRest } = entry.inherited;
        if (isJsonEqual(rest, parentRest) && !!parentOff === disabled) {
          write(removeById(own, entry.item.id));
          return;
        }
      }
      write(upsertById(own, next));
    },
  };
}

export type IdListApi<T extends IdItem> = ReturnType<typeof useIdList<T>>;

/** Renders an id-keyed list with origin badges and the actions that fit each item's origin. */
export function IdListView<T extends IdItem>({ list, noun, addLabel, onAdd, onEdit, render, empty }: {
  list: IdListApi<T>; noun: string; addLabel: string; onAdd: () => void;
  /** Open the editor. `asOverride` is true when the item is inherited and saving it will override it here. */
  onEdit: (entry: ListEntry<T>, asOverride: boolean) => void;
  render: (item: T) => { title: ReactNode; summary?: ReactNode; meta?: ReactNode };
  empty: ReactNode;
}) {
  const { confirm } = useFeedback();
  const { entries, hasParent, canWrite, parentName } = list;
  return (
    <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
      {entries.length === 0 ? (
        <div className="px-6 py-10 text-center">
          <p className="text-[13px] text-ink-500">{empty}</p>
          {canWrite && <Button className="mt-3" icon={Plus} onClick={onAdd}>{addLabel}</Button>}
        </div>
      ) : (
        <ul className="divide-y divide-ink-100">
          {entries.map((entry) => {
            const { item, origin } = entry;
            const view = render(item);
            const off = !!item.disabled;
            const offByParent = origin === "inherited" && off;
            return (
              <li key={item.id} className={cx("flex items-center gap-3 px-4 py-3", origin === "inherited" && hasParent && "bg-ink-50/40")}>
                <Tooltip content={off ? `Off: this ${noun} is not applied` : `On${canWrite ? ". Switch off to stop applying it" : ""}`}>
                  <span><Switch checked={!off} disabled={!canWrite} onChange={(on) => list.setDisabled(entry, !on)} /></span>
                </Tooltip>
                <div className={cx("min-w-0 flex-1", off && "opacity-60")}>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className={cx("text-sm font-medium text-ink-900", off && "line-through decoration-ink-400")}>{view.title}</span>
                    {hasParent && origin === "inherited" && <Badge tone="gray"><GitBranch className="size-3" />Inherited</Badge>}
                    {hasParent && origin === "overridden" && <Badge tone="brand" dot>Overridden</Badge>}
                    {hasParent && origin === "own" && <Badge tone="blue">This policy</Badge>}
                    {off && <Badge tone="yellow">{offByParent ? `Off in ${parentName}` : origin === "overridden" && !entry.inherited?.disabled ? "Switched off here" : "Off"}</Badge>}
                    {view.meta}
                  </div>
                  {view.summary && <p className="mt-0.5 text-[12.5px] text-ink-500">{view.summary}</p>}
                </div>
                {/* On phones the buttons show only their icons, so the item keeps the width. */}
                {canWrite && (
                  <div className="flex shrink-0 items-center gap-1">
                    {origin === "inherited" ? (
                      <Button size="sm" icon={PenLine} onClick={() => onEdit(entry, true)}><span className="max-sm:sr-only">Override</span></Button>
                    ) : (
                      <Button size="sm" icon={Pencil} onClick={() => onEdit(entry, false)}><span className="max-sm:sr-only">Edit</span></Button>
                    )}
                    {origin === "overridden" && (
                      <Tooltip content={`Remove this policy's version and follow ${parentName} again`}>
                        <Button size="sm" icon={Undo2} onClick={() => list.remove(item.id)}><span className="max-sm:sr-only">Revert</span></Button>
                      </Tooltip>
                    )}
                    {origin === "own" && (
                      <IconButton
                        size="sm"
                        label={`Delete ${noun}`}
                        icon={Trash2}
                        onClick={async () => {
                          if (await confirm({ title: `Delete this ${noun}?`, message: "It is removed from the policy when you save.", confirmLabel: "Delete", danger: true })) list.remove(item.id);
                        }}
                      />
                    )}
                  </div>
                )}
              </li>
            );
          })}
        </ul>
      )}
      {entries.length > 0 && canWrite && (
        <div className="border-t border-ink-100 bg-ink-50/50 px-4 py-2.5">
          <Button size="sm" icon={Plus} onClick={onAdd}>{addLabel}</Button>
        </div>
      )}
    </div>
  );
}

/** Explains how inherited items behave, above a list in a child policy. */
export function ListInheritanceNote({ parentName, noun }: { parentName: string; noun: string }) {
  return (
    <p className="mb-3 flex items-start gap-2 rounded-lg border border-ink-200 bg-white px-3 py-2 text-[12.5px] text-ink-600">
      <GitBranch className="mt-0.5 size-3.5 shrink-0 text-ink-400" />
      <span>
        Inherited {noun} come from <span className="font-medium text-ink-800">{parentName}</span> and change when it changes. Override one to change it here only, switch it off, or add your own.
      </span>
    </p>
  );
}
