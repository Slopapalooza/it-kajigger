// The bundle editor: name and description on top, then a section per part type on the left (like the policy editor),
// each "Not configured" until a part is added, and "Where it applies" last. The sections come from CONFIG_TYPES and
// PART_DEFS, so a new part type shows up here without changes to this file.
import { MapPin, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { useEffect, useRef } from "react";
import { Button, Card, cx, IconButton, Select } from "@/components/ui";
import {
  CONFIG_GROUPS, CONFIG_TYPE_ORDER, CONFIG_TYPES, DEVICE_CLASS_LABEL, MAX_PARTS, type ConfigType, type Configuration, type CredentialsRefused,
} from "@/lib/configurations";
import { plural, timeAgo } from "@/lib/format";
import { useMode } from "@/lib/scope";
import { PanelHeader } from "../policy/frame";
import { bundleRoots, NameFields, newPart, PART_DEFS, WhereFields, type BundleReach, type ConfigForm, type FormProblems, type PartDraft, type SetForm } from "./forms";

export const WHERE = "where";
export type EditorSection = ConfigType | typeof WHERE;

/** The section to show: the one asked for if it exists, else the first one in the menu the bundle has, else the first. */
export function pickSection(asked: string | null, bundle: { parts: { type: ConfigType }[] }): EditorSection {
  if (asked === WHERE || CONFIG_TYPE_ORDER.includes(asked as ConfigType)) return asked as EditorSection;
  return CONFIG_TYPE_ORDER.find((t) => bundle.parts.some((p) => p.type === t)) ?? CONFIG_TYPE_ORDER[0]!;
}

/** The space the page leaves under its content, so a menu that ends there does not make the page scroll by itself. */
const PAGE_END = 20;
/** The menu keeps at least this much height where the window has less left. */
const MENU_MIN = 240;

/**
 * The section menu is longer than the window, so it scrolls by itself. It ends at the window's bottom when the page
 * opens, and grows as far as the section beside it goes once the page is scrolled; it never makes the page longer.
 * It opens scrolled to the current section, so that entry is never out of sight.
 */
function useSectionMenu(section: EditorSection) {
  const ref = useRef<HTMLElement>(null);
  useEffect(() => {
    const nav = ref.current;
    const page = nav?.closest("main");
    const grid = nav?.parentElement;
    const fields = nav?.nextElementSibling;
    if (!nav || !page || !grid || !fields) return;
    const fit = () => {
      const top = nav.getBoundingClientRect().top;
      const unscrolled = page.clientHeight - (grid.getBoundingClientRect().top - page.getBoundingClientRect().top + page.scrollTop) - PAGE_END;
      const room = page.getBoundingClientRect().bottom - top - PAGE_END;
      const beside = fields.getBoundingClientRect().bottom - top;
      nav.style.maxHeight = `${Math.floor(Math.max(MENU_MIN, unscrolled, Math.min(room, beside)))}px`;
    };
    fit();
    // Banners and warnings above the menu come and go, and move it.
    const watch = new ResizeObserver(fit);
    watch.observe(page);
    if (page.firstElementChild) watch.observe(page.firstElementChild);
    watch.observe(fields);
    page.addEventListener("scroll", fit, { passive: true });
    return () => { watch.disconnect(); page.removeEventListener("scroll", fit); };
  }, []);
  useEffect(() => {
    const nav = ref.current;
    const item = nav?.querySelector<HTMLElement>("[aria-current]");
    if (!nav || !item) return;
    const box = nav.getBoundingClientRect();
    const top = item.getBoundingClientRect().top - box.top + nav.scrollTop;
    // In a low window the end of the menu may still be below the window's edge.
    const seen = Math.min(nav.clientHeight, (nav.closest("main")?.getBoundingClientRect().bottom ?? box.bottom) - box.top);
    if (top < nav.scrollTop || top + item.offsetHeight > nav.scrollTop + seen) nav.scrollTop = top - Math.max(0, seen - item.offsetHeight) / 2;
  }, [section]);
  return ref;
}

/** "Wi-Fi network", "registry values": a part type's label inside a sentence. */
const NOUN: Partial<Record<ConfigType, string>> = {
  wifi: "Wi-Fi network", registry: "registry values", group_policy: "set of Group Policy settings", script: "check and fix script", vpn: "VPN connection", firewall_rules: "set of firewall rules",
  local_groups: "set of groups", mapped_drives: "set of drives", printers: "set of printers", certificates: "set of certificates",
};
const noun = (t: ConfigType) => NOUN[t] ?? CONFIG_TYPES[t].label;

const PART_NOUN: Partial<Record<ConfigType, string>> = {
  wifi: "network", registry: "set of values", group_policy: "set of settings", script: "script", vpn: "connection", firewall_rules: "set of rules", local_groups: "set of groups",
  mapped_drives: "set of drives", printers: "set of printers", certificates: "set of certificates",
};
const plurals = (one: string) => (one.startsWith("set of ") ? one.replace("set of ", "sets of ") : `${one}s`);
function statusOf(t: ConfigType, n: number): string {
  if (!n) return "Not configured";
  if (!CONFIG_TYPES[t].multiple) return "Configured";
  const one = PART_NOUN[t] ?? "part";
  return n === 1 ? `1 ${one}` : `${n} ${plurals(one)}`;
}

/**
 * The domain refused the stored join password: devices get it no more until the password is saved again (even
 * unchanged) or the domain or user name changes.
 */
export function refusedText(r: CredentialsRefused): string {
  return `The domain refused the join password on ${r.device?.name ?? "a device"}. ${FIX_REFUSAL}`;
}
const FIX_REFUSAL = "Fix the cause (password, user name, or a locked or disabled account), then save the password again to let devices retry.";

function RefusedNote({ part }: { part: PartDraft }) {
  // A password typed in, even the same one, clears it on save.
  if (!part.refused || part.draft?.password) return null;
  return (
    <div className="mb-3 flex items-start gap-2 rounded-lg border border-red-200 bg-red-50 px-3 py-2 text-[13px] text-red-900">
      <ShieldAlert className="mt-0.5 size-4 shrink-0" aria-hidden />
      <div>
        <p className="font-medium">{refusedText(part.refused)}</p>
        <p className="text-[12.5px] text-red-800">
          No other device tries it, so the account is not locked out. Changing the domain or user name also lets devices retry.
        </p>
        <p className="text-[12.5px] text-red-800">Reported {timeAgo(part.refused.at)}{part.refused.detail ? `: ${part.refused.detail}` : ""}</p>
      </div>
    </div>
  );
}

function PartCard({ part, title, canEdit, problems, bundle, onChange, onRemove }: {
  part: PartDraft; title: string; canEdit: boolean; problems: Record<string, string>; bundle: BundleReach; onChange: (p: PartDraft) => void; onRemove: () => void;
}) {
  const def = PART_DEFS[part.type];
  const Icon = CONFIG_TYPES[part.type].icon;
  // A section that holds one part has its title above already; it only needs the remove button.
  if (!CONFIG_TYPES[part.type].multiple) {
    return (
      <Card>
        {canEdit && (
          <div className="-mt-1 mb-2 flex justify-end">
            <Button size="sm" variant="ghost" icon={Trash2} onClick={onRemove}>Remove from this configuration</Button>
          </div>
        )}
        {problems.conflict && <p className="mb-3 text-[13px] text-red-600">{problems.conflict}</p>}
        <RefusedNote part={part} />
        <def.Fields draft={part.draft} stored={part.stored} problems={problems} bundle={bundle} set={(fn: (d: any) => any) => onChange({ ...part, draft: fn(part.draft) })} />
      </Card>
    );
  }
  // Not the Card title: that is set in capitals, and a network name's case matters.
  return (
    <Card>
      <div className="-mt-1 mb-3 flex items-center gap-2 border-b border-ink-100 pb-2.5">
        <Icon className="size-4 shrink-0 text-ink-400" aria-hidden />
        <h3 className="min-w-0 flex-1 truncate text-sm font-semibold text-ink-900">{title}</h3>
        {part.id === undefined && <span className="text-[11.5px] font-medium text-brand-700">New</span>}
        {canEdit && <IconButton size="sm" icon={Trash2} label={`Remove ${title} from this configuration`} onClick={onRemove} />}
      </div>
      {problems.conflict && <p className="mb-3 text-[13px] text-red-600">{problems.conflict}</p>}
      <def.Fields draft={part.draft} stored={part.stored} problems={problems} bundle={bundle} set={(fn: (d: any) => any) => onChange({ ...part, draft: fn(part.draft) })} />
    </Card>
  );
}

/** How removing a part ends, where it differs ("" for types that undo nothing). */
const UNDO_NOTE: Partial<Record<ConfigType, string>> = {
  wifi: ", and networks it added are removed.",
  time: ". A time zone it set stays.",
  local_accounts: ". A new name for the Administrator stays.",
  features_services: ", and services that were running before are started again.",
  script: "",
  local_groups: ", and members it added are taken out. Members it removed are not added back.",
  mapped_drives: ", and drives it mapped are disconnected.",
  printers: ", and printers it added are removed. The default printer stays.",
  certificates: ", and certificates the agent added are deleted.",
  firewall_rules: ", and its rules are deleted.",
  vpn: ", and connections it created are removed.",
  onedrive: ". Folders already moved to OneDrive stay there.",
  remote_desktop: ", and each firewall rule goes back to how it was.",
  firewall_profiles: ", and the firewall is off again where it was off before.",
  background_activity: ", and services that were running before are started again.",
};
/** Types whose removal changes nothing on devices, with what stays. */
const NO_UNDO: Partial<Record<ConfigType, string>> = {
  domain_join: "Removing a saved part changes nothing on devices: joined devices stay in the domain.",
  device_name: "Removing a saved part changes nothing on devices: they keep their names.",
  bitlocker: "Removing a saved part changes nothing on devices: drives stay encrypted, and their recovery keys stay stored here.",
  admin_password: "Removing a saved part stops the rotation: the account stays, with its last password kept here.",
};

function TypePanel({ type, form, set, problems, canEdit, bundle }: {
  type: ConfigType; form: ConfigForm; set: SetForm; problems: FormProblems; canEdit: boolean; bundle: BundleReach;
}) {
  const meta = CONFIG_TYPES[type];
  const mine = form.parts.filter((p) => p.type === type);
  const full = form.parts.length >= MAX_PARTS;
  const add = () => set((f) => ({ ...f, parts: [...f.parts, newPart(type)] }));
  const change = (next: PartDraft) => set((f) => ({ ...f, parts: f.parts.map((p) => (p.uid === next.uid ? next : p)) }));
  const remove = (uid: string) => set((f) => ({ ...f, parts: f.parts.filter((p) => p.uid !== uid) }));
  return (
    <div>
      <PanelHeader title={meta.section} description={meta.blurb} />
      {mine.length === 0 ? (
        <div className="rounded-xl border border-dashed border-ink-300 bg-white px-6 py-8 text-center">
          <meta.icon className="mx-auto size-6 text-ink-300" aria-hidden />
          <p className="mt-2 text-sm font-medium text-ink-800">Not configured</p>
          <p className="mt-0.5 text-[13px] text-ink-500">This configuration leaves {meta.section} alone: devices keep what they have.</p>
          {canEdit && (
            <Button className="mt-3" variant="primary" icon={Plus} disabled={full} onClick={add}>
              {meta.multiple ? `Add ${noun(type)}` : `Configure ${meta.section}`}
            </Button>
          )}
        </div>
      ) : (
        <div className="space-y-4">
          {mine.map((p) => (
            <PartCard key={p.uid} part={p} title={meta.multiple ? PART_DEFS[type].labelOf(p.draft) : meta.section} canEdit={canEdit}
              bundle={bundle}
              problems={problems.parts[p.uid] ?? {}} onChange={change} onRemove={() => remove(p.uid)} />
          ))}
          {canEdit && meta.multiple && <Button icon={Plus} disabled={full} onClick={add}>Add {noun(type)}</Button>}
          {mine.some((p) => p.id) && canEdit && UNDO_NOTE[type] !== "" && (
            <p className="text-[12.5px] text-ink-500">
              {NO_UNDO[type] ?? `Devices undo a saved part you remove once you save: values go back to what they were${UNDO_NOTE[type] ?? "."}`}
            </p>
          )}
        </div>
      )}
    </div>
  );
}

export function BundleEditor({ form, set, problems, editing, canEdit, section, onSection }: {
  form: ConfigForm; set: SetForm; problems: FormProblems; editing?: Configuration; canEdit: boolean;
  section: EditorSection; onSection: (s: EditorSection) => void;
}) {
  const { single } = useMode();
  const menuRef = useSectionMenu(section);
  type NavItem = { id: EditorSection; label: string; icon: typeof MapPin; status: string; on: boolean; bad: boolean; group: string };
  const sections: NavItem[] = [
    ...CONFIG_TYPE_ORDER.map((t) => {
      const mine = form.parts.filter((p) => p.type === t);
      return {
        id: t as EditorSection, label: CONFIG_TYPES[t].section, icon: CONFIG_TYPES[t].icon, status: statusOf(t, mine.length), on: mine.length > 0,
        bad: mine.some((p) => problems.parts[p.uid]), group: CONFIG_TYPES[t].group as string,
      };
    }),
    {
      id: WHERE, label: "Where it applies", icon: MapPin, on: true, bad: !!problems.general.clients, group: "Applies to",
      status: `${single ? "" : form.all_clients ? "All clients · " : `${plural(form.client_ids.length, "client")} · `}${DEVICE_CLASS_LABEL[form.device_class]}${form.mode === "report" ? " · report only" : ""}`,
    },
  ];
  return (
    <div className="space-y-4">
      <Card>
        <NameFields form={form} set={set} problems={problems.general} />
      </Card>
      {problems.general.parts && <p className="text-[13px] text-red-600">{problems.general.parts}</p>}
      <div className="grid items-start gap-4 lg:grid-cols-[260px_minmax(0,1fr)]">
        {/* On narrow screens the section list would push the fields far down, so it becomes a select. */}
        <Select aria-label="Configuration section" className="lg:hidden" value={section} onChange={(e) => onSection(e.target.value as EditorSection)}>
          {[...CONFIG_GROUPS, "Applies to"].map((g) => (
            <optgroup key={g} label={g}>
              {sections.filter((s) => s.group === g).map((s) => <option key={s.id} value={s.id}>{s.label} ({s.status})</option>)}
            </optgroup>
          ))}
        </Select>
        <nav ref={menuRef} aria-label="Configuration sections" className="rounded-xl border border-ink-200 bg-white p-1.5 shadow-card max-lg:hidden lg:sticky lg:top-0 lg:overflow-y-auto">
          {sections.map((s, i) => {
            const active = s.id === section;
            const heading = i === 0 || sections[i - 1]!.group !== s.group;
            return (
              <div key={s.id}>
                {heading && (
                  <div className={cx("px-2.5 pb-1 text-[10.5px] font-semibold tracking-wider text-ink-400 uppercase", i === 0 ? "pt-1" : "mt-1 border-t border-ink-100 pt-2")}>{s.group}</div>
                )}
              <button
                type="button"
                aria-current={active ? "page" : undefined}
                onClick={() => onSection(s.id)}
                className={cx(
                  "flex w-full items-center gap-2.5 rounded-lg px-2.5 py-1.5 text-left text-[13.5px] transition-colors",
                  active ? "bg-brand-50 font-medium text-brand-800" : "text-ink-700 hover:bg-ink-50",
                )}
              >
                <s.icon className={cx("size-4 shrink-0", active ? "text-brand-600" : s.on ? "text-ink-500" : "text-ink-300")} />
                <span className="min-w-0 flex-1">
                  <span className="block truncate">{s.label}</span>
                  <span className={cx("block truncate text-[11.5px] font-normal", s.id !== WHERE && s.on ? "text-brand-700" : "text-ink-400")}>{s.status}</span>
                </span>
                {s.bad && <span className="size-2 shrink-0 rounded-full bg-red-500" aria-label="needs attention" />}
              </button>
              </div>
            );
          })}
        </nav>
        <div className="min-w-0">
          {section === WHERE ? (
            <div>
              <PanelHeader title="Where it applies" description="Which clients' devices may get it, which of a policy's devices do, and whether they apply it or only report." />
              <Card><WhereFields form={form} set={set} problems={problems.general} editing={editing} /></Card>
            </div>
          ) : (
            <TypePanel type={section} form={form} set={set} problems={problems} canEdit={canEdit}
              bundle={{ all_clients: single || form.all_clients, client_ids: form.client_ids, roots: bundleRoots(form) }} />
          )}
        </div>
      </div>
    </div>
  );
}
