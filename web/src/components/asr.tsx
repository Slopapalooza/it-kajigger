// Microsoft Defender attack surface reduction (ASR) rules: the catalog and the rule list used by both the
// policy editor (policy level) and the device Antivirus tab (per-device overrides).
import { useQuery } from "@tanstack/react-query";
import { useMemo, useState, type ReactNode } from "react";
import { api, type List } from "@/lib/api";
import { Badge, cx, Select, Tooltip, type Tone } from "./ui";

export type AsrMode = "block" | "audit" | "warn" | "off";
export type AsrRule = { id: string; name: string; description: string; category: string; standard: boolean; warn_supported: boolean; note?: string };
export type AsrRules = Record<string, AsrMode>;

export const asrModeLabel: Record<AsrMode, string> = { block: "Block", audit: "Audit", warn: "Warn", off: "Off" };
const modeTone: Record<AsrMode, Tone> = { block: "green", audit: "yellow", warn: "blue", off: "gray" };
const modeHelp: Record<AsrMode, string> = {
  block: "The behavior is blocked.",
  audit: "Nothing is blocked. Windows records what would have been, so you can check the impact first.",
  warn: "The user is warned and can choose to continue.",
  off: "The rule is switched off on the device.",
};

export function useAsrCatalog() {
  return useQuery({ queryKey: ["asr-rules"], queryFn: () => api.get<List<AsrRule>>("/rmm/asr-rules"), staleTime: 60 * 60_000, select: (d) => d.items });
}

export function AsrModeBadge({ mode, fallback = "Not configured" }: { mode: AsrMode | undefined | null; fallback?: string }) {
  if (!mode) return <span className="text-[12.5px] text-ink-400">{fallback}</span>;
  return (
    <Tooltip content={modeHelp[mode]}>
      <span><Badge tone={modeTone[mode]} dot>{asrModeLabel[mode]}</Badge></span>
    </Tooltip>
  );
}

type Props = {
  catalog: AsrRule[];
  /** The rules set at this level (this policy, or this device's overrides). */
  values: AsrRules;
  /** What applies when this level sets nothing for a rule (the parent policy, or the device's policy). */
  inherited?: AsrRules;
  /** Label for the "set nothing here" choice when something is inherited, e.g. "Follow Windows Workstations". */
  inheritLabel?: string;
  /** Label for the "set nothing here" choice when nothing is inherited either. */
  unsetLabel?: string;
  /** What the device currently reports, when known (device tab only). */
  reported?: AsrRules | null;
  disabled?: boolean;
  onChange: (id: string, mode: AsrMode | undefined) => void;
  /** Extra controls on the right of the filter row (presets). */
  actions?: ReactNode;
};

/** One row per ASR rule with a mode selector. Rules outside the catalog that are already set are listed too. */
export function AsrRuleList({ catalog, values, inherited = {}, inheritLabel = "Follow the inherited setting", unsetLabel = "Not managed", reported, disabled, onChange, actions }: Props) {
  const [q, setQ] = useState("");
  const rules = useMemo(() => {
    const known = new Set(catalog.map((r) => r.id));
    const extra = [...new Set([...Object.keys(values), ...Object.keys(inherited), ...Object.keys(reported ?? {})])]
      .filter((id) => !known.has(id))
      .map((id): AsrRule => ({ id, name: `Rule ${id}`, description: "A rule that is not in IT-Kajigger's catalog.", category: "Other", standard: false, warn_supported: true }));
    const needle = q.trim().toLowerCase();
    return [...catalog, ...extra].filter((r) => !needle || `${r.name} ${r.description} ${r.category} ${r.id}`.toLowerCase().includes(needle));
  }, [catalog, values, inherited, reported, q]);
  const setCount = Object.keys(values).length;

  return (
    <div className="overflow-hidden rounded-lg border border-ink-200 bg-white">
      <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 bg-ink-50/60 px-3 py-2">
        <input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Filter rules…"
          aria-label="Filter attack surface reduction rules"
          className="h-8 w-56 rounded-md border border-ink-200 bg-white px-2.5 text-[13px] placeholder:text-ink-400 focus:border-brand-500 focus:outline-none"
        />
        <span className="text-[12.5px] text-ink-500">{setCount} of {catalog.length} rules set here</span>
        {actions && <div className="ml-auto flex flex-wrap items-center gap-1.5">{actions}</div>}
      </div>
      <table className="w-full text-left text-[13px]">
        <thead>
          <tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
            <th className="px-3 py-2">Rule</th>
            {reported !== undefined && <th className="px-3 py-2 whitespace-nowrap">On the device now</th>}
            <th className="w-64 px-3 py-2">Setting</th>
          </tr>
        </thead>
        <tbody className="divide-y divide-ink-100">
          {rules.map((r) => {
            const own = values[r.id];
            const inh = inherited[r.id];
            return (
              <tr key={r.id} className={cx(own && "bg-brand-50/30")}>
                <td className="px-3 py-2.5 align-top">
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <span className="font-medium text-ink-900">{r.name}</span>
                    {r.standard && (
                      <Tooltip content="A standard protection rule: Microsoft recommends enabling it everywhere because it rarely affects users.">
                        <span><Badge tone="blue">Standard</Badge></span>
                      </Tooltip>
                    )}
                    <Badge>{r.category}</Badge>
                  </div>
                  <p className="mt-0.5 text-[12.5px] text-ink-500">{r.description}</p>
                  {r.note && <p className="mt-0.5 text-[12.5px] text-amber-700">{r.note}</p>}
                </td>
                {reported !== undefined && (
                  <td className="px-3 py-2.5 align-top whitespace-nowrap">
                    {reported === null ? <span className="text-[12.5px] text-ink-400">Not reported</span> : <AsrModeBadge mode={reported[r.id]} />}
                  </td>
                )}
                <td className="px-3 py-2.5 align-top">
                  <Select
                    aria-label={`Setting for ${r.name}`}
                    value={own ?? ""}
                    disabled={disabled}
                    onChange={(e) => onChange(r.id, (e.target.value || undefined) as AsrMode | undefined)}
                  >
                    <option value="">{inh ? `${inheritLabel} (${asrModeLabel[inh].toLowerCase()})` : unsetLabel}</option>
                    <option value="block">Block</option>
                    <option value="audit">Audit only</option>
                    {(r.warn_supported || own === "warn") && <option value="warn">Warn</option>}
                    <option value="off">Off</option>
                  </Select>
                </td>
              </tr>
            );
          })}
          {rules.length === 0 && (
            <tr><td colSpan={3} className="px-3 py-6 text-center text-ink-500">No rules match.</td></tr>
          )}
        </tbody>
      </table>
    </div>
  );
}
