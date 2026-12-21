// Security sections: hardening (agent protocol 16.14), restrictions and privacy (16.15), and Windows features and
// services (16.17).
import { AlertTriangle, Plus, Trash2 } from "lucide-react";
import { Button, IconButton, Input, Select } from "@/components/ui";
import { featureProblem, HARDENING, RESTRICTIONS, SERVICE_STARTUP, serviceProblem } from "@/lib/configCatalog";
import { randomId } from "../shared";
import { LeaveSelect, RestartBadge, RowList, SettingRow, textBool } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

const EMPTY = "Set at least one value.";

function Risk({ children }: { children: string }) {
  return (
    <span className="mt-1 flex items-start gap-1.5 text-[12.5px] text-amber-800">
      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />{children}
    </span>
  );
}

// ---------------------------------------------------------------- hardening

export type HardeningDraft = Record<string, string>;

function HardeningFields({ draft: d, set, problems }: PartFieldsProps<HardeningDraft>) {
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        On turns the protection on; Off writes Windows' less safe setting. The device never restarts for a configuration: changes that need a restart wait for one.
      </p>
      <RowList>
        {HARDENING.map((h) => (
          <SettingRow key={h.key} label={h.label} help={h.help} badges={h.restart && <RestartBadge text={h.key === "lsa_protection" ? "Restart" : "May need a restart"} />}
            note={h.risk && (h.key === "lsa_protection" || d[h.key] === "true") ? <Risk>{h.risk}</Risk> : undefined}>
            <LeaveSelect ariaLabel={h.label} className="w-36" value={d[h.key] ?? ""} onChange={(v) => set((x) => ({ ...x, [h.key]: v }))}
              choices={h.onlyOn ? [{ value: "true", label: "On" }] : [{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />
          </SettingRow>
        ))}
      </RowList>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const hardeningDef: PartDef<HardeningDraft> = {
  blank: () => ({ smb1_off: "true", llmnr_off: "true", wdigest_off: "true", autorun_off: "true" }),
  draftOf: (s) => Object.fromEntries(HARDENING.map((h) => [h.key, s[h.key] === true ? "true" : s[h.key] === false ? "false" : ""])),
  settingsOf: (d) => Object.fromEntries(HARDENING.filter((h) => d[h.key]).map((h) => [h.key, textBool(d[h.key]!)])),
  labelOf: () => "Security hardening",
  problemsOf: (d): Problems => (HARDENING.some((h) => d[h.key]) ? {} : { empty: EMPTY }),
  // As the server: SMB1 shares its key with features_services, and NetBIOS has one key for every adapter (16.14).
  conflictKeys: (d) => HARDENING.filter((h) => d[h.key]).map((h) => (h.key === "smb1_off" ? "feature:smb1protocol" : h.key === "netbios_off" ? "hardening:netbios" : `hardening:${h.key}`)),
  Fields: HardeningFields,
};

// ---------------------------------------------------------------- restrictions and privacy

export type RestrictionsDraft = Record<string, string>;

function RestrictionsFields({ draft: d, set, problems }: PartFieldsProps<RestrictionsDraft>) {
  return (
    <div className="space-y-4">
      <RowList>
        {RESTRICTIONS.map((r) => (
          <SettingRow key={r.key} label={r.label} help={r.help} note={r.note}>
            <LeaveSelect ariaLabel={r.label} className="w-64" value={d[r.key] ?? ""} onChange={(v) => set((x) => ({ ...x, [r.key]: v }))} choices={r.choices} />
          </SettingRow>
        ))}
      </RowList>
      <p className="text-[12.5px] text-ink-500">
        Bluetooth has no setting Windows honors without MDM enrollment; to turn it off entirely, disable the Bluetooth Support Service (bthserv) under Features and services.
      </p>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const restrictionsDef: PartDef<RestrictionsDraft> = {
  blank: () => ({ advertising_id: "off", consumer_features: "off" }),
  draftOf: (s) => Object.fromEntries(RESTRICTIONS.map((r) => [r.key, typeof s[r.key] === "string" ? s[r.key] : ""])),
  settingsOf: (d) => Object.fromEntries(RESTRICTIONS.filter((r) => d[r.key]).map((r) => [r.key, d[r.key]])),
  labelOf: () => "Restrictions and privacy",
  problemsOf: (d): Problems => (RESTRICTIONS.some((r) => d[r.key]) ? {} : { empty: EMPTY }),
  conflictKeys: (d) => RESTRICTIONS.filter((r) => d[r.key]).map((r) => `restrictions:${r.key}`),
  Fields: RestrictionsFields,
};

// ---------------------------------------------------------------- features and services

type FeatureRow = { uid: string; name: string; state: "enabled" | "disabled" };
type ServiceRow = { uid: string; name: string; startup: string; status: string };
export type FeaturesDraft = { features: FeatureRow[]; services: ServiceRow[] };

function FeaturesFields({ draft: d, set, problems }: PartFieldsProps<FeaturesDraft>) {
  const setF = (uid: string, p: Partial<FeatureRow>) => set((x) => ({ ...x, features: x.features.map((f) => (f.uid === uid ? { ...f, ...p } : f)) }));
  const setS = (uid: string, p: Partial<ServiceRow>) => set((x) => ({ ...x, services: x.services.map((s) => (s.uid === uid ? { ...s, ...p } : s)) }));
  return (
    <div className="space-y-5">
      <section>
        <h3 className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Windows features</h3>
        <p className="mb-2 text-[12.5px] text-ink-500">Optional features by the name Get-WindowsOptionalFeature lists, such as TelnetClient or NetFx3. Turning one on may download files from Windows Update, and some wait for a restart.</p>
        {d.features.length > 0 && (
          <ul className="mb-2 divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {d.features.map((f) => (
              <li key={f.uid} className="px-4 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Input aria-label="Feature name" className="max-w-72 font-mono text-[13px]" value={f.name} placeholder="TelnetClient" onChange={(e) => setF(f.uid, { name: e.target.value.trim() })} />
                  <Select aria-label="State" className="w-36" value={f.state} onChange={(e) => setF(f.uid, { state: e.target.value as FeatureRow["state"] })}>
                    <option value="enabled">Turned on</option><option value="disabled">Turned off</option>
                  </Select>
                  <IconButton size="sm" icon={Trash2} label="Remove this feature" className="ml-auto" onClick={() => set((x) => ({ ...x, features: x.features.filter((y) => y.uid !== f.uid) }))} />
                </div>
                {problems[`f-${f.uid}`] && <p className="mt-1 text-xs text-red-600">{problems[`f-${f.uid}`]}</p>}
              </li>
            ))}
          </ul>
        )}
        <Button size="sm" icon={Plus} disabled={d.features.length >= 50} onClick={() => set((x) => ({ ...x, features: [...x.features, { uid: randomId("f-"), name: "", state: "disabled" }] }))}>Add a feature</Button>
      </section>
      <section>
        <h3 className="mb-1 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Services</h3>
        <p className="mb-2 text-[12.5px] text-ink-500">By the service's key name (Spooler, not Print Spooler). Services Windows or IT-Kajigger need, and the ones other sections manage, are refused. Removing one gives it its earlier start type back.</p>
        {d.services.length > 0 && (
          <ul className="mb-2 divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {d.services.map((s) => (
              <li key={s.uid} className="px-4 py-2.5">
                <div className="flex flex-wrap items-center gap-2">
                  <Input aria-label="Service name" className="max-w-56 font-mono text-[13px]" value={s.name} placeholder="Spooler" onChange={(e) => setS(s.uid, { name: e.target.value.trim() })} />
                  <Select aria-label="Startup" className="w-48" value={s.startup} onChange={(e) => setS(s.uid, { startup: e.target.value })}>
                    {SERVICE_STARTUP.map((c) => <option key={c.value} value={c.value}>{c.label}</option>)}
                  </Select>
                  <Select aria-label="Status" className="w-40" value={s.status} onChange={(e) => setS(s.uid, { status: e.target.value })}>
                    <option value="">Leave it running or not</option><option value="running">Start it</option><option value="stopped">Stop it</option>
                  </Select>
                  <IconButton size="sm" icon={Trash2} label="Remove this service" className="ml-auto" onClick={() => set((x) => ({ ...x, services: x.services.filter((y) => y.uid !== s.uid) }))} />
                </div>
                {problems[`s-${s.uid}`] && <p className="mt-1 text-xs text-red-600">{problems[`s-${s.uid}`]}</p>}
              </li>
            ))}
          </ul>
        )}
        <Button size="sm" icon={Plus} disabled={d.services.length >= 100} onClick={() => set((x) => ({ ...x, services: [...x.services, { uid: randomId("s-"), name: "", startup: "disabled", status: "stopped" }] }))}>Add a service</Button>
      </section>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const featuresDef: PartDef<FeaturesDraft> = {
  blank: () => ({ features: [], services: [] }),
  draftOf: (s) => ({
    features: (s.features ?? []).map((f: any) => ({ uid: randomId("f-"), name: f.name, state: f.state === "enabled" ? "enabled" : "disabled" })),
    services: (s.services ?? []).map((x: any) => ({ uid: randomId("s-"), name: x.name, startup: x.startup ?? "manual", status: x.status ?? "" })),
  }),
  settingsOf: (d) => ({
    features: d.features.map((f) => ({ name: f.name, state: f.state })),
    services: d.services.map((s) => ({ name: s.name, startup: s.startup, ...(s.status ? { status: s.status } : {}) })),
  }),
  labelOf: () => "Features and services",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.features.length && !d.services.length) out.empty = "Add at least one feature or service.";
    const seenF = new Set<string>();
    for (const f of d.features) {
      const p = featureProblem(f.name) ?? (seenF.has(f.name.toLowerCase()) ? "This feature is in the list twice." : null);
      if (p) out[`f-${f.uid}`] = p;
      seenF.add(f.name.toLowerCase());
    }
    const seenS = new Set<string>();
    for (const s of d.services) {
      const p = serviceProblem(s.name) ?? (seenS.has(s.name.toLowerCase()) ? "This service is in the list twice." : null);
      if (p) out[`s-${s.uid}`] = p;
      seenS.add(s.name.toLowerCase());
    }
    return out;
  },
  conflictKeys: (d) => [...d.features.map((f) => `feature:${f.name.toLowerCase()}`), ...d.services.map((s) => `service:${s.name.toLowerCase()}`)],
  Fields: FeaturesFields,
};
