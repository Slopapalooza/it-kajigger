// Advanced sections: registry values (agent protocol 16.7) and check-and-fix scripts (16.8).
import { Plus, Trash2 } from "lucide-react";
import { CodeEditor } from "@/components/code";
import { Button, Field, IconButton, Input, Select, Switch } from "@/components/ui";
import { registryDataProblem, registryPlaceProblem, REGISTRY_TYPES } from "@/lib/configCatalog";
import { scriptTitle } from "@/lib/configurations";
import { randomId, Segmented, StringList } from "../shared";
import { intIn, MODE_NOTE, OptionalNumber } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";


// ---------------------------------------------------------------- registry values

type Hive = "machine" | "user";
type RegRow = { uid: string; path: string; name: string; action: "set" | "delete"; type: string; data: string; list: string[]; mode: "once" | "enforce" };
export type RegistryDraft = { hive: Hive; skip_admins: boolean; values: RegRow[] };

const newRow = (): RegRow => ({ uid: randomId("reg-"), path: "", name: "", action: "set", type: "sz", data: "", list: [], mode: "once" });

function RegistryFields({ draft: d, set, problems }: PartFieldsProps<RegistryDraft>) {
  const setRow = (uid: string, p: Partial<RegRow>) => set((x) => ({ ...x, values: x.values.map((r) => (r.uid === uid ? { ...r, ...p } : r)) }));
  const user = d.hive === "user";
  return (
    <div className="space-y-4">
      <Field label="Where" hint={user ? "Each user's own hive (HKEY_CURRENT_USER), at once for signed-in users and at sign-in for the others." : "The device's HKEY_LOCAL_MACHINE, below SOFTWARE or SYSTEM\\CurrentControlSet. Always enforced."}>
        <Segmented<Hive> label="Where" value={d.hive} onChange={(hive) => set((x) => ({ ...x, hive }))}
          options={[{ value: "machine", label: "The device (HKLM)" }, { value: "user", label: "Each user (HKCU)" }]} />
      </Field>
      <p className="text-[12.5px] text-ink-500">
        For what the other sections do not cover. Places another section owns, and the ones Windows sign-in, the antivirus, the firewall, and IT-Kajigger itself depend on, are refused. Removing a value puts back what was there before.
      </p>
      <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
        {d.values.map((r) => (
          <li key={r.uid} className="space-y-2 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-mono text-[12.5px] text-ink-500">{user ? "HKCU\\" : "HKLM\\"}</span>
              <Input aria-label="Key path" className="min-w-64 flex-1 font-mono text-[13px]" value={r.path} placeholder={user ? "Software\\Acme\\Client" : "SOFTWARE\\Acme\\Client"}
                onChange={(e) => setRow(r.uid, { path: e.target.value })} />
              <IconButton size="sm" icon={Trash2} label="Remove this value" onClick={() => set((x) => ({ ...x, values: x.values.filter((y) => y.uid !== r.uid) }))} />
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Input aria-label="Value name" className="w-52 font-mono text-[13px]" value={r.name} placeholder="(Default)" onChange={(e) => setRow(r.uid, { name: e.target.value })} />
              <Select aria-label="Action" className="w-28" value={r.action} onChange={(e) => setRow(r.uid, { action: e.target.value as RegRow["action"] })}>
                <option value="set">Set</option><option value="delete">Delete</option>
              </Select>
              {r.action === "set" && (
                <Select aria-label="Type" className="w-60" value={r.type} onChange={(e) => setRow(r.uid, { type: e.target.value })}>
                  {REGISTRY_TYPES.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
                </Select>
              )}
              {user && (
                <Segmented<"once" | "enforce"> label="How often" value={r.mode} onChange={(mode) => setRow(r.uid, { mode })}
                  options={[{ value: "once", label: "Set once" }, { value: "enforce", label: "Enforce" }]} />
              )}
            </div>
            {r.action === "set" && (r.type === "multi_sz"
              ? <StringList value={r.list} onChange={(list) => setRow(r.uid, { list })} placeholder="Text" emptyText="No texts yet." />
              : <Input aria-label="Data" className="font-mono text-[13px]" inputMode={r.type === "dword" || r.type === "qword" ? "numeric" : undefined} value={r.data}
                  placeholder={r.type === "dword" || r.type === "qword" ? "0" : r.type === "binary" ? "01 0a ff" : "Text"} onChange={(e) => setRow(r.uid, { data: e.target.value })} />)}
            {problems[`v-${r.uid}`] && <p className="text-xs text-red-600">{problems[`v-${r.uid}`]}</p>}
          </li>
        ))}
      </ul>
      <Button size="sm" icon={Plus} disabled={d.values.length >= 100} onClick={() => set((x) => ({ ...x, values: [...x.values, newRow()] }))}>Add a value</Button>
      {user && (
        <>
          <p className="text-[12.5px] text-ink-500">{MODE_NOTE}</p>
          <Switch checked={d.skip_admins} onChange={(skip_admins) => set((x) => ({ ...x, skip_admins }))}
            label="Leave administrators alone" help="Users in the device's local Administrators group keep their own values." />
        </>
      )}
      {problems.values && <p className="text-[13px] text-red-600">{problems.values}</p>}
    </div>
  );
}

const placeKey = (hive: Hive, r: { path: string; name: string }) => `registry:${hive === "machine" ? "hklm" : "hku"}:${r.path}|${r.name}`.toLowerCase();

export const registryDef: PartDef<RegistryDraft> = {
  blank: () => ({ hive: "machine", skip_admins: false, values: [newRow()] }),
  draftOf: (s) => ({
    hive: s.hive === "user" ? "user" : "machine", skip_admins: !!s.skip_admins,
    values: (s.values ?? []).map((v: any) => ({
      uid: randomId("reg-"), path: v.path ?? "", name: v.name ?? "", action: v.action === "delete" ? "delete" : "set", type: v.type ?? "sz",
      data: Array.isArray(v.data) ? "" : v.data === undefined || v.data === null ? "" : String(v.data), list: Array.isArray(v.data) ? v.data : [],
      mode: v.mode === "enforce" ? "enforce" : "once",
    })),
  }),
  settingsOf: (d) => ({
    hive: d.hive,
    ...(d.hive === "user" ? { skip_admins: d.skip_admins } : {}),
    values: d.values.map((r) => {
      const base = { path: r.path, name: r.name, ...(d.hive === "user" ? { mode: r.mode } : {}) };
      if (r.action === "delete") return { ...base, action: "delete" };
      const data = r.type === "dword" ? Number(r.data.trim()) : r.type === "qword" ? r.data.trim() : r.type === "multi_sz" ? r.list
        : r.type === "binary" ? r.data.replace(/\s+/g, "").toLowerCase() : r.data;
      return { ...base, type: r.type, data };
    }),
  }),
  labelOf: (d) => {
    const r = d.values[0];
    if (!r?.path) return "New registry values";
    return `${d.hive === "user" ? "HKCU" : "HKLM"}\\${r.path}${r.name ? `\\${r.name}` : ""}${d.values.length > 1 ? ` and ${d.values.length - 1} more` : ""}`;
  },
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.values.length < 1 || d.values.length > 100) out.values = "Add 1 to 100 values.";
    const seen = new Set<string>();
    for (const r of d.values) {
      const key = placeKey(d.hive, r);
      const p = registryPlaceProblem(d.hive, r.path, r.name)
        ?? (seen.has(key) ? "This value is in the list twice." : null)
        ?? (r.action === "set" ? registryDataProblem(r.type, r.data, r.list) : null);
      if (p) out[`v-${r.uid}`] = p;
      seen.add(key);
    }
    return out;
  },
  conflictKeys: (d) => d.values.filter((r) => r.path).map((r) => placeKey(d.hive, r)),
  Fields: RegistryFields,
};

// ---------------------------------------------------------------- check and fix scripts

export type ScriptDraft = { run_as: "system" | "user"; check: "hourly" | "daily"; timeout: string; skip_admins: boolean; detect: string; fixOn: boolean; fix: string };

const MAX_SCRIPT = 65536;

function ScriptFields({ draft: d, set, problems }: PartFieldsProps<ScriptDraft>) {
  const patch = (p: Partial<ScriptDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <p className="text-[13px] text-ink-600">
        The check runs on the device by itself, offline too. Exit 0: compliant. Exit 1: not compliant, and the fix runs, then the check again. Any other exit code, or a timeout, fails.
        The last 400 characters of output show with the result. Removing the script undoes nothing.
      </p>
      <div className="grid gap-4 md:grid-cols-3">
        <Field label="Run as">
          <Segmented<"system" | "user"> label="Run as" value={d.run_as} onChange={(run_as) => patch({ run_as })}
            options={[{ value: "system", label: "SYSTEM" }, { value: "user", label: "Each signed-in user" }]} />
        </Field>
        <Field label="Check">
          <Segmented<"hourly" | "daily"> label="Check" value={d.check} onChange={(check) => patch({ check })}
            options={[{ value: "hourly", label: "Every hour" }, { value: "daily", label: "Every day" }]} />
        </Field>
        <Field label="Time limit per run" error={problems.timeout} hint="10 to 3,600 seconds.">
          <OptionalNumber ariaLabel="Time limit per run" value={d.timeout} onChange={(timeout) => patch({ timeout })} suffix="seconds" placeholder="300" />
        </Field>
      </div>
      {d.run_as === "user" && (
        <Switch checked={d.skip_admins} onChange={(skip_admins) => patch({ skip_admins })} label="Leave administrators alone" help="The script does not run for users in the device's local Administrators group." />
      )}
      <Field label="Check script (PowerShell)" required error={problems.detect} hint="Start with a # comment line: it names the script on the device page.">
        <CodeEditor value={d.detect} onChange={(detect) => patch({ detect })} height="200px" />
      </Field>
      <Switch checked={d.fixOn} onChange={(fixOn) => patch({ fixOn })} label="Fix when not compliant" help="Off: the device only reports whether it is compliant." />
      {d.fixOn && (
        <Field label="Fix script (PowerShell)" required error={problems.fix}>
          <CodeEditor value={d.fix} onChange={(fix) => patch({ fix })} height="200px" />
        </Field>
      )}
    </div>
  );
}

export const scriptDef: PartDef<ScriptDraft> = {
  blank: () => ({ run_as: "system", check: "hourly", timeout: "", skip_admins: false, detect: "# What this checks\nexit 0\n", fixOn: false, fix: "" }),
  draftOf: (s) => ({
    run_as: s.run_as === "user" ? "user" : "system", check: s.check === "daily" ? "daily" : "hourly", timeout: s.timeout_seconds ? String(s.timeout_seconds) : "",
    skip_admins: !!s.skip_admins, detect: s.detect ?? "", fixOn: !!s.fix, fix: s.fix ?? "",
  }),
  settingsOf: (d) => ({
    run_as: d.run_as, language: "powershell", check: d.check, timeout_seconds: d.timeout ? Number(d.timeout) : 300,
    ...(d.run_as === "user" ? { skip_admins: d.skip_admins } : {}), detect: d.detect, ...(d.fixOn ? { fix: d.fix } : {}),
  }),
  labelOf: (d) => scriptTitle(d.detect) || "New check",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.detect.trim() || d.detect.length > MAX_SCRIPT) out.detect = "Enter a check script of up to 65,536 characters.";
    if (d.fixOn && (!d.fix.trim() || d.fix.length > MAX_SCRIPT)) out.fix = "Enter a fix script of up to 65,536 characters, or switch the fix off.";
    if (d.timeout && intIn(d.timeout, 10, 3600) === null) out.timeout = "Enter 10 to 3,600 seconds.";
    return out;
  },
  conflictKeys: () => [],
  Fields: ScriptFields,
};
