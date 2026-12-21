// Apps and the user's workplace: mapped drives (agent protocol 16.23), printers (16.24), OneDrive (16.29), and Office
// security settings (16.31).
import { Plus, Trash2 } from "lucide-react";
import { Button, Checkbox, Field, IconButton, Input, Select, Switch } from "@/components/ui";
import {
  GUID_RE, hostProblem, KNOWN_FOLDERS, OFFICE_APPS, PRINTER_DRIVERS, PRINTER_PROTOCOLS, printerNameProblem, PROTECTED_VIEW, uncProblem, UPDATE_CHANNELS,
  VBA_WARNINGS,
} from "@/lib/configStage3";
import { randomId, Segmented } from "../shared";
import { boolText, intIn, LeaveSelect, RowList, SettingRow, textBool } from "./fields";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

const LETTERS = "DEFGHIJKLMNOPQRSTUVWXYZ".split("");
const CTRL = /[\u0000-\u001f\u007f]/;

// ---------------------------------------------------------------- mapped drives (16.23)

type DriveDraft = { uid: string; letter: string; path: string; label: string; mode: "once" | "enforce"; replace: boolean };
export type DrivesDraft = { skip_admins: boolean; drives: DriveDraft[] };
const blankDrive = (taken: string[]): DriveDraft => ({
  uid: randomId("drv-"), letter: [..."SHPTUVWXYZ", ...LETTERS].find((l) => !taken.includes(l)) ?? "Z", path: "", label: "", mode: "once", replace: false,
});

function DrivesFields({ draft: d, set, problems }: PartFieldsProps<DrivesDraft>) {
  const change = (next: DriveDraft) => set((x) => ({ ...x, drives: x.drives.map((v) => (v.uid === next.uid ? next : v)) }));
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-ink-600">
        For every user of the device, as the signed-in user: no passwords are stored. Users signed in now get the drives at once; Windows connects
        them again at each sign-in. %USERNAME% in a path becomes each user's own name.
      </p>
      <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
        {d.drives.map((v) => (
          <li key={v.uid} className="space-y-2 px-4 py-3">
            <div className="flex flex-wrap items-center gap-2">
              <Select aria-label="Drive letter" className="w-20" value={v.letter} onChange={(e) => change({ ...v, letter: e.target.value })}>
                {LETTERS.map((l) => <option key={l} value={l}>{l}:</option>)}
              </Select>
              <Input aria-label="Path" className="min-w-56 flex-1 font-mono text-[13px]" value={v.path} placeholder="\\files01.corp.example\shared" onChange={(e) => change({ ...v, path: e.target.value.trim() })} />
              <IconButton size="sm" icon={Trash2} label={`Remove drive ${v.letter}:`} onClick={() => set((x) => ({ ...x, drives: x.drives.filter((y) => y.uid !== v.uid) }))} />
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <Input aria-label="Label" className="w-56" maxLength={32} value={v.label} placeholder="Label (optional)" onChange={(e) => change({ ...v, label: e.target.value })} />
              <Segmented<"once" | "enforce"> label="How often" value={v.mode} onChange={(mode) => change({ ...v, mode })}
                options={[{ value: "once", label: "Set once" }, { value: "enforce", label: "Enforce" }]} />
              <Checkbox checked={v.replace} onChange={(replace) => change({ ...v, replace })} label="Replace a drive the user mapped to this letter" />
            </div>
            {problems[`drive-${v.uid}`] && <p className="text-xs text-red-600">{problems[`drive-${v.uid}`]}</p>}
          </li>
        ))}
      </ul>
      <Button size="sm" icon={Plus} disabled={d.drives.length >= 20} onClick={() => set((x) => ({ ...x, drives: [...x.drives, blankDrive(x.drives.map((y) => y.letter))] }))}>Add a drive</Button>
      {problems.drives && <p className="text-[13px] text-red-600">{problems.drives}</p>}
      <p className="text-[12.5px] text-ink-500">Set once: mapped once for each user, who may disconnect it. Enforce: mapped again at the hourly check. A drive a user mapped to the same letter is left alone unless you choose to replace it.</p>
      <Switch checked={d.skip_admins} onChange={(skip_admins) => set((x) => ({ ...x, skip_admins }))} label="Leave administrators alone" help="Users in the device's local Administrators group do not get these drives." />
    </div>
  );
}

export const drivesDef: PartDef<DrivesDraft> = {
  blank: () => ({ skip_admins: false, drives: [blankDrive([])] }),
  draftOf: (s) => ({
    skip_admins: !!s.skip_admins,
    drives: ((s.drives ?? []) as Record<string, any>[]).map((v) => ({
      uid: randomId("drv-"), letter: String(v.letter ?? "S").toUpperCase(), path: v.path ?? "", label: v.label ?? "", mode: v.mode === "enforce" ? "enforce" : "once", replace: !!v.replace_user_mapping,
    })),
  }),
  settingsOf: (d) => ({
    skip_admins: d.skip_admins,
    drives: d.drives.map((v) => ({ letter: v.letter, path: v.path, ...(v.label.trim() ? { label: v.label.trim() } : {}), mode: v.mode, ...(v.replace ? { replace_user_mapping: true } : {}) })),
  }),
  labelOf: (d) => (d.drives.length ? `Drives ${d.drives.map((v) => `${v.letter}:`).join(" ")}` : "Mapped drives"),
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.drives.length < 1 || d.drives.length > 20) out.drives = "Add 1 to 20 drives.";
    const seen = new Set<string>();
    for (const v of d.drives) {
      const p = seen.has(v.letter) ? `${v.letter}: is in the list twice.` : uncProblem(v.path) ?? (v.label && (v.label.length > 32 || CTRL.test(v.label)) ? "A label is at most 32 characters." : null);
      if (p) out[`drive-${v.uid}`] = p;
      seen.add(v.letter);
    }
    return out;
  },
  conflictKeys: (d) => d.drives.map((v) => `drive:${v.letter.toLowerCase()}`),
  Fields: DrivesFields,
};

// ---------------------------------------------------------------- printers (16.24)

type SharedDraft = { uid: string; path: string };
type TcpDraft = {
  uid: string; name: string; address: string; protocol: "raw" | "lpr" | "ipp"; port: string; queue: string; tls: boolean; driver: string; location: string; comment: string;
};
export type PrintersDraft = { shared: SharedDraft[]; tcpip: TcpDraft[]; default_printer: string; default_skip_admins: boolean };
const blankTcp = (): TcpDraft => ({ uid: randomId("prn-"), name: "", address: "", protocol: "raw", port: "", queue: "", tls: false, driver: "pcl6", location: "", comment: "" });
const defaultPort = (t: TcpDraft) => (t.protocol === "ipp" && t.tls ? 443 : PRINTER_PROTOCOLS.find((p) => p.value === t.protocol)!.port);

function TcpCard({ t, onChange, onRemove, error }: { t: TcpDraft; onChange: (t: TcpDraft) => void; onRemove: () => void; error?: string }) {
  const patch = (p: Partial<TcpDraft>) => onChange({ ...t, ...p });
  return (
    <li className="space-y-3 px-4 py-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input aria-label="Printer name" className="min-w-48 flex-1" maxLength={100} value={t.name} placeholder="Front desk" onChange={(e) => patch({ name: e.target.value })} />
        <IconButton size="sm" icon={Trash2} label="Remove this printer" onClick={onRemove} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Input aria-label="Address" className="w-56 font-mono text-[13px]" value={t.address} placeholder="10.0.5.20" onChange={(e) => patch({ address: e.target.value.trim() })} />
        <Select aria-label="Protocol" className="w-40" value={t.protocol} onChange={(e) => patch({ protocol: e.target.value as TcpDraft["protocol"] })}>
          {PRINTER_PROTOCOLS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </Select>
        <Input aria-label="Port" inputMode="numeric" className="w-24 tabular-nums" value={t.port} placeholder={String(defaultPort(t))} onChange={(e) => patch({ port: e.target.value.replace(/\D/g, "") })} />
        {t.protocol !== "raw" && <Input aria-label="Queue" className="w-36 font-mono text-[13px]" value={t.queue} placeholder={t.protocol === "ipp" ? "ipp/print" : "Queue"} onChange={(e) => patch({ queue: e.target.value.trim() })} />}
        {t.protocol === "ipp" && <Checkbox checked={t.tls} onChange={(tls) => patch({ tls })} label="Encrypted (IPPS)" />}
      </div>
      {t.protocol !== "ipp" ? (
        <Select aria-label="Driver" className="max-w-sm" value={t.driver} onChange={(e) => patch({ driver: e.target.value })}>
          {PRINTER_DRIVERS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </Select>
      ) : <p className="text-[12.5px] text-ink-500">IPP printers use Windows' own IPP driver.</p>}
      <div className="grid gap-2 md:grid-cols-2">
        <Input aria-label="Location" maxLength={256} value={t.location} placeholder="Location (optional)" onChange={(e) => patch({ location: e.target.value })} />
        <Input aria-label="Comment" maxLength={256} value={t.comment} placeholder="Comment (optional)" onChange={(e) => patch({ comment: e.target.value })} />
      </div>
      {error && <p className="text-xs text-red-600">{error}</p>}
    </li>
  );
}

function PrintersFields({ draft: d, set, problems }: PartFieldsProps<PrintersDraft>) {
  const patch = (p: Partial<PrintersDraft>) => set((x) => ({ ...x, ...p }));
  const all = [...d.tcpip.map((t) => t.name.trim()).filter(Boolean), ...d.shared.map((s) => s.path).filter(Boolean)];
  return (
    <div className="space-y-5">
      <section className="space-y-2">
        <h3 className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">From a print server</h3>
        <p className="text-[12.5px] text-ink-500">
          Added for every user at their next sign-in. The agent installs the server's driver first, so users who are not administrators are not
          asked for one; that needs a print server that lets the device in (usually a domain device).
        </p>
        {d.shared.map((s) => (
          <div key={s.uid}>
            <div className="flex items-center gap-2">
              <Input aria-label="Printer path" className="font-mono text-[13px]" value={s.path} placeholder="\\print01.corp.example\Accounting"
                onChange={(e) => patch({ shared: d.shared.map((x) => (x.uid === s.uid ? { ...x, path: e.target.value.trim() } : x)) })} />
              <IconButton size="sm" icon={Trash2} label="Remove this printer" onClick={() => patch({ shared: d.shared.filter((x) => x.uid !== s.uid) })} />
            </div>
            {problems[`shared-${s.uid}`] && <p className="mt-1 text-xs text-red-600">{problems[`shared-${s.uid}`]}</p>}
          </div>
        ))}
        <Button size="sm" icon={Plus} disabled={d.shared.length >= 20} onClick={() => patch({ shared: [...d.shared, { uid: randomId("shr-"), path: "" }] })}>Add a shared printer</Button>
      </section>
      <section className="space-y-2">
        <h3 className="text-[11px] font-semibold tracking-wider text-ink-500 uppercase">Network printers by address</h3>
        <p className="text-[12.5px] text-ink-500">The device prints to them directly, with one of Windows' own class drivers.</p>
        {d.tcpip.length > 0 && (
          <ul className="divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white">
            {d.tcpip.map((t) => (
              <TcpCard key={t.uid} t={t} error={problems[`tcp-${t.uid}`]} onChange={(n) => patch({ tcpip: d.tcpip.map((x) => (x.uid === t.uid ? n : x)) })}
                onRemove={() => patch({ tcpip: d.tcpip.filter((x) => x.uid !== t.uid) })} />
            ))}
          </ul>
        )}
        <Button size="sm" icon={Plus} disabled={d.tcpip.length >= 20} onClick={() => patch({ tcpip: [...d.tcpip, blankTcp()] })}>Add a network printer</Button>
      </section>
      {problems.printers && <p className="text-[13px] text-red-600">{problems.printers}</p>}
      <RowList>
        <SettingRow label="Default printer" help="Set once for each user who is signed in, the next time the tray app can do it. Users may change it afterward." error={problems.default_printer}>
          <Select aria-label="Default printer" className="w-64" value={d.default_printer} onChange={(e) => patch({ default_printer: e.target.value })}>
            <option value="">Leave alone</option>
            {all.map((n) => <option key={n} value={n}>{n}</option>)}
          </Select>
          {d.default_printer && <Checkbox checked={d.default_skip_admins} onChange={(default_skip_admins) => patch({ default_skip_admins })} label="Not for administrators" />}
        </SettingRow>
      </RowList>
    </div>
  );
}

export const printersDef: PartDef<PrintersDraft> = {
  blank: () => ({ shared: [], tcpip: [blankTcp()], default_printer: "", default_skip_admins: false }),
  draftOf: (s) => ({
    shared: ((s.shared ?? []) as { path: string }[]).map((x) => ({ uid: randomId("shr-"), path: x.path })),
    tcpip: ((s.tcpip ?? []) as Record<string, any>[]).map((t) => ({
      uid: randomId("prn-"), name: t.name ?? "", address: t.address ?? "", protocol: t.protocol ?? "raw", port: t.port ? String(t.port) : "", queue: t.queue ?? "",
      tls: !!t.tls, driver: t.driver ?? "pcl6", location: t.location ?? "", comment: t.comment ?? "",
    })),
    default_printer: s.default_printer?.printer ?? "", default_skip_admins: !!s.default_printer?.skip_admins,
  }),
  settingsOf: (d) => ({
    ...(d.shared.length ? { shared: d.shared.map((x) => ({ path: x.path })) } : {}),
    ...(d.tcpip.length ? {
      tcpip: d.tcpip.map((t) => ({
        name: t.name.trim(), address: t.address, protocol: t.protocol, ...(t.port ? { port: Number(t.port) } : {}),
        ...(t.protocol !== "raw" && t.queue ? { queue: t.queue } : {}), ...(t.protocol === "ipp" ? { tls: t.tls } : { driver: t.driver }),
        ...(t.location.trim() ? { location: t.location.trim() } : {}), ...(t.comment.trim() ? { comment: t.comment.trim() } : {}),
      })),
    } : {}),
    ...(d.default_printer ? { default_printer: { printer: d.default_printer, skip_admins: d.default_skip_admins } } : {}),
  }),
  labelOf: (d) => {
    const names = [...d.tcpip.map((t) => t.name.trim()), ...d.shared.map((s) => s.path.split("\\").pop() ?? "")].filter(Boolean);
    return names.length ? (names.length > 2 ? `${names.slice(0, 2).join(", ")} and ${names.length - 2} more` : names.join(", ")) : "New printers";
  },
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.shared.length && !d.tcpip.length) out.printers = "Add at least one printer.";
    const paths = new Set<string>();
    for (const s of d.shared) {
      const p = uncProblem(s.path, { printer: true }) ?? (paths.has(s.path.toLowerCase()) ? "This printer is in the list twice." : null);
      if (p) out[`shared-${s.uid}`] = p;
      paths.add(s.path.toLowerCase());
    }
    const names = new Set<string>();
    for (const t of d.tcpip) {
      const n = t.name.trim();
      let p = printerNameProblem(n) ?? (names.has(n.toLowerCase()) ? "Another printer of this part has this name." : null) ?? hostProblem(t.address, "printer");
      if (!p && t.port && intIn(t.port, 1, 65535) === null) p = "A port is 1 to 65,535.";
      if (!p && t.protocol === "lpr" && !/^[A-Za-z0-9_-]{1,32}$/.test(t.queue)) p = "An LPR printer needs its queue name: 1 to 32 letters, digits, _ and -.";
      if (!p && (t.location.length > 256 || t.comment.length > 256 || CTRL.test(t.location + t.comment))) p = "Location and comment are at most 256 characters each.";
      if (p) out[`tcp-${t.uid}`] = p;
      names.add(n.toLowerCase());
    }
    if (d.default_printer && ![...names, ...paths].includes(d.default_printer.toLowerCase())) out.default_printer = "Choose one of this part's printers.";
    return out;
  },
  conflictKeys: (d) => [
    ...d.shared.map((s) => `printer:${s.path.toLowerCase()}`), ...d.tcpip.map((t) => `printer:${t.name.trim().toLowerCase()}`), ...(d.default_printer ? ["printer:default"] : []),
  ],
  Fields: PrintersFields,
};

// ---------------------------------------------------------------- OneDrive (16.29)

export type OneDriveDraft = { backup: boolean; tenant_id: string; folders: string[]; notify: boolean; block_opt_out: boolean; files_on_demand: string; silent: string };

function OneDriveFields({ draft: d, set, problems }: PartFieldsProps<OneDriveDraft>) {
  const patch = (p: Partial<OneDriveDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <Switch checked={d.backup} onChange={(backup) => patch({ backup })} label="Back up known folders to OneDrive"
        help="Moves users' Desktop, Documents, and Pictures into OneDrive without asking them, once they are signed in to OneDrive." />
      {d.backup && (
        <div className="space-y-3 border-l-2 border-ink-100 pl-4">
          <Field label="Tenant ID" required error={problems.tenant_id} hint="Your organization's Microsoft Entra tenant ID (a GUID), from the Entra admin center.">
            <Input className="font-mono text-[13px]" value={d.tenant_id} placeholder="11111111-2222-3333-4444-555555555555" onChange={(e) => patch({ tenant_id: e.target.value.trim() })} />
          </Field>
          <Field label="Folders" error={problems.folders}>
            <div className="flex flex-wrap gap-4">
              {KNOWN_FOLDERS.map((f) => (
                <Checkbox key={f.value} label={f.label} checked={d.folders.includes(f.value)}
                  onChange={(on) => patch({ folders: on ? [...new Set([...d.folders, f.value])] : d.folders.filter((x) => x !== f.value) })} />
              ))}
            </div>
          </Field>
          <div className="flex flex-col items-start gap-1.5">
            <Checkbox checked={d.notify} onChange={(notify) => patch({ notify })} label="Tell users once their folders were moved" />
            <Checkbox checked={d.block_opt_out} onChange={(block_opt_out) => patch({ block_opt_out })} label="Users cannot move their folders back out of OneDrive" />
          </div>
        </div>
      )}
      <RowList>
        <SettingRow label="Files On-Demand" help="Files stay in the cloud until they are opened, which saves disk space.">
          <LeaveSelect ariaLabel="Files On-Demand" value={d.files_on_demand} onChange={(files_on_demand) => patch({ files_on_demand })} choices={[{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />
        </SettingRow>
        <SettingRow label="Silent sign-in" help="OneDrive signs users in with their Windows account. Needs a device joined to Entra ID.">
          <LeaveSelect ariaLabel="Silent sign-in" value={d.silent} onChange={(silent) => patch({ silent })} choices={[{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />
        </SettingRow>
      </RowList>
      <p className="text-[12.5px] text-ink-500">
        These take effect for every user once OneDrive is installed. Removing this part does not move folders back out of OneDrive.
      </p>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const onedriveDef: PartDef<OneDriveDraft> = {
  blank: () => ({ backup: true, tenant_id: "", folders: ["desktop", "documents", "pictures"], notify: false, block_opt_out: false, files_on_demand: "true", silent: "" }),
  draftOf: (s) => ({
    backup: !!s.folder_backup, tenant_id: s.tenant_id ?? "", folders: s.folder_backup?.folders ?? ["desktop", "documents", "pictures"],
    notify: !!s.folder_backup?.notify, block_opt_out: !!s.folder_backup?.block_opt_out, files_on_demand: boolText(s.files_on_demand), silent: boolText(s.silent_account_config),
  }),
  settingsOf: (d) => ({
    ...(d.backup ? { tenant_id: d.tenant_id, folder_backup: { folders: d.folders, notify: d.notify, block_opt_out: d.block_opt_out } } : {}),
    ...(d.files_on_demand ? { files_on_demand: textBool(d.files_on_demand) } : {}), ...(d.silent ? { silent_account_config: textBool(d.silent) } : {}),
  }),
  labelOf: () => "OneDrive",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.backup && !d.files_on_demand && !d.silent) out.empty = "Set at least one value.";
    if (d.backup) {
      if (!GUID_RE.test(d.tenant_id)) out.tenant_id = "Enter the tenant ID: a GUID such as 11111111-2222-3333-4444-555555555555.";
      if (!d.folders.length) out.folders = "Choose at least one folder.";
    }
    return out;
  },
  conflictKeys: (d) => [...(d.backup ? ["onedrive:folder_backup"] : []), ...(d.files_on_demand ? ["onedrive:files_on_demand"] : []), ...(d.silent ? ["onedrive:silent_account_config"] : [])],
  Fields: OneDriveFields,
};

// ---------------------------------------------------------------- Office (16.31)

type PvKey = (typeof PROTECTED_VIEW)[number]["key"];
export type OfficeDraft = { apps: string[]; macros: string; vba: string; pv: Record<PvKey, string>; channel: string; skip_admins: boolean };
const PV_APPS = ["word", "excel", "powerpoint"];
const userSet = (d: OfficeDraft) => !!(d.macros || d.vba || Object.values(d.pv).some(Boolean));

function OfficeFields({ draft: d, set, problems }: PartFieldsProps<OfficeDraft>) {
  const patch = (p: Partial<OfficeDraft>) => set((x) => ({ ...x, ...p }));
  return (
    <div className="space-y-4">
      <Field label="Apps" error={problems.apps} hint="The user settings below are written for each app chosen here. Office 2016 and later, and Microsoft 365 apps.">
        <div className="flex flex-wrap gap-4">
          {OFFICE_APPS.map((a) => (
            <Checkbox key={a.value} label={a.label} checked={d.apps.includes(a.value)}
              onChange={(on) => patch({ apps: on ? [...new Set([...d.apps, a.value])] : d.apps.filter((x) => x !== a.value) })} />
          ))}
        </div>
      </Field>
      <RowList title="For each user">
        <SettingRow label="Macros in files from the internet" help="Blocked: Office never runs macros in a file downloaded from the internet or received by email.">
          <LeaveSelect ariaLabel="Macros in files from the internet" value={d.macros} onChange={(macros) => patch({ macros })} choices={[{ value: "true", label: "Blocked" }, { value: "false", label: "Not blocked" }]} />
        </SettingRow>
        <SettingRow label="Other macros" help="What Office does with macros in other files. Allowing every macro is not offered.">
          <LeaveSelect ariaLabel="Other macros" value={d.vba} onChange={(vba) => patch({ vba })} choices={VBA_WARNINGS} />
        </SettingRow>
        {PROTECTED_VIEW.map((p) => (
          <SettingRow key={p.key} label={`Protected View: ${p.label.toLowerCase()}`} help="Opens such files read-only, with editing turned off until the user allows it. Word, Excel, and PowerPoint.">
            <LeaveSelect ariaLabel={`Protected View: ${p.label}`} value={d.pv[p.key]} onChange={(v) => patch({ pv: { ...d.pv, [p.key]: v } })} choices={[{ value: "true", label: "On" }, { value: "false", label: "Off" }]} />
          </SettingRow>
        ))}
      </RowList>
      <RowList title="For the device">
        <SettingRow label="Update channel" help="How often Microsoft 365 apps get new features. Applies at their next update check; not to Office installed from an MSI.">
          <LeaveSelect ariaLabel="Update channel" value={d.channel} onChange={(channel) => patch({ channel })} choices={UPDATE_CHANNELS} className="w-64" />
        </SettingRow>
      </RowList>
      {userSet(d) && (
        <Switch checked={d.skip_admins} onChange={(skip_admins) => patch({ skip_admins })} label="Leave administrators alone" help="Users in the device's local Administrators group keep their own settings." />
      )}
      <p className="text-[12.5px] text-ink-500">Each app picks up a change the next time it starts. Users cannot change these settings themselves.</p>
      {problems.empty && <p className="text-[13px] text-red-600">{problems.empty}</p>}
    </div>
  );
}

export const officeDef: PartDef<OfficeDraft> = {
  blank: () => ({ apps: ["word", "excel", "powerpoint"], macros: "true", vba: "disable_with_notification", pv: { internet_files: "true", attachments: "true", unsafe_locations: "true" }, channel: "", skip_admins: false }),
  draftOf: (s) => ({
    apps: s.apps ?? ["word", "excel", "powerpoint"], macros: boolText(s.block_internet_macros), vba: s.vba_warnings ?? "",
    pv: { internet_files: boolText(s.protected_view?.internet_files), attachments: boolText(s.protected_view?.attachments), unsafe_locations: boolText(s.protected_view?.unsafe_locations) },
    channel: s.update_channel ?? "", skip_admins: !!s.skip_admins,
  }),
  settingsOf: (d) => {
    const pv = Object.fromEntries(PROTECTED_VIEW.filter((p) => d.pv[p.key]).map((p) => [p.key, textBool(d.pv[p.key])]));
    return {
      apps: d.apps, ...(d.macros ? { block_internet_macros: textBool(d.macros) } : {}), ...(d.vba ? { vba_warnings: d.vba } : {}),
      ...(Object.keys(pv).length ? { protected_view: pv } : {}), ...(d.channel ? { update_channel: d.channel } : {}), ...(userSet(d) ? { skip_admins: d.skip_admins } : {}),
    };
  },
  labelOf: () => "Office security",
  problemsOf: (d) => {
    const out: Problems = {};
    if (!d.apps.length) out.apps = "Choose at least one app.";
    if (!userSet(d) && !d.channel) out.empty = "Set at least one value.";
    return out;
  },
  conflictKeys: (d) => [
    ...d.apps.flatMap((a) => [
      ...(d.macros ? [`office:${a}.block_internet_macros`] : []), ...(d.vba ? [`office:${a}.vba_warnings`] : []),
      ...(PV_APPS.includes(a) && Object.values(d.pv).some(Boolean) ? [`office:${a}.protected_view`] : []),
    ]),
    ...(d.channel ? ["office:update_channel"] : []),
  ],
  Fields: OfficeFields,
};
