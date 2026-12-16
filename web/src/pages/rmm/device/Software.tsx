// Software tab: installed software, one row per app (a Chocolatey package and the program it installed are one row),
// with Chocolatey install, uninstall, and replace, and which titles have a third-party update.
import { ArrowUpCircle, Copy, PackagePlus, PackageSearch, Replace, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { DataTable, type Column } from "@/components/table";
import { SoftwareName } from "@/components/SoftwareIcon";
import { Badge, Button, cx, EmptyState, Field, Input, Modal, useFeedback } from "@/components/ui";
import { fmtBytes, fmtDate, plural } from "@/lib/format";
import { useCan } from "@/lib/scope";
import { useAll, useLocalList } from "../lists";
import { ChocoPackageInput } from "../ChocoPackageInput";
import { dash } from "../parts";
import { PACKAGE_ID, patchStatusLabel, SOFTWARE_SOURCE_HELP, softwareSourceLabel as sourceLabel } from "../patchTerms";
import { programLabel, REPLACE_HELP, ReplaceDialog, sameVersion, type Program, type ReplacePlan } from "../ReplaceSoftware";
import { DeviceSoftwareFailures } from "../SoftwareFailures";
import type { DevicePatch } from "../types";
import { useDevice } from "./context";

type Software = {
  name: string; version: string | null; publisher: string | null; install_date: string | null; source: string | null; package_id: string | null;
  size_bytes: number | null; icon_hash: string | null;
  /** A Chocolatey package on the device installed this program (package_id names it). */
  managed?: boolean; package_version?: string | null;
  /** Packages folded into this row (the package's .install variant, Chocolatey's extensions). */
  includes?: string[];
  /** Other installs of the same app; Replace removes them. */
  duplicates?: Program[];
  /** The same package's program for another architecture. */
  also?: Program[];
  replace?: ReplacePlan | null;
};

function InstallDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { device, act } = useDevice();
  const [pkg, setPkg] = useState("");
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) { setPkg(""); setVersion(""); }
  }, [open]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const res = await act("software_install", { package: pkg.trim(), ...(version.trim() ? { version: version.trim() } : {}) });
    setBusy(false);
    if (res) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Install package"
      description={`Target: ${device.display_name || device.hostname}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={PackagePlus} type="submit" form="install-form" loading={busy} disabled={!pkg.trim()}>Install</Button>
        </>
      }
    >
      <form id="install-form" onSubmit={submit} className="space-y-3.5">
        <Field label={PACKAGE_ID} required hint="Pick a common package or search the Chocolatey community repository. Any package ID can be typed.">
          <ChocoPackageInput required autoFocus value={pkg} onChange={setPkg} clientId={device.client_id} />
        </Field>
        <Field label="Version" hint="Leave empty to install the latest version.">
          <Input className="font-mono" value={version} onChange={(e) => setVersion(e.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}

export default function SoftwareTab() {
  const { device, act, goToTab, openJob, refresh } = useDevice();
  // Installing, uninstalling, and replacing are device actions, which need devices.run.
  const canRun = useCan("devices.run");
  const fetched = useAll<Software>("rmm-device-software", `/rmm/devices/${device.id}/software`, {}, { refetchInterval: 30_000, limit: 5000 });
  const [twiceOnly, setTwiceOnly] = useState(false);
  const twice = useMemo(() => (fetched.data ?? []).filter((s) => s.duplicates?.length).length, [fetched.data]);
  const list = useLocalList(fetched, {
    text: (s) => [s.name, s.publisher, s.package_id, ...(s.includes ?? []), ...(s.duplicates ?? []).map((p) => p.name), ...(s.also ?? []).map((p) => p.name)].join(" "),
    filter: twiceOnly && twice ? (s) => !!s.duplicates?.length : undefined,
  });
  const [installing, setInstalling] = useState(false);
  const [replacing, setReplacing] = useState<Software | null>(null);
  const name = device.display_name || device.hostname;
  const { toast } = useFeedback();
  // Third-party updates the device still needs, by package ID; the same list (and cache) as the Patching tab.
  const patches = useAll<DevicePatch>("rmm-device-patches", "/rmm/patches", { device_id: device.id }, { refetchInterval: 15_000 });
  const updates = new Map((patches.data ?? []).filter((p) => p.kind === "software" && p.status !== "installed").map((p) => [p.update_id.toLowerCase(), p]));
  const updateFor = (s: Software) => (s.package_id ? updates.get(s.package_id.toLowerCase()) : undefined);

  const columns: Column<Software>[] = [
    {
      key: "name", header: "Name",
      cell: (s) => (
        <div className="min-w-0">
          <SoftwareName name={s.name} publisher={s.publisher} packageId={s.package_id} iconHash={s.icon_hash} className="font-medium text-ink-900" />
          {!!s.duplicates?.length && (
            <div className="mt-0.5 flex items-start gap-1.5 pl-6 text-[12px] text-amber-800">
              <Copy className="mt-px size-3.5 shrink-0" />
              <span>Also installed: <span className="tabular-nums">{s.duplicates.map(programLabel).join(", ")}</span></span>
            </div>
          )}
          {!!s.also?.length && <div className="mt-0.5 pl-6 text-[12px] text-ink-500">With {s.also.map((p) => p.name).join(", ")}</div>}
        </div>
      ),
    },
    { key: "publisher", header: "Publisher", wide: true, cell: (s) => s.publisher ?? dash },
    {
      key: "version", header: "Version",
      cell: (s) => {
        const u = updateFor(s);
        return (
          <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5">
            {s.version ? <span className="tabular-nums">{s.version}</span> : dash}
            {s.managed && s.package_version && !sameVersion(s.version, s.package_version) && (
              <span
                className="text-[12px] whitespace-nowrap text-ink-500 tabular-nums"
                title="The version the Chocolatey package last installed. A program that updates itself can be ahead of it, and one that finishes updating when it restarts can be behind it."
              >
                package {s.package_version}
              </span>
            )}
            {u?.new_version && (
              <button
                type="button"
                className="inline-flex items-center gap-1 text-[12px] font-medium whitespace-nowrap text-brand-700 hover:underline"
                title={`Third-party update: ${patchStatusLabel[u.status] ?? u.status}`}
                onClick={() => goToTab("patches", u.status === "failed" ? { status: "failed" } : {})}
              >
                <ArrowUpCircle className="size-3.5" />{u.new_version}
              </button>
            )}
          </span>
        );
      },
    },
    { key: "install_date", header: "Installed", wide: true, cell: (s) => (s.install_date ? <span className="whitespace-nowrap tabular-nums">{fmtDate(s.install_date)}</span> : dash) },
    { key: "size_bytes", header: "Size", wide: true, cell: (s) => (s.size_bytes ? <span className="whitespace-nowrap tabular-nums">{fmtBytes(s.size_bytes)}</span> : dash) },
    {
      key: "source", header: "Source", help: SOFTWARE_SOURCE_HELP,
      cell: (s) => (s.source ? (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <Badge tone={s.source === "choco" ? "blue" : "gray"}>{sourceLabel[s.source] ?? s.source}</Badge>
          {s.package_id && s.package_id.toLowerCase() !== s.name.toLowerCase() && <code className="text-[12px] text-ink-500">{s.package_id}</code>}
          {!!s.includes?.length && <span className="text-[12px] text-ink-400" title={`Also installed with it: ${s.includes.join(", ")}`}>+ {s.includes.join(", ")}</span>}
        </span>
      ) : dash),
    },
    ...(canRun ? [{
      key: "actions", header: "", className: "w-56 text-right",
      cell: (s: Software) => (
        <span className="inline-flex justify-end gap-1.5">
          {s.replace && (
            <Button size="sm" icon={Replace} variant={s.duplicates?.length ? undefined : "ghost"} onClick={() => setReplacing(s)} title={REPLACE_HELP}>
              Replace
            </Button>
          )}
          {/* Uninstall goes through Chocolatey, so only Chocolatey packages offer it (a Store app has a package ID of its own). */}
          {s.source === "choco" && s.package_id && (
            <Button
              size="sm" icon={Trash2}
              onClick={() => void act("software_uninstall", { package: s.package_id }, { ask: { title: `Uninstall ${s.name}?`, message: <>The Chocolatey package <code>{s.package_id}</code> is removed from this device.</>, confirmLabel: "Uninstall", danger: true } })}
            >
              Uninstall
            </Button>
          )}
        </span>
      ),
    } satisfies Column<Software>] : []),
  ];

  return (
    <>
      <DeviceSoftwareFailures
        deviceId={device.id}
        canRun={canRun}
        openJob={openJob}
        onStarted={(r) => {
          openJob(r.job_id);
          if (!r.online) toast(`${name} is offline. The job starts when it reconnects.`, "info");
          refresh();
        }}
      />
      <DataTable
        columns={columns}
        list={list}
        rowKey={(s) => `${s.name}|${s.version}|${s.source}`}
        dense
        searchPlaceholder="Search installed software…"
        toolbar={
          <span className="inline-flex items-center gap-2">
            <span className="text-[13px] text-ink-500 tabular-nums">{list.total} {list.total === 1 ? "title" : "titles"}</span>
            {twice > 0 && (
              <button
                type="button"
                aria-pressed={twiceOnly}
                onClick={() => setTwiceOnly((v) => !v)}
                className={cx("inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[12.5px] font-medium",
                  twiceOnly ? "border-amber-300 bg-amber-100 text-amber-900" : "border-amber-200 bg-amber-50 text-amber-800 hover:bg-amber-100")}
              >
                <Copy className="size-3.5" />{plural(twice, "app")} installed twice
              </button>
            )}
          </span>
        }
        actions={canRun && <Button variant="primary" icon={PackagePlus} onClick={() => setInstalling(true)}>Install package</Button>}
        empty={<EmptyState icon={PackageSearch} title={list.q ? "No software matches" : "No software reported yet"}>{list.q ? null : "The list fills in after the agent's next inventory."}</EmptyState>}
      />
      <InstallDialog open={installing} onClose={() => setInstalling(false)} />
      <ReplaceDialog
        deviceId={device.id}
        deviceName={name}
        plan={replacing?.replace ?? null}
        onClose={() => setReplacing(null)}
        onStarted={(r) => {
          openJob(r.job_id);
          if (!r.online) toast(`${name} is offline. The job starts when it reconnects.`, "info");
          refresh();
        }}
      />
    </>
  );
}
