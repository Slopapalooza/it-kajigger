// Software tab: installed software, one row per app (a Chocolatey package and the program it installed are one row),
// with Chocolatey install, uninstall, and replace, and which titles have a third-party update. A failed install or
// replace stays on the list as a red row (the app is missing, and after a replace its old copy is gone too), with
// Install again and Clear; a failed uninstall turns the app's own row red. Below the list: the device's IT folder and
// the library files it keeps.
import { ArrowUpCircle, Copy, Eraser, PackagePlus, PackageSearch, Replace, RotateCw, Trash2 } from "lucide-react";
import { useEffect, useMemo, useState, type FormEvent } from "react";
import { DataTable, type Column } from "@/components/table";
import { SoftwareName } from "@/components/SoftwareIcon";
import { Badge, Button, cx, EmptyState, Field, Input, Modal, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtBytes, fmtDate, plural } from "@/lib/format";
import { useCan, useInvalidate } from "@/lib/scope";
import type { ActionResult } from "../actions";
import { useAll, useLocalList } from "../lists";
import { ChocoPackageInput } from "../ChocoPackageInput";
import { Ago, dash } from "../parts";
import { PACKAGE_ID, patchStatusLabel, SOFTWARE_SOURCE_HELP, softwareSourceLabel as sourceLabel } from "../patchTerms";
import { programLabel, REPLACE_HELP, ReplaceDialog, sameVersion, type Program, type ReplacePlan } from "../ReplaceSoftware";
import {
  clearFailure, failureHeadline, FAILURES_KEY, fixFailure, POLICY_RETRY, retryFailure, useDeviceSoftwareFailures, type SoftwareFailure,
} from "../SoftwareFailures";
import type { DevicePatch } from "../types";
import { useDevice } from "./context";
import { DeviceLibraryCard } from "./Library";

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
  /** The last install, uninstall, or replace of this app's package failed (added here from the failures list). */
  failure?: SoftwareFailure;
};

/**
 * The inventory with the device's failures in it: a failed uninstall marks the app's row; a failed install or replace
 * (the package is missing) is a row of its own, first.
 */
function withFailures(items: Software[] | undefined, failures: SoftwareFailure[] | undefined): Software[] | undefined {
  if (!items || !failures?.length) return items;
  const rows = [...items];
  const missing: Software[] = [];
  for (const f of failures) {
    const i = f.action === "uninstall" ? rows.findIndex((s) => s.package_id?.toLowerCase() === f.package || s.includes?.includes(f.package)) : -1;
    if (i >= 0) rows[i] = { ...rows[i]!, failure: f };
    else {
      missing.push({
        name: f.name, version: null, publisher: null, install_date: null, source: null, package_id: f.package, size_bytes: null, icon_hash: null, failure: f,
      });
    }
  }
  return [...missing, ...rows];
}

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
  const canClear = useCan(["devices.run", "devices.manage"]);
  const fetched = useAll<Software>("rmm-device-software", `/rmm/devices/${device.id}/software`, {}, { refetchInterval: 30_000, limit: 5000 });
  const failures = useDeviceSoftwareFailures(device.id);
  const data = useMemo(() => withFailures(fetched.data, failures.data), [fetched.data, failures.data]);
  const failed = failures.data?.length ?? 0;
  const [twiceOnly, setTwiceOnly] = useState(false);
  const twice = useMemo(() => (fetched.data ?? []).filter((s) => s.duplicates?.length).length, [fetched.data]);
  const list = useLocalList({ ...fetched, data }, {
    text: (s) => [s.name, s.publisher, s.package_id, ...(s.includes ?? []), ...(s.duplicates ?? []).map((p) => p.name), ...(s.also ?? []).map((p) => p.name)].join(" "),
    filter: twiceOnly && twice ? (s) => !!s.duplicates?.length : undefined,
  });
  const [installing, setInstalling] = useState(false);
  const [replacing, setReplacing] = useState<Software | null>(null);
  const name = device.display_name || device.hostname;
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [busy, setBusy] = useState<string | null>(null);
  const started = (r: ActionResult) => {
    openJob(r.job_id);
    if (!r.online) toast(`${name} is offline. The job starts when it reconnects.`, "info");
    refresh();
  };
  /** Runs a failure's button: busy while it runs, then the failures list is fetched again. */
  const onFailure = async (key: string, fn: () => Promise<void>) => {
    setBusy(key);
    try {
      await fn();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
      invalidate(FAILURES_KEY);
    }
  };
  // Third-party updates the device still needs, by package ID; the same list (and cache) as the Patching tab.
  const patches = useAll<DevicePatch>("rmm-device-patches", "/rmm/patches", { device_id: device.id }, { refetchInterval: 15_000 });
  const updates = new Map((patches.data ?? []).filter((p) => p.kind === "software" && p.status !== "installed").map((p) => [p.update_id.toLowerCase(), p]));
  const updateFor = (s: Software) => (s.package_id ? updates.get(s.package_id.toLowerCase()) : undefined);

  /** What can be done about a failed install, uninstall, or replace: fix Chocolatey, try again, see the job, or clear it. */
  const failureActions = (f: SoftwareFailure) => (
    <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
      {canRun && f.fix_package && (
        <Button
          size="sm" icon={ArrowUpCircle} loading={busy === `fix:${f.job_id}`}
          title={`Updates ${f.fix_package}, which puts Chocolatey's packages on this device back in step`}
          onClick={() => void onFailure(`fix:${f.job_id}`, async () => started(await fixFailure(f)))}
        >
          Update {f.fix_package}
        </Button>
      )}
      {canRun && (
        <Button
          size="sm" icon={RotateCw} loading={busy === `retry:${f.job_id}`}
          variant={f.fix_package ? "ghost" : undefined}
          onClick={() => void onFailure(`retry:${f.job_id}`, async () => started(await retryFailure(f)))}
        >
          {f.action === "uninstall" ? "Try again" : "Install again"}
        </Button>
      )}
      <Button size="sm" variant="ghost" onClick={() => openJob(f.job_id)}>View job</Button>
      {canClear && (
        <Button
          size="sm" variant="ghost" icon={Eraser} loading={busy === `clear:${f.job_id}`}
          title="Takes it off this list; the job stays in the job history"
          onClick={() => void onFailure(`clear:${f.job_id}`, async () => {
            await clearFailure(f);
            toast(`${f.name}: failure cleared from the list`);
          })}
        >
          Clear
        </Button>
      )}
    </div>
  );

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
          {s.failure && (
            <div className="mt-1 max-w-2xl min-w-72 pl-6">
              <p className="text-[12.5px] leading-snug text-red-800">
                <span className="font-medium">{failureHeadline(s.failure)}</span> <Ago ts={s.failure.failed_at} />. {s.failure.reason}
                {s.failure.source === "policy" && <span className="text-red-700/80"> {POLICY_RETRY}</span>}
              </p>
              {/* The fix sits under the failure, so the row's own action column keeps its width. */}
              {failureActions(s.failure)}
            </div>
          )}
        </div>
      ),
    },
    { key: "publisher", header: "Publisher", className: "hidden xl:table-cell", cell: (s) => s.publisher ?? dash },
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
    // The device page leaves the table less room than the Software inventory page: these two show only on wide screens.
    { key: "install_date", header: "Installed", className: "hidden 2xl:table-cell", cell: (s) => (s.install_date ? <span className="whitespace-nowrap tabular-nums">{fmtDate(s.install_date)}</span> : dash) },
    { key: "size_bytes", header: "Size", className: "hidden 2xl:table-cell", cell: (s) => (s.size_bytes ? <span className="whitespace-nowrap tabular-nums">{fmtBytes(s.size_bytes)}</span> : dash) },
    {
      key: "source", header: "Source", help: SOFTWARE_SOURCE_HELP,
      cell: (s) => (!s.source && s.failure ? (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <Badge tone="red">Not installed</Badge>
          <code className="text-[12px] text-ink-500">{s.package_id}</code>
        </span>
      ) : s.source ? (
        <span className="inline-flex flex-wrap items-center gap-1.5">
          <Badge tone={s.source === "choco" ? "blue" : "gray"}>{sourceLabel[s.source] ?? s.source}</Badge>
          {s.package_id && s.package_id.toLowerCase() !== s.name.toLowerCase() && <code className="text-[12px] text-ink-500">{s.package_id}</code>}
          {!!s.includes?.length && <span className="text-[12px] text-ink-400" title={`Also installed with it: ${s.includes.join(", ")}`}>+ {s.includes.join(", ")}</span>}
        </span>
      ) : dash),
    },
    ...(canRun ? [{
      key: "actions", header: "", className: "text-right",
      // A row with a failure has its buttons under the failure; Uninstall is icon-only below 2xl.
      cell: (s: Software) => (s.failure && !s.source ? null : (
        <span className="inline-flex justify-end gap-1.5 whitespace-nowrap">
          {s.replace && (
            <Button size="sm" icon={Replace} variant={s.duplicates?.length ? undefined : "ghost"} onClick={() => setReplacing(s)} title={REPLACE_HELP}>
              Replace
            </Button>
          )}
          {/* Uninstall goes through Chocolatey, so only Chocolatey packages offer it (a Store app has a package ID of its own). */}
          {s.source === "choco" && s.package_id && (
            <Button
              size="sm" icon={Trash2} title="Uninstall" aria-label="Uninstall"
              onClick={() => void act("software_uninstall", { package: s.package_id }, { ask: { title: `Uninstall ${s.name}?`, message: <>The Chocolatey package <code>{s.package_id}</code> is removed from this device.</>, confirmLabel: "Uninstall", danger: true } })}
            >
              <span className="max-2xl:hidden">Uninstall</span>
            </Button>
          )}
        </span>
      )),
    } satisfies Column<Software>] : []),
  ];

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        rowKey={(s) => (!s.source && s.failure ? `failed:${s.failure.job_id}` : `${s.name}|${s.version}|${s.source}`)}
        rowClassName={(s) => (s.failure ? "bg-red-50/70" : undefined)}
        dense
        searchPlaceholder="Search installed software…"
        toolbar={
          <span className="inline-flex items-center gap-2">
            <span className="text-[13px] text-ink-500 tabular-nums">{list.total} {list.total === 1 ? "title" : "titles"}</span>
            {failed > 0 && <Badge tone="red">{plural(failed, "failed change", "failed changes")}</Badge>}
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
      <div className="mt-4"><DeviceLibraryCard /></div>
      <InstallDialog open={installing} onClose={() => setInstalling(false)} />
      <ReplaceDialog
        deviceId={device.id}
        deviceName={name}
        plan={replacing?.replace ?? null}
        onClose={() => setReplacing(null)}
        onStarted={started}
      />
    </>
  );
}
