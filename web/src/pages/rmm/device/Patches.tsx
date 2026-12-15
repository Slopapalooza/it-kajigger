// Patches tab: every OS and software update the device needs or has, with approval and install controls.
import { Check, Download, RefreshCcw, RotateCcw, ScanSearch, X } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, EmptyState, useFeedback } from "@/components/ui";
import { fmtBytes, fmtDate, plural } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { describeSchedule } from "@/pages/automation/ScheduleEditor";
import { decidePatches, errorMessage } from "../actions";
import { useAll, useLocalList, useParam } from "../lists";
import { Ago, Chips, dash, LabelBadge } from "../parts";
import { patchCategoryLabel, patchSeverityTone, patchStatusLabel, patchStatusTone } from "../patchTerms";
import type { DevicePatch } from "../types";
import { useDevice } from "./context";
import { policySection, sectionPolicy, useDevicePolicy } from "./policy";

const STATUSES = ["pending", "approved", "failed", "installed", "rejected"] as const;

export default function PatchesTab() {
  const { device, act, refresh } = useDevice();
  // Approve, reject, and reset go through /rmm/patches (devices.manage); scanning and installing are device actions (devices.run).
  const canDecide = useCan("devices.manage");
  const canRun = useCan("devices.run");
  const { toast } = useFeedback();
  const scope = useScope();
  const policy = useDevicePolicy(device.id);
  const patchPolicy = sectionPolicy(policy.data, "patching");
  const [status, setStatus] = useParam("status");
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [busy, setBusy] = useState(false);
  const all = useAll<DevicePatch>("rmm-device-patches", "/rmm/patches", { device_id: device.id }, { refetchInterval: 15_000 });
  const list = useLocalList(all, {
    filter: (p) => !status || p.status === status,
    text: (p) => `${p.title} ${p.kb ?? ""} ${p.category ?? ""} ${p.update_id}`,
  });
  const counts = Object.fromEntries(STATUSES.map((s) => [s, (all.data ?? []).filter((p) => p.status === s).length]));

  const decide = async (action: "approve" | "reject" | "reset") => {
    setBusy(true);
    try {
      const res = await decidePatches({ action, ids: [...selected].map(Number) });
      toast(`${plural(res.updated, "patch", "patches")} ${action === "approve" ? "approved" : action === "reject" ? "rejected" : "reset to pending"}`);
      setSelected(new Set());
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const columns: Column<DevicePatch>[] = [
    {
      key: "title", header: "Update", sort: true,
      cell: (p) => (
        <div className="max-w-xl min-w-56">
          <div className="font-medium text-ink-900">{p.title}</div>
          <div className="text-[12px] text-ink-500">
            {[p.kb, patchCategoryLabel(p.category), p.optional ? "Optional" : null, p.reboot_required ? "Restart required" : null].filter(Boolean).join(" · ")}
          </div>
          {p.status === "failed" && <div className="mt-1 rounded bg-red-50 px-2 py-1 text-[12.5px] text-red-800">{p.error || "The installer did not report a reason."}</div>}
        </div>
      ),
    },
    { key: "kind", header: "Type", sort: true, cell: (p) => <Badge tone={p.kind === "os" ? "gray" : "blue"}>{p.kind === "os" ? "OS" : "Software"}</Badge> },
    { key: "severity", header: "Severity", sort: true, cell: (p) => <LabelBadge value={p.severity} tones={patchSeverityTone} /> },
    {
      key: "version", header: "Version / size", wide: true,
      cell: (p) => (p.new_version ? <span className="whitespace-nowrap tabular-nums">{p.current_version ?? "?"} → {p.new_version}</span> : p.size_bytes ? <span className="tabular-nums">{fmtBytes(p.size_bytes)}</span> : dash),
    },
    { key: "released_at", header: "Released", className: "hidden min-[1400px]:table-cell", sort: true, cell: (p) => (p.released_at ? <span className="whitespace-nowrap tabular-nums">{fmtDate(p.released_at)}</span> : dash) },
    {
      key: "status", header: "Status", sort: true,
      cell: (p) => (
        <div>
          <LabelBadge value={p.status} tones={patchStatusTone} labels={patchStatusLabel} />
          <div className="mt-0.5 text-[12px] text-ink-500">
            {p.status === "installed" && p.installed_at ? <Ago ts={p.installed_at} /> : p.decided_by && p.status !== "pending" ? `by ${p.decided_by === "rule" ? "approval rule" : p.decided_by}` : null}
          </div>
        </div>
      ),
    },
  ];

  const summary = device.patch_summary;
  return (
    <>
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <Chips
          value={status}
          onChange={(v) => { setStatus(v); setSelected(new Set()); }}
          options={[
            { id: "", label: "All", count: all.data?.length ?? null },
            ...STATUSES.map((s) => ({ id: s, label: patchStatusLabel[s]!, count: all.data ? counts[s] : null, tone: s === "failed" ? "red" as const : undefined })),
          ]}
        />
        <div className="text-[12.5px] text-ink-500">
          Last scan <Ago ts={summary?.last_scan_at} empty="never" /> · last install <Ago ts={summary?.last_install_at} empty="never" />
        </div>
      </div>
      <DataTable
        columns={columns}
        list={list}
        searchPlaceholder="Search updates…"
        selected={canDecide ? selected : undefined}
        onSelect={canDecide ? setSelected : undefined}
        bulk={
          <>
            <Button size="sm" variant="primary" icon={Check} disabled={busy} onClick={() => void decide("approve")}>Approve</Button>
            <Button size="sm" icon={X} disabled={busy} onClick={() => void decide("reject")}>Reject</Button>
            <Button size="sm" icon={RotateCcw} disabled={busy} onClick={() => void decide("reset")}>Reset to pending</Button>
          </>
        }
        actions={canRun && (
          <>
            <Button icon={ScanSearch} onClick={() => void act("patch_scan")}>Scan now</Button>
            <Button
              variant="primary" icon={Download} disabled={!device.patches_approved}
              title={device.patches_approved ? undefined : "No approved patches are waiting to install"}
              onClick={() => void act("patch_install", {}, {
                ask: { title: `Install ${plural(device.patches_approved, "approved patch", "approved patches")} now?`, message: "Installation starts right away instead of waiting for the policy's install window. The device may restart if its policy allows it.", confirmLabel: "Install now" },
                done: "Installing approved patches",
              })}
            >
              Install approved now
            </Button>
          </>
        )}
        empty={
          <EmptyState icon={RefreshCcw} title={status || list.q ? "No updates match" : "No updates found"}>
            {status || list.q ? null : `The device is up to date as of its last scan.${canRun ? " Use Scan now to check again." : ""}`}
          </EmptyState>
        }
      />
      {patchPolicy ? (
        <p className="mt-2 text-[12.5px] text-ink-500">
          {policy.data?.config.patching?.enabled
            ? <>Install window for approved Windows updates: {describeSchedule(policy.data!.config.patching.install_schedule)}. Set by </>
            : <>Windows patching is off in </>}
          <Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(patchPolicy.id, "patching"))}>{patchPolicy.name}</Link>.
        </p>
      ) : null}
    </>
  );
}
