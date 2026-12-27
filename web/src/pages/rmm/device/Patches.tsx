// Patching tab: every Windows and third-party update the device needs or has, with the same columns, badges, and
// actions as the Patching page, plus the device's install windows.
import { Check, Download, RefreshCcw, RotateCcw, ScanSearch, TriangleAlert, X } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link } from "react-router";
import { SoftwareName } from "@/components/SoftwareIcon";
import { DataTable, type Column } from "@/components/table";
import { Badge, Button, EmptyState, useFeedback } from "@/components/ui";
import { fmtBytes, fmtDate, plural } from "@/lib/format";
import { useCan, useScope } from "@/lib/scope";
import { describeSchedule } from "@/pages/automation/ScheduleEditor";
import { decidePatches, errorMessage } from "../actions";
import { ChocoProblem, useChocoProblem } from "../ChocoProblem";
import { useAll, useLocalList, useParam } from "../lists";
import { Ago, Banner, Chips, dash, LabelBadge, SeverityBadge } from "../parts";
import { scanNotices, updatesKnown } from "../patchScans";
import {
  autoApproveNote, autoApproveTip, decidedBy, failedTriesNote, OPTIONAL_ONE, PATCH_STATUS_HELP, PATCH_STATUSES, patchActionLabel, patchCategoryLabel, patchStatusLabel, patchStatusTone,
  RESTART_REQUIRED, SEVERITY_HELP, updateKindLabel, updateKindShort, updateKindTone,
} from "../patchTerms";
import type { DevicePatch } from "../types";
import { useDevice } from "./context";
import { policySection, sectionPolicy, useDevicePolicy } from "./policy";
import { FailureNote, useUpdateFailures } from "./UpdateFailures";

type Decision = "approve" | "reject" | "reset";
const decided: Record<Decision, string> = { approve: "approved", reject: "rejected", reset: "reset to pending" };

export default function PatchesTab() {
  const { device, act, refresh } = useDevice();
  // Approve, reject, and reset go through /rmm/patches (devices.manage); scanning and installing are device actions (devices.run).
  const canDecide = useCan("devices.manage");
  const canRun = useCan("devices.run");
  const { toast } = useFeedback();
  const [status, setStatus] = useParam("status");
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const [busy, setBusy] = useState<number | "bulk" | null>(null);
  const all = useAll<DevicePatch>("rmm-device-patches", "/rmm/patches", { device_id: device.id }, { refetchInterval: 15_000 });
  const list = useLocalList(all, {
    filter: (p) => !status || p.status === status,
    text: (p) => `${p.title} ${p.kb ?? ""} ${patchCategoryLabel(p.category) ?? ""} ${p.update_id} ${updateKindLabel[p.kind]}`,
  });
  const failures = useUpdateFailures(device.id, device.os_family === "windows");
  const failureOf = new Map((failures.data?.items ?? []).map((u) => [u.id, u]));
  const rows = all.data ?? [];
  const counts = Object.fromEntries(PATCH_STATUSES.map((s) => [s, rows.filter((p) => p.status === s).length]));

  // Installed updates take no decision (the server skips them), so they are kept out of the selection: ticking one, or
  // ticking every row, selects only the rows a bulk action can change.
  const installed = new Set(rows.filter((p) => p.status === "installed").map((p) => p.id as string | number));
  const selectable = list.rows.filter((p) => !installed.has(p.id)).map((p) => p.id as string | number);
  const select = (next: Set<string | number>) => {
    const kept = new Set([...next].filter((k) => !installed.has(k)));
    // The header box ticks every row; when every row it can tick already is, treat the click as "clear".
    const allOn = selectable.length > 0 && selectable.every((k) => selected.has(k));
    setSelected(allOn && next.size === list.rows.length ? new Set() : kept);
  };
  const picked = rows.filter((p) => selected.has(p.id));
  const pickedApproved = picked.filter((p) => p.status === "approved");

  const decide = async (action: Decision, ids: number[], one?: DevicePatch) => {
    setBusy(one ? one.id : "bulk");
    try {
      const res = await decidePatches({ action, ids });
      toast(one ? `${one.title}: ${decided[action]}` : `${plural(res.updated, "update")} ${decided[action]}`);
      if (!one) setSelected(new Set());
      refresh();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const installNow = async (ids: number[], one?: DevicePatch) => {
    setBusy(one ? one.id : "bulk");
    const res = await act("patch_install", { ids }, { done: one ? `Installing ${one.title}` : `Installing ${plural(ids.length, "update")}` });
    setBusy(null);
    if (res && !one) setSelected(new Set());
  };

  const columns: Column<DevicePatch>[] = [
    {
      key: "title", header: "Update", sort: true,
      cell: (p) => (
        <div className="max-w-xl min-w-56">
          <UpdateTitle p={p} />
          {failureOf.has(p.id) && p.status !== "installed" && p.status !== "rejected" ? <FailureNote update={failureOf.get(p.id)!} data={failures.data!} />
            : p.status === "failed" && <div className="mt-1 rounded bg-red-50 px-2 py-1 text-[12.5px] text-red-800">{p.error || "The installer did not report a reason."}</div>}
          {failedTriesNote(p) && <div className="mt-1 text-[12px] text-ink-500">{failedTriesNote(p)}</div>}
          {/* Here rather than under the status, as the failed tries are: the status column stays narrow enough at 1024. */}
          {autoApproveNote(p) && <div className="mt-1 text-[12px] text-ink-500" title={autoApproveTip(p)}>{autoApproveNote(p)}</div>}
        </div>
      ),
    },
    { key: "kind", header: "Type", sort: true, cell: (p) => <Badge tone={updateKindTone[p.kind]}>{updateKindShort[p.kind]}</Badge> },
    { key: "rated_severity", header: "Severity", sort: true, help: SEVERITY_HELP, cell: (p) => (p.kind === "os" ? <SeverityBadge update={p} /> : dash) },
    { key: "released_at", header: "Released", className: "hidden min-[1400px]:table-cell", sort: true, cell: (p) => (p.released_at ? <span className="whitespace-nowrap tabular-nums">{fmtDate(p.released_at)}</span> : dash) },
    {
      key: "status", header: "Status", sort: true, help: PATCH_STATUS_HELP,
      cell: (p) => {
        const by = p.status === "installed" ? (p.installed_at ? <Ago ts={p.installed_at} /> : null) : decidedBy(p.status, p.decided_by);
        return (
          <div className="whitespace-nowrap">
            <LabelBadge value={p.status} tones={patchStatusTone} labels={patchStatusLabel} />
            {by && <div className="mt-0.5 text-[12px] text-ink-500">{by}</div>}
          </div>
        );
      },
    },
    ...(canDecide || canRun ? [{
      key: "actions", header: "", className: "text-right",
      cell: (p: DevicePatch) => (
        <RowActions
          p={p} canDecide={canDecide} canRun={canRun} busy={busy === p.id}
          onDecide={(a) => void decide(a, [p.id], p)} onInstall={() => void installNow([p.id], p)}
        />
      ),
    } satisfies Column<DevicePatch>] : []),
  ];

  const summary = device.patch_summary;
  const chocoProblem = useChocoProblem();
  const notices = scanNotices(summary, rows.filter((p) => p.kind === "software" && p.status !== "installed").length, chocoProblem);
  const known = updatesKnown(summary) && !notices.length && !chocoProblem;

  return (
    <>
      <ChocoProblem />
      {notices.map((n) => (
        <Banner key={n.kind} tone="yellow" icon={TriangleAlert}>
          {n.text}{n.reason && <> Reason: {n.reason}</>}{" "}
          {n.since ? <>Last full search: <Ago ts={n.since} />.</> : "No full search has finished yet."}
        </Banner>
      ))}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <Chips
          value={status}
          onChange={(v) => { setStatus(v); setSelected(new Set()); }}
          options={[
            { id: "", label: "All", count: all.data?.length ?? null },
            ...PATCH_STATUSES.map((s) => ({ id: s, label: patchStatusLabel[s]!, count: all.data ? counts[s] : null, tone: s === "failed" ? "red" as const : undefined })),
          ]}
        />
        <div className="text-[12.5px] text-ink-500">
          Last full scan <Ago ts={summary?.last_scan_at} empty="never" /> · last install <Ago ts={summary?.last_install_at} empty="never" />
        </div>
      </div>
      <DataTable
        columns={columns}
        list={list}
        searchPlaceholder="Search title, KB, or package…"
        selected={canDecide ? selected : undefined}
        onSelect={canDecide ? select : undefined}
        bulk={
          <>
            {canRun && pickedApproved.length > 0 && (
              <Button size="sm" variant="primary" icon={Download} disabled={busy !== null} onClick={() => void installNow(pickedApproved.map((p) => p.id))}>
                {patchActionLabel.installNow}{pickedApproved.length < picked.length ? ` (${pickedApproved.length})` : ""}
              </Button>
            )}
            <Button size="sm" icon={Check} disabled={busy !== null} onClick={() => void decide("approve", picked.map((p) => p.id))}>{patchActionLabel.approve}</Button>
            <Button size="sm" icon={X} disabled={busy !== null} onClick={() => void decide("reject", picked.map((p) => p.id))}>{patchActionLabel.reject}</Button>
            <Button size="sm" icon={RotateCcw} disabled={busy !== null} onClick={() => void decide("reset", picked.map((p) => p.id))}>{patchActionLabel.reset}</Button>
          </>
        }
        actions={canRun && (
          <>
            <Button icon={ScanSearch} onClick={() => void act("patch_scan")}><span className="max-sm:hidden">{patchActionLabel.scan}</span><span className="sm:hidden">Scan</span></Button>
            <Button
              variant="primary" icon={Download} disabled={!device.patches_approved}
              title={device.patches_approved ? undefined : "No approved updates are waiting to install"}
              onClick={() => void act("patch_install", {}, {
                ask: { title: `Install ${plural(device.patches_approved, "approved update")} now?`, message: "Installation starts right away instead of waiting for the install window. The device may restart if its policy allows it.", confirmLabel: patchActionLabel.installNow },
                done: "Installing approved updates",
              })}
            >
              <span className="max-sm:hidden">{patchActionLabel.installApproved}</span><span className="sm:hidden">Install approved</span>
            </Button>
          </>
        )}
        empty={
          <EmptyState icon={RefreshCcw} title={status || list.q ? "No updates match" : known ? "Up to date" : "Not known"}>
            {status || list.q ? null : known ? "Nothing was missing at the last scan." : summary?.last_scan_at ? "The last scan was not complete, or it is too old to rely on." : "This device has not completed a scan yet."}
          </EmptyState>
        }
      />
      <InstallWindows />
    </>
  );
}

/** Title, then KB or package ID, category, size, and flags; the same line as on the Patching page. */
function UpdateTitle({ p }: { p: DevicePatch }) {
  if (p.kind === "software") {
    return (
      <SoftwareName name={p.title} packageId={p.update_id}>
        <span className="min-w-0">
          <span className="block font-medium text-ink-900">{p.title}</span>
          <span className="block text-[12px] text-ink-500">
            {p.update_id.toLowerCase() !== p.title.toLowerCase() && <><code>{p.update_id}</code> · </>}
            {p.new_version && <span className="tabular-nums">{p.current_version ?? "?"} → {p.new_version}</span>}
          </span>
        </span>
      </SoftwareName>
    );
  }
  const meta = [p.kb, patchCategoryLabel(p.category), p.size_bytes ? fmtBytes(p.size_bytes) : null, p.optional ? OPTIONAL_ONE : null, p.reboot_required ? RESTART_REQUIRED : null];
  return (
    <>
      <div className="font-medium text-ink-900">{p.title}</div>
      <div className="text-[12px] text-ink-500">{meta.filter(Boolean).join(" · ")}</div>
    </>
  );
}

/** The decisions that would change something, as on the Patching page's device list. Icon-only below 1536px, where the
 * device page leaves the table less room than the Patching page. */
function RowActions({ p, canDecide, canRun, busy, onDecide, onInstall }: {
  p: DevicePatch; canDecide: boolean; canRun: boolean; busy: boolean; onDecide: (a: Decision) => void; onInstall: () => void;
}) {
  if (p.status === "installed") return null;
  const label = (text: string) => ({ "aria-label": text, title: text, children: <span className="max-2xl:hidden">{text}</span> });
  return (
    <div className="flex justify-end gap-1.5">
      {canRun && p.status === "approved" && <Button size="sm" variant="primary" icon={Download} loading={busy} onClick={onInstall} {...label(patchActionLabel.installNow)} />}
      {canDecide && p.status !== "approved" && (
        <Button size="sm" icon={Check} disabled={busy} onClick={() => onDecide("approve")} {...label(p.status === "failed" ? patchActionLabel.approveAgain : patchActionLabel.approve)} />
      )}
      {canDecide && p.status !== "rejected" && <Button size="sm" icon={X} disabled={busy} onClick={() => onDecide("reject")} {...label(patchActionLabel.reject)} />}
    </div>
  );
}

/** When this device installs approved updates, and the policy that says so. */
function InstallWindows() {
  const { device } = useDevice();
  const scope = useScope();
  const policy = useDevicePolicy(device.id);
  const cfg = policy.data?.config;
  if (!cfg) return null;
  const line = (section: "patching" | "third-party", key: "patching" | "third_party", schedule: unknown): ReactNode => {
    const from = sectionPolicy(policy.data, key);
    const on = !!cfg[key]?.enabled;
    return (
      <span>
        {updateKindLabel[key === "patching" ? "os" : "software"]}: {on ? describeSchedule(schedule as never) : "off"}
        {from && <> (<Link className="font-medium text-brand-700 hover:underline" to={scope.to(policySection(from.id, section))}>{from.name}</Link>)</>}
      </span>
    );
  };
  return (
    <p className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-[12.5px] text-ink-500">
      <span className="font-medium text-ink-600">Install window</span>
      {line("patching", "patching", cfg.patching?.install_schedule)}
      {line("third-party", "third_party", cfg.third_party?.schedule)}
    </p>
  );
}
