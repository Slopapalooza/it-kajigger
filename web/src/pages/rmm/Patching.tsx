// Patching: one row per update across the fleet, approve or reject it everywhere, and the approval rules
// (Auto approve and Blocked) that decide updates before each policy does.
import { Check, Download, RefreshCcw, X } from "lucide-react";
import { useEffect, useState } from "react";
import { useSearchParams } from "react-router";
import { MultiFilter } from "@/components/MultiFilter";
import { SoftwareName, WindowsLogo } from "@/components/SoftwareIcon";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, Checkbox, Drawer, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Modal, PageHeader, useFeedback, type Tone } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { errorMessage } from "@/lib/api";
import { fmtDate, plural } from "@/lib/format";
import { useCan, useInvalidate, useScope } from "@/lib/scope";
import { decidePatches, deviceAction } from "./actions";
import { ChocoProblem } from "./ChocoProblem";
import { putParam, useAll, usePatchParams } from "./lists";
import { Ago, dash, DeviceLink, LabelBadge, SeverityBadge, TabBar } from "./parts";
import {
  autoApproveNote, autoApproveTip, decidedBy, failedTriesNote, OPTIONAL_ONE, PATCH_SEVERITIES, PATCH_STATUS_HELP, PATCH_STATUSES, patchActionLabel, patchCategoryLabel, patchStatusLabel,
  patchStatusTone, ruleTabLabel, SEVERITY_HELP, updateKindLabel, waitingNote,
} from "./patchTerms";
import { PatchRules, ScopePicker, scopeReady, type RuleScope } from "./PatchRules";
import type { DevicePatch, UpdateRow } from "./types";
import { causeText } from "./updateFailures";

/** How many devices are at each status, in the status order used everywhere. */
function StatusCounts({ u }: { u: UpdateRow }) {
  const waiting = waitingNote(u);
  return (
    <>
      <span className="inline-flex flex-wrap gap-1">
        {PATCH_STATUSES.filter((k) => u[k] > 0).map((k) => (
          <Badge key={k} tone={patchStatusTone[k] as Tone}><span className="tabular-nums">{u[k]}</span> {patchStatusLabel[k]!.toLowerCase()}</Badge>
        ))}
      </span>
      {waiting && <div className="mt-0.5 text-[12px] text-ink-500">{waiting}</div>}
    </>
  );
}

// A failed install counts on both sides: approving it again retries the install, rejecting it stops retries.
const toApprove = (u: UpdateRow) => u.pending + u.rejected + u.failed;
const toReject = (u: UpdateRow) => u.pending + u.approved + u.failed;

type Decision = { updates: UpdateRow[]; action: "approve" | "reject" };

function DecideDialog({ decision, onClose, onDone }: { decision: Decision | null; onClose: () => void; onDone?: () => void }) {
  const scope = useScope();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  // Approval rules are written with automation.edit; deciding the update itself needs only devices.manage.
  const canRule = useCan("automation.edit");
  const [makeRule, setMakeRule] = useState(false);
  const [ruleScope, setRuleScope] = useState<RuleScope>({ global: true, policy_ids: [] });
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => {
    if (decision) { setMakeRule(false); setRuleScope({ global: true, policy_ids: [] }); setNote(""); setError(null); }
  }, [decision]);
  const updates = decision?.updates ?? [];
  const u = updates.length === 1 ? updates[0] : undefined;
  const approve = decision?.action === "approve";
  // Devices the decision changes: approving skips devices already approved, rejecting skips those already rejected.
  const open = updates.reduce((n, x) => n + (approve ? toApprove(x) : toReject(x)), 0);
  const ruleTab = approve ? ruleTabLabel.approve : ruleTabLabel.reject;
  // "at <client>" only when the page shows one client of several (never in single company mode).
  const at = scope.client && scope.query.client_id ? ` at ${scope.client.name}` : "";

  const submit = async () => {
    if (!decision || !updates.length) return;
    setBusy(true);
    setError(null);
    const rule = makeRule ? { global: ruleScope.global, policy_ids: ruleScope.global ? [] : ruleScope.policy_ids, note: note.trim() } : undefined;
    let updated = 0, byRule = 0, done = 0;
    try {
      // One request per update, as the row buttons send; each also adds its own rule when asked.
      for (const x of updates) {
        const res = await decidePatches({ action: decision.action, update_id: x.update_id, kind: x.kind, client_id: scope.clientId, rule });
        updated += res.updated;
        byRule += res.rule_updated ?? 0;
        done++;
      }
      const more = byRule ? ` and ${plural(byRule, "more device")} by the ${updates.length === 1 ? "rule" : "rules"}` : "";
      const what = updates.length === 1 ? "" : `${plural(updates.length, "update")} `;
      toast(`${approve ? "Approved" : "Rejected"} ${what}on ${plural(updated, "device")}${more}${rule ? `; added to ${ruleTab}` : ""}`);
      invalidate("list", "rmm-", "nav-counts", "dashboard");
      onDone?.();
      onClose();
    } catch (e) {
      // Stop at the first failure; the updates before it are decided.
      setError(new Error(done ? `${errorMessage(e)} (${plural(done, "update")} of ${updates.length} ${approve ? "approved" : "rejected"} before this)` : errorMessage(e)));
      if (done) invalidate("list", "rmm-", "nav-counts", "dashboard");
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      open={!!decision}
      onClose={onClose}
      size="sm"
      title={updates.length > 1 ? `${approve ? "Approve" : "Reject"} ${updates.length} updates?` : approve ? "Approve this update?" : "Reject this update?"}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant={approve ? "primary" : "danger"} icon={approve ? Check : X} loading={busy} disabled={makeRule && !scopeReady(ruleScope)} onClick={submit}>
            {approve ? "Approve" : "Reject"}
          </Button>
        </>
      }
    >
      {updates.length > 0 && (
        <div className="space-y-3.5 text-sm text-ink-700">
          {u ? (
            <div>
              <p className="font-medium text-ink-900">{u.title}</p>
              {(u.kb || u.kind === "software") && <p className="text-[12.5px] text-ink-500 tabular-nums">{u.kb || u.update_id}</p>}
            </div>
          ) : (
            <ul className="max-h-40 space-y-1 overflow-y-auto rounded-md border border-ink-200 px-3 py-2 text-[13px]">
              {updates.map((x) => <li key={`${x.kind}:${x.update_id}`} className="truncate text-ink-900">{x.title}</li>)}
            </ul>
          )}
          <p>
            {u
              ? approve
                ? `The update is approved on ${plural(open, "device")} that still ${open === 1 ? "needs" : "need"} it${at}. It installs in each device's install window.`
                : `The update is rejected on ${plural(open, "device")}${at} and will not be installed there.`
              : approve
                ? `Each update is approved on the devices that still need it${at} (${plural(open, "device")} in all). They install in each device's install window.`
                : `Each update is rejected on ${plural(open, "device")} in all${at}, and will not be installed there.`}
          </p>
          {canRule && (
            <Checkbox
              checked={makeRule}
              onChange={setMakeRule}
              label={u ? `Add to ${ruleTab}` : `Add each to ${ruleTab}`}
              help={approve
                ? "Devices that need the update later are approved automatically."
                : "Devices that need the update later never install it."}
            />
          )}
          {canRule && makeRule && (
            <div className="space-y-3.5 pl-6">
              <ScopePicker value={ruleScope} onChange={setRuleScope} />
              <Field label="Note">
                <Input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder={approve ? "Optional" : "Optional, for example: breaks the label printers"} />
              </Field>
            </div>
          )}
          <ErrorNote error={error} />
        </div>
      )}
    </Modal>
  );
}

function UpdateDrawer({ update, onClose }: { update: UpdateRow | null; onClose: () => void }) {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  // Installing runs a job on the device, which needs devices.run like every other device action.
  const canRun = useCan("devices.run");
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState<number | null>(null);
  const rows = useAll<DevicePatch>("rmm-update-devices", "/rmm/patches", { ...scope.query, update_id: update?.update_id, kind: update?.kind }, { enabled: !!update, refetchInterval: 10_000 });

  const run = async (p: DevicePatch, fn: () => Promise<string>) => {
    setBusy(p.id);
    try {
      toast(await fn());
      invalidate("list", "rmm-", "nav-counts");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const decide = (p: DevicePatch, action: "approve" | "reject") =>
    run(p, async () => {
      await decidePatches({ action, ids: [p.id] });
      return `${action === "approve" ? "Approved" : "Rejected"} on ${p.device_name}`;
    });
  const install = (p: DevicePatch) =>
    run(p, async () => {
      const res = await deviceAction(p.device_id, "patch_install", { ids: [p.id] });
      // The install runs as its own job; look again once the agent has had time to report the result.
      for (const ms of [4000, 10_000]) setTimeout(() => invalidate("list", "rmm-", "nav-counts"), ms);
      return res.online ? `Installing on ${p.device_name}` : `${p.device_name} is offline; the update installs when it reconnects`;
    });

  return (
    <Drawer
      open={!!update}
      onClose={onClose}
      width="max-w-3xl"
      title={update?.title ?? ""}
      subtitle={update && (
        <span className="flex flex-wrap items-center gap-2">
          {update.kind === "os" ? (
            <>
              {update.kb && !update.title.includes(update.kb) && <span className="tabular-nums">{update.kb}</span>}
              <SeverityBadge update={update} />
              {patchCategoryLabel(update.category) && <span>{patchCategoryLabel(update.category)}</span>}
              {update.optional && <Badge tone="gray">{OPTIONAL_ONE}</Badge>}
              {update.released_at && <span>Released {fmtDate(update.released_at)}</span>}
            </>
          ) : (
            <>
              {update.update_id.toLowerCase() !== update.title.toLowerCase() && <code className="text-[12.5px]">{update.update_id}</code>}
              {update.new_version && <span className="tabular-nums">Version {update.new_version}</span>}
            </>
          )}
        </span>
      )}
    >
      {rows.error ? <ErrorNote error={rows.error} /> : rows.isLoading ? <Loading /> : !rows.data?.length ? (
        <EmptyState icon={RefreshCcw} title="No devices need this update" />
      ) : (
        <div className="overflow-hidden rounded-lg border border-ink-200">
          <table className="w-full text-left text-[13.5px]">
            <thead>
              <tr className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                <th className="px-3 py-2">Device</th>
                <th className="px-3 py-2">Status<HelpTip className="ml-1">{PATCH_STATUS_HELP}</HelpTip></th>
                {(canWrite || canRun) && <th className="px-3 py-2" />}
              </tr>
            </thead>
            <tbody>
              {rows.data.map((p) => (
                <tr key={p.id} className="border-b border-ink-100 align-top last:border-0">
                  <td className="px-3 py-2.5">
                    <DeviceLink id={p.device_id} clientId={p.client_id} name={p.device_name} online={p.device_online} tab="patches" />
                    {!scope.clientId && <div className="pl-[18px] text-[12px] text-ink-500">{p.client_name}</div>}
                    {p.current_version && p.status !== "installed" && <div className="pl-[18px] text-[12px] text-ink-500 tabular-nums">Has version {p.current_version}</div>}
                  </td>
                  <td className="px-3 py-2.5">
                    <LabelBadge value={p.status} tones={patchStatusTone} labels={patchStatusLabel} />
                    {p.status === "installed" ? (p.installed_at && <div className="mt-0.5 text-[12px] text-ink-500"><Ago ts={p.installed_at} /></div>)
                      : decidedBy(p.status, p.decided_by) && <div className="mt-0.5 text-[12px] text-ink-500">{decidedBy(p.status, p.decided_by)}</div>}
                    {autoApproveNote(p) && <div className="mt-0.5 text-[12px] text-ink-500" title={autoApproveTip(p)}>{autoApproveNote(p)}</div>}
                    {p.status === "failed" && <div className="mt-1 max-w-xs rounded bg-red-50 px-2 py-1 text-[12.5px] text-red-800">{p.cause ? `${causeText(p.cause)}${p.failure_code ? ` (${p.failure_code})` : ""}` : p.error || "The installer did not report a reason."}</div>}
                    {failedTriesNote(p) && <div className="mt-1 max-w-xs text-[12px] text-ink-500">{failedTriesNote(p)}</div>}
                  </td>
                  {(canWrite || canRun) && (
                    <td className="px-3 py-2.5">
                      <div className="flex justify-end gap-1.5">
                        {canRun && p.status === "approved" && <Button size="sm" variant="primary" icon={Download} loading={busy === p.id} onClick={() => void install(p)}>{patchActionLabel.installNow}</Button>}
                        {canWrite && p.status !== "approved" && p.status !== "installed" && <Button size="sm" icon={Check} disabled={busy === p.id} onClick={() => void decide(p, "approve")}>{p.status === "failed" ? patchActionLabel.approveAgain : patchActionLabel.approve}</Button>}
                        {canWrite && p.status !== "rejected" && p.status !== "installed" && <Button size="sm" icon={X} disabled={busy === p.id} onClick={() => void decide(p, "reject")}>{patchActionLabel.reject}</Button>}
                      </div>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Drawer>
  );
}

const STATUS_OPTIONS = PATCH_STATUSES.map((s) => ({ value: s, label: patchStatusLabel[s]! }));
/** Without a status in the URL the lists show the updates that need someone: pending a decision, or failed. Approved,
 * installed, and rejected ones are hidden. */
const DEFAULT_STATUSES = ["pending", "failed"];
const SEVERITY_OPTIONS = PATCH_SEVERITIES.map((s) => ({ value: s.key, label: s.label }));

/** Values picked in a multi-value URL parameter, in the options' order. */
const pickedFrom = (raw: string, options: { value: string }[]) => options.map((o) => o.value).filter((v) => raw.split(",").includes(v));
/** "a, b, or c". */
const orList = (xs: string[]) => (xs.length < 3 ? xs.join(" or ") : `${xs.slice(0, -1).join(", ")}, or ${xs.at(-1)}`);
const sameSet = (a: string[], b: string[]) => a.length === b.length && a.every((x) => b.includes(x));

/** The status filter: no parameter is the default (pending and failed), status=all is every status. */
function useStatuses(): [string[], (v: string[]) => void] {
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const raw = sp.get("status");
  const all = STATUS_OPTIONS.map((o) => o.value);
  const value = raw === null ? DEFAULT_STATUSES : raw === "all" ? all : pickedFrom(raw, STATUS_OPTIONS);
  const set = (v: string[]) => patch((p) => {
    if (sameSet(v, DEFAULT_STATUSES)) p.delete("status");
    else p.set("status", v.length === 0 || v.length === all.length ? "all" : v.join(","));
  });
  return [value.length ? value : all, set];
}

function Updates({ kind }: { kind: "os" | "software" }) {
  const scope = useScope();
  const canWrite = useCan("devices.manage");
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const [statuses, setStatuses] = useStatuses();
  const anyStatus = statuses.length === STATUS_OPTIONS.length;
  const defaultStatus = sameSet(statuses, DEFAULT_STATUSES);
  const status = anyStatus ? "" : statuses.join(",");
  // Third-party updates have no severity, so the filter (kept in the URL for the Windows tab) does not apply to them.
  const severities = kind === "os" ? pickedFrom(sp.get("severity") ?? "", SEVERITY_OPTIONS) : [];
  const severity = severities.length === SEVERITY_OPTIONS.length ? "" : severities.join(",");
  const list = useList<UpdateRow>("/rmm/patches", { ...scope.query, kind, status, severity }, { refetchInterval: 30_000 });
  const rowKey = (u: UpdateRow) => `${u.kind}:${u.update_id}`;
  const [selected, setSelected] = useState<Set<string | number>>(new Set());
  const picked = list.rows.filter((u) => selected.has(rowKey(u)));
  const [decision, setDecision] = useState<Decision | null>(null);
  const [openKey, setOpenKey] = useState<string | null>(null);
  // Keep the drawer on the live row so its header follows count changes; fall back to nothing when the row leaves the list.
  const [opened, setOpened] = useState<UpdateRow | null>(null);
  useEffect(() => {
    if (!openKey) return setOpened(null);
    const live = list.rows.find((u) => u.update_id === openKey);
    if (live) setOpened(live);
  }, [openKey, list.rows]);

  const columns: Column<UpdateRow>[] = [
    {
      key: "title", header: "Update",
      cell: (u) => (
        <div className="max-w-xl min-w-56">
          {kind === "software" ? (
            <SoftwareName name={u.title} packageId={u.update_id} iconHash={u.icon_hash}>
              <span className="min-w-0">
                <span className="block font-medium text-ink-900">{u.title}</span>
                {u.update_id.toLowerCase() !== u.title.toLowerCase() && <code className="block text-[12px] text-ink-500">{u.update_id}</code>}
              </span>
            </SoftwareName>
          ) : (
            <span className="flex min-w-0 gap-2">
              <WindowsLogo className="mt-0.5" />
              <span className="min-w-0">
                <span className="block font-medium text-ink-900">{u.title}</span>
                {/* The KB only when the title does not end with it already, as most Windows update titles do. */}
                <span className="block text-[12px] text-ink-500">{[u.kb && !u.title.includes(u.kb) && u.kb, patchCategoryLabel(u.category), u.optional && OPTIONAL_ONE].filter(Boolean).join(" · ")}</span>
              </span>
            </span>
          )}
        </div>
      ),
    },
    // The same order as a device's Patching tab: severity (Windows) or version (third-party), release date, status.
    ...(kind === "os" ? [
      { key: "severity", header: "Severity", help: SEVERITY_HELP, cell: (u: UpdateRow) => <SeverityBadge update={u} /> },
      { key: "released_at", header: "Released", className: "hidden min-[1400px]:table-cell", cell: (u: UpdateRow) => (u.released_at ? <span className="whitespace-nowrap tabular-nums">{fmtDate(u.released_at)}</span> : dash) },
    ] : [
      { key: "new_version", header: "New version", cell: (u: UpdateRow) => (u.new_version ? <span className="whitespace-nowrap tabular-nums">{u.new_version}</span> : dash) },
    ]) satisfies Column<UpdateRow>[],
    { key: "devices", header: "Devices", className: "text-right", help: "Devices that reported the update, including those where it is installed.", cell: (u) => <span className="font-medium tabular-nums">{u.devices}</span> },
    { key: "counts", header: "Status", className: "min-w-28", help: PATCH_STATUS_HELP, cell: (u) => <StatusCounts u={u} /> },
    ...(canWrite ? [{
      key: "actions", header: "", className: "text-right",
      // Only the decisions that would change something: no Approve once every device is approved (by hand, a
      // policy, or an Auto approve rule), no Reject once every device is rejected.
      cell: (u: UpdateRow) => u.devices > u.installed && (
        <div className="flex justify-end gap-1.5">
          {/* Icon-only below 1280px, so the row's actions stay in view beside the sidebar. */}
          {/* "Approve again" when only failed installs are left to approve, as on a device. */}
          {toApprove(u) > 0 && (() => {
            const label = u.failed > 0 && u.pending + u.rejected === 0 ? patchActionLabel.approveAgain : patchActionLabel.approve;
            return <Button size="sm" icon={Check} aria-label={label} title={label} onClick={() => setDecision({ updates: [u], action: "approve" })}><span className="max-xl:hidden">{label}</span></Button>;
          })()}
          {toReject(u) > 0 && <Button size="sm" icon={X} aria-label={patchActionLabel.reject} onClick={() => setDecision({ updates: [u], action: "reject" })}><span className="max-xl:hidden">{patchActionLabel.reject}</span></Button>}
        </div>
      ),
    } satisfies Column<UpdateRow>] : []),
  ];

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        rowKey={rowKey}
        onRowClick={(u) => setOpenKey(u.update_id)}
        selected={canWrite ? selected : undefined}
        onSelect={canWrite ? setSelected : undefined}
        bulk={
          <>
            <Button size="sm" icon={Check} disabled={!picked.some((u) => toApprove(u) > 0)} onClick={() => setDecision({ updates: picked.filter((u) => toApprove(u) > 0), action: "approve" })}>{patchActionLabel.approve}</Button>
            <Button size="sm" icon={X} disabled={!picked.some((u) => toReject(u) > 0)} onClick={() => setDecision({ updates: picked.filter((u) => toReject(u) > 0), action: "reject" })}>{patchActionLabel.reject}</Button>
          </>
        }
        searchPlaceholder={kind === "os" ? "Search title or KB…" : "Search title or package…"}
        toolbar={
          <>
            <MultiFilter
              className="w-44"
              label="Status"
              anyLabel="Any status"
              options={STATUS_OPTIONS}
              value={anyStatus ? [] : statuses}
              onChange={(v) => { setStatuses(v); setSelected(new Set()); }}
              presets={[{ label: "Pending and failed", value: DEFAULT_STATUSES }]}
            />
            {kind === "os" && (
              <MultiFilter
                className="w-44"
                label="Severity"
                anyLabel="Any severity"
                options={SEVERITY_OPTIONS}
                value={severities}
                onChange={(v) => { patch((p) => putParam(p, "severity", v.length === SEVERITY_OPTIONS.length ? "" : v.join(","))); setSelected(new Set()); }}
              />
            )}
            {!anyStatus && !defaultStatus && (
              <span className="text-[12.5px] text-ink-500">Counts show only devices where the update is {orList(statuses.map((s) => patchStatusLabel[s]?.toLowerCase() ?? s))}.</span>
            )}
          </>
        }
        empty={
          <EmptyState icon={RefreshCcw} title={list.q || severity || !(anyStatus || defaultStatus) ? "No updates match" : defaultStatus ? (kind === "os" ? "No Windows updates pending or failed" : "No third-party updates pending or failed") : kind === "os" ? "No Windows updates" : "No third-party updates"}>
            {list.q || severity || !(anyStatus || defaultStatus) ? null
              : defaultStatus ? "Approved, installed, and rejected updates are hidden. Pick them under Status to see them."
              : kind === "os" ? "Devices report the Windows updates they need after each scan." : "Devices report newer versions of their Chocolatey packages after each scan."}
          </EmptyState>
        }
      />
      <DecideDialog decision={decision} onClose={() => setDecision(null)} onDone={() => setSelected(new Set())} />
      <UpdateDrawer update={opened} onClose={() => setOpenKey(null)} />
    </>
  );
}

export default function Patching() {
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const tab = ["os", "software", "auto-approve", "blocked"].includes(sp.get("tab") ?? "") ? sp.get("tab")! : "os";
  const setTab = (t: string) => patch((p) => {
    // Status and severity carry over between the two update tabs; the rule tabs have no filters.
    if (t !== "os" && t !== "software") for (const k of [...p.keys()]) p.delete(k);
    putParam(p, "tab", t === "os" ? "" : t);
  });
  return (
    <>
      <PageHeader icon={RefreshCcw} title="Patching" subtitle={<ScopeNote />} />
      <TabBar
        value={tab}
        onChange={setTab}
        tabs={[{ id: "os", label: updateKindLabel.os }, { id: "software", label: updateKindLabel.software }, { id: "auto-approve", label: ruleTabLabel.approve }, { id: "blocked", label: ruleTabLabel.reject }]}
      />
      {(tab === "os" || tab === "software") && <ChocoProblem />}
      {tab === "os" && <Updates key="os" kind="os" />}
      {tab === "software" && <Updates key="software" kind="software" />}
      {tab === "auto-approve" && <PatchRules key="approve" action="approve" />}
      {tab === "blocked" && <PatchRules key="reject" action="reject" />}
    </>
  );
}
