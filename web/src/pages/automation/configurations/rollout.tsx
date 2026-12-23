// Pilots and starting points: who gets a change first, how a running pilot is doing, copying a configuration, and the
// ready-made sets of parts a new one can start from.
import { AlertTriangle, CheckCircle2, FlaskConical, Undo2 } from "lucide-react";
import { useEffect, useState } from "react";
import { useNavigate } from "react-router";
import { Button, Card, cx, ErrorNote, Field, Input, Loading, Modal, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import {
  NO_DEVICES, pilotWho, useConfigTemplates, type Configuration, type ConfigTemplate, type RolloutRequest,
} from "@/lib/configurations";
import { fmtDateTime, plural } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import type { DeviceGroup } from "@/pages/rmm/deviceFilters";
import { useAll } from "@/pages/rmm/lists";
import { Segmented } from "../shared";
import { DeviceCountsLine } from "./parts";

// ---------------------------------------------------------------- choosing a pilot

export type RolloutDraft = { stage: "all" | "pilot"; percent: number; group_id: string; release_hours: string };
export const EVERYONE: RolloutDraft = { stage: "all", percent: 0, group_id: "", release_hours: "" };

export const rolloutProblem = (d: RolloutDraft) => (d.stage === "pilot" && !d.percent && !d.group_id ? "Choose a device group, a share of the devices, or both for the pilot." : null);
export const rolloutRequest = (d: RolloutDraft): RolloutRequest => (d.stage === "all" ? { stage: "all" } : {
  stage: "pilot", percent: d.percent, group_id: d.group_id ? Number(d.group_id) : null, release_hours: d.release_hours ? Number(d.release_hours) : null,
});

const SHARES = [5, 10, 25, 50];
const RELEASES: [string, string][] = [["", "When I release it"], ["24", "After 1 day without a failure"], ["72", "After 3 days without a failure"], ["168", "After 7 days without a failure"]];

/** Who gets a change first: every device, or a few whose results are worth waiting for. */
export function RolloutFields({ draft, set, isNew, error }: { draft: RolloutDraft; set: (d: RolloutDraft) => void; isNew?: boolean; error?: string | null }) {
  const groups = useAll<DeviceGroup>("rmm-groups", "/rmm/groups", {}, { limit: 1000, enabled: draft.stage === "pilot" });
  return (
    <div className="space-y-3">
      <Segmented<"all" | "pilot"> label="Who gets it first" value={draft.stage} onChange={(stage) => set(stage === "all" ? EVERYONE : { ...draft, stage, percent: draft.percent || 10 })}
        options={[{ value: "all", label: "Every device at once" }, { value: "pilot", label: "Some devices first" }]} />
      {draft.stage === "pilot" && (
        <>
          <p className="text-[13px] text-ink-600">
            {isNew ? "Only the pilot devices get this configuration. The others get it once the pilot is released." : "The pilot devices get this change. The others keep what they have until the pilot is released."}
          </p>
          <div className="grid gap-3 md:grid-cols-3">
            <Field label="Share of its devices">
              <Select value={String(draft.percent)} onChange={(e) => set({ ...draft, percent: Number(e.target.value) })}>
                <option value="0">Only the group</option>
                {SHARES.map((n) => <option key={n} value={n}>{n}%</option>)}
              </Select>
            </Field>
            <Field label="Device group" hint="The devices in it now. Ones that join it later wait for the release.">
              <Select value={draft.group_id} onChange={(e) => set({ ...draft, group_id: e.target.value })}>
                <option value="">None</option>
                {(groups.data ?? []).map((g) => <option key={g.id} value={g.id}>{g.name}</option>)}
              </Select>
            </Field>
            <Field label="Give it to every device">
              <Select value={draft.release_hours} onChange={(e) => set({ ...draft, release_hours: e.target.value })}>
                {RELEASES.map(([v, label]) => <option key={v} value={v}>{label}</option>)}
              </Select>
            </Field>
          </div>
          {error && <p className="text-xs text-red-600">{error}</p>}
        </>
      )}
    </div>
  );
}

// ---------------------------------------------------------------- a running pilot

/** The running pilot at the top of a configuration's page: who has the change, how it went, and what comes next. */
export function PilotBanner({ c, canEdit, onChanged, onDevices }: { c: Configuration; canEdit: boolean; onChanged: () => void; onDevices: () => void }) {
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState<"release" | "undo" | null>(null);
  const p = c.rollout;
  if (!p) return null;
  const n = p.devices ?? NO_DEVICES;
  const isNew = p.everyone_revision === null;
  const run = async (what: "release" | "undo") => {
    const release = what === "release";
    const bad = release && n.failed > 0 ? ` It failed on ${plural(n.failed, "pilot device")}.` : "";
    if (!(await confirm({
      title: release ? `Give revision ${c.revision} to every device?` : `Undo the pilot of ${c.name}?`,
      confirmLabel: release ? "Release to every device" : "Undo the pilot", danger: !release || !!bad,
      message: release
        ? `Every device whose policies apply it gets it at its next policy refresh.${bad}`
        : `The pilot devices go back to what the other devices have (revision ${p.everyone_revision}), saved as revision ${c.revision + 1}.`,
    }))) return;
    setBusy(what);
    try {
      await api.post(`/rmm/configurations/${c.id}/rollout/${what}`);
      toast(release ? "Released. Every device gets it at its next policy refresh." : "Undone. The pilot devices go back at their next policy refresh.");
      onChanged();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  return (
    <section aria-label="Pilot" className="mb-4 rounded-xl border border-sky-200 bg-sky-50 px-4 py-3">
      <div className="flex flex-wrap items-start gap-x-4 gap-y-3">
        <FlaskConical className="mt-0.5 size-4 shrink-0 text-sky-700" aria-hidden />
        <div className="min-w-0 flex-1 basis-72 text-[13.5px] text-sky-950">
          <p className="font-medium">Revision {c.revision} is on a pilot: {pilotWho(p) || "the devices it started with"}</p>
          <p className="text-[13px] text-sky-900">
            {isNew ? "Other devices do not have this configuration yet." : `Other devices keep revision ${p.everyone_revision}.`}{" "}
            {p.releases_at ? (p.hold ? "" : `Every device gets it on ${fmtDateTime(p.releases_at)} if no pilot device fails.`) : "It stays on the pilot until you release it."}
          </p>
          {p.hold && (
            <p className="mt-1 flex items-start gap-1.5 text-[13px] text-amber-900">
              <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />Not released yet: {p.hold}.
            </p>
          )}
          <button type="button" onClick={onDevices} className="mt-1 text-[13px] font-medium text-sky-800 underline underline-offset-2">Show the pilot devices</button>
        </div>
        <div className="basis-48"><DeviceCountsLine d={n} report={c.mode === "report"} empty="No pilot device has reported yet" /></div>
        {canEdit && (
          <div className="flex flex-wrap items-center gap-2">
            {!isNew && <Button size="sm" icon={Undo2} loading={busy === "undo"} disabled={!!busy} onClick={() => void run("undo")}>Undo the pilot</Button>}
            <Button size="sm" variant="primary" loading={busy === "release"} disabled={!!busy} onClick={() => void run("release")}>Release to every device</Button>
          </div>
        )}
      </div>
    </section>
  );
}

// ---------------------------------------------------------------- copying

export function DuplicateDialog({ c, open, onClose }: { c: Configuration; open: boolean; onClose: () => void }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => { if (open) { setName(`${c.name} (copy)`.slice(0, 200)); setError(null); } }, [open, c.name]);
  const submit = async () => {
    if (!name.trim()) return setError(new Error("Give the copy a name."));
    setBusy(true);
    setError(null);
    try {
      const made = await api.post<Configuration>(`/rmm/configurations/${c.id}/copy`, { name: name.trim() });
      toast(`${made.name} created. No policy applies it yet.`);
      invalidate("list");
      onClose();
      navigate(scope.to(`/configurations/${made.id}`));
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <Modal open={open} onClose={onClose} title={`Duplicate ${c.name}`} size="sm"
      description="The copy has the same settings, stored passwords, and clients. Changing one does not change the other."
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} onClick={() => void submit()}>Duplicate</Button></>}>
      <form onSubmit={(e) => { e.preventDefault(); void submit(); }}>
        <Field label="Name"><Input value={name} maxLength={200} onChange={(e) => setName(e.target.value)} /></Field>
      </form>
      <ErrorNote error={error} className="mt-3" />
    </Modal>
  );
}

// ---------------------------------------------------------------- starting points

/** What a new configuration starts from: nothing, or a ready-made set of parts to review and change. */
export function StartFrom({ chosen, onChoose }: { chosen: ConfigTemplate | null; onChoose: (t: ConfigTemplate | null) => void }) {
  const { data, isLoading, error } = useConfigTemplates();
  const option = (key: string, title: string, text: string, on: boolean, pick: () => void) => (
    <button key={key} type="button" aria-pressed={on} onClick={pick}
      className={cx("flex flex-col justify-start rounded-xl border p-3 text-left transition-colors", on ? "border-brand-500 bg-brand-50/60 ring-1 ring-brand-500" : "border-ink-200 bg-white hover:border-brand-300")}>
      <span className="flex items-center gap-1.5 text-sm font-medium text-ink-900">{title}{on && <CheckCircle2 className="size-4 text-brand-600" aria-hidden />}</span>
      <span className="mt-0.5 block text-[12.5px] leading-snug text-ink-500">{text}</span>
    </button>
  );
  return (
    <Card title="Start from" className="mb-4">
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (
        <div className="grid gap-2 sm:grid-cols-2 xl:grid-cols-5">
          {option("none", "Nothing", "Configure only the sections you choose.", !chosen, () => onChoose(null))}
          {(data?.items ?? []).map((t) => option(t.id, t.name, t.description, chosen?.id === t.id, () => onChoose(t)))}
        </div>
      )}
      {chosen && (
        <div className="mt-3 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-950">
          <p className="font-medium">Before you use {chosen.name}</p>
          <ul className="mt-1 list-disc space-y-0.5 pl-5">{chosen.notes.map((n) => <li key={n}>{n}</li>)}</ul>
          <p className="mt-1">Everything below is a copy you can change before and after you save it.</p>
        </div>
      )}
    </Card>
  );
}
