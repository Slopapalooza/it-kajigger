// Settings > Data retention: how long the server keeps each kind of history before the hourly purge deletes it.
// The server describes the categories (labels, units, limits, defaults) and how much each one stores now.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useEffect, useMemo, useRef, useState } from "react";
import { Card, ErrorNote, Loading, Select, useFeedback } from "@/components/ui";
import { api, errorMessage, noPage } from "@/lib/api";
import { fmtBytes } from "@/lib/format";
import { NumberInput, SaveBar, SettingRow, useUnsavedGuard } from "../shared";

type Category = {
  key: string; label: string; hint: string; unit: "days" | "hours";
  default: number; min: number; max: number; forever: boolean; value: number;
  rows?: number; bytes?: number;
};
type Retention = { categories: Category[] };

/** A period for people: "Forever", "1 day", "400 days". */
function describe(v: number, unit: string): string {
  if (v === 0) return "Forever";
  return `${v.toLocaleString()} ${v === 1 ? unit.replace(/s$/, "") : unit}`;
}

/** "~12,300 rows · 4.1 MB" from the planner's estimate. */
function stored(c: Category): string | null {
  if (c.rows === undefined || c.bytes === undefined) return null;
  const rows = c.rows < 1000 ? c.rows.toLocaleString() : `~${Number(c.rows.toPrecision(2)).toLocaleString()}`;
  return `${rows} ${c.rows === 1 ? "row" : "rows"} · ${fmtBytes(c.bytes)}`;
}

function rangeError(c: Category, v: number | undefined): string | null {
  if (v === 0 && c.forever) return null;
  if (v === undefined || !Number.isInteger(v) || v < c.min || v > c.max) {
    return `${c.label}: enter a whole number of ${c.unit} between ${c.min.toLocaleString()} and ${c.max.toLocaleString()}${c.forever ? ", or keep forever" : ""}.`;
  }
  return null;
}

function PeriodControl({ c, value, onChange }: { c: Category; value: number | undefined; onChange: (v: number | undefined) => void }) {
  const forever = c.forever && value === 0;
  return (
    <div className="flex flex-wrap items-center gap-2">
      {c.forever && (
        <span className="inline-block w-40">
          <Select
            aria-label={`${c.label}: keep`}
            value={forever ? "forever" : "limit"}
            onChange={(e) => onChange(e.target.value === "forever" ? 0 : c.default || c.min)}
          >
            <option value="forever">Keep forever</option>
            <option value="limit">Delete after</option>
          </Select>
        </span>
      )}
      {/* The number and its unit take a fixed width (an empty one while kept forever), so the inputs and the
          selects line up in one column whatever the unit or choice. */}
      {forever ? <span aria-hidden className="max-sm:hidden sm:w-36" /> : (
        <span className="inline-flex w-36 items-center gap-2">
          <NumberInput ariaLabel={`${c.label}: ${c.unit}`} value={value} min={c.min} max={c.max} step={1} onChange={onChange} />
          <span className="w-10 text-[13px] text-ink-500">{c.unit}</span>
        </span>
      )}
    </div>
  );
}

export function RetentionTab() {
  const qc = useQueryClient();
  const { toast } = useFeedback();
  const { data, error, isLoading } = useQuery({ queryKey: ["settings-retention"], queryFn: () => api.get<Retention>("/settings-retention") });
  const saved = useMemo(() => Object.fromEntries((data?.categories ?? []).map((c) => [c.key, c.value])) as Record<string, number>, [data]);
  const [form, setForm] = useState<Record<string, number | undefined>>({});
  const [busy, setBusy] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);
  // Take the saved values on first load and after a save; a background refetch replaces only fields left unchanged.
  const lastSaved = useRef<Record<string, number> | null>(null);
  useEffect(() => {
    const prev = lastSaved.current;
    setForm((f) => (prev ? Object.fromEntries(Object.entries(saved).map(([k, v]) => [k, f[k] === prev[k] ? v : f[k]])) : saved));
    lastSaved.current = saved;
  }, [saved]);
  const cats = data?.categories ?? [];
  const changed = cats.filter((c) => form[c.key] !== saved[c.key]);
  const dirty = changed.length > 0;
  useUnsavedGuard(dirty, { guardQuery: true });
  // Shorter than before (or a limit where there was none) deletes records at the next purge.
  const shortened = changed.filter((c) => {
    const v = form[c.key];
    return v !== undefined && v > 0 && (saved[c.key] === 0 || v < saved[c.key]!);
  });

  const save = async () => {
    for (const c of changed) {
      const err = rangeError(c, form[c.key]);
      if (err) return setSaveError(err);
    }
    setBusy(true);
    setSaveError(null);
    try {
      const next = await api.put<Retention>("/settings-retention", Object.fromEntries(changed.map((c) => [c.key, form[c.key]])));
      lastSaved.current = null; // take the server's values for every field
      qc.setQueryData(["settings-retention"], next);
      toast("Data retention saved");
    } catch (err) {
      setSaveError(errorMessage(err));
    } finally {
      setBusy(false);
    }
  };

  if (noPage(error, data)) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  return (
    <div className="max-w-4xl">
      <Card title="Keep history for">
        <div className="-my-3 divide-y divide-ink-100">
          {cats.map((c) => {
            const size = stored(c);
            const v = form[c.key];
            return (
              <SettingRow
                key={c.key}
                label={c.label}
                help={
                  <>
                    {c.hint}
                    <span className="mt-1 block text-ink-400">
                      {size ? `Stored now: ${size}. ` : ""}Default: {describe(c.default, c.unit).toLowerCase()}.
                    </span>
                  </>
                }
              >
                <PeriodControl c={c} value={v} onChange={(n) => setForm((f) => ({ ...f, [c.key]: n }))} />
              </SettingRow>
            );
          })}
        </div>
      </Card>
      <SaveBar
        dirty={dirty}
        saving={busy}
        error={saveError}
        onSave={save}
        onDiscard={() => { setForm(saved); setSaveError(null); }}
        saveLabel="Save data retention"
        note={shortened.length > 0
          ? `Records older than the new period (${shortened.map((c) => c.label.toLowerCase()).join(", ")}) are deleted within the hour. This cannot be undone.`
          : undefined}
      />
    </div>
  );
}
