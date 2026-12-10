// VirusTotal hash reputation for admin access requests (contract section 10), shown under Admin access > Settings
// (saved with that page's Save) and under Administration > Settings (with its own Save). The API key is write-only:
// the page only ever learns whether one is saved.
import { useQuery } from "@tanstack/react-query";
import { FlaskConical, KeyRound, Save, ShieldCheck } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";
import { Badge, Button, Card, ErrorNote, Input, Loading, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { jitApi, jitKey, type VirusTotalSettings, type VirusTotalUpdate } from "./api";
import { ChoiceControl, NumberControl, RowNote, SettingRow, SwitchControl, useRowId } from "./settingsParts";

const PUBLIC_QUOTA = { per_minute: 4, per_day: 500 };

type Form = Omit<VirusTotalUpdate, "api_key" | "clear_api_key">;

const toForm = (s: VirusTotalSettings): Form => ({
  enabled: s.enabled, tier: s.tier, per_minute: s.per_minute, per_day: s.per_day, deny_at_malicious: s.deny_at_malicious,
  review_at_malicious: s.review_at_malicious, review_at_suspicious: s.review_at_suspicious, revoke_on_detection: s.revoke_on_detection,
  deny_on_reputation_unavailable: s.deny_on_reputation_unavailable,
});

/** The VirusTotal form's state, so a page can save it with its other settings. */
export function useVirusTotalForm(enabled = true) {
  const invalidate = useInvalidate();
  const q = useQuery({ queryKey: jitKey("virustotal"), queryFn: jitApi.virustotal, enabled });
  const [form, setForm] = useState<Form | null>(null);
  const [keyMode, setKeyMode] = useState<"keep" | "replace" | "remove">("keep");
  const [newKey, setNewKey] = useState("");

  // Refetched data (after a test, for the usage counts) never overwrites edits that are not saved yet.
  const [loaded, setLoaded] = useState<string>("");
  useEffect(() => {
    if (!q.data) return;
    const incoming = toForm(q.data);
    setForm((f) => (f && JSON.stringify(f) !== loaded ? f : incoming));
    setLoaded(JSON.stringify(incoming));
  }, [q.data]); // eslint-disable-line react-hooks/exhaustive-deps

  const set = (p: Partial<Form>) => setForm((f) => (f ? { ...f, ...p } : f));
  const thresholdsOk = !!form && [form.deny_at_malicious, form.review_at_malicious, form.review_at_suspicious].every((n) => Number.isInteger(n) && n >= 1 && n <= 100);
  const quotasOk = !!form && form.per_minute > 0 && form.per_day > 0;
  const keyOk = keyMode !== "replace" || newKey.trim().length > 0;
  const valid = thresholdsOk && quotasOk && keyOk;
  const dirty = !!form && (JSON.stringify(form) !== loaded || keyMode !== "keep");

  /** Saves the form; throws on failure. */
  const save = async () => {
    if (!form) return;
    const body: VirusTotalUpdate = { ...form };
    if (keyMode === "replace") body.api_key = newKey.trim();
    if (keyMode === "remove") body.clear_api_key = true;
    const next = await jitApi.saveVirustotal(body);
    setNewKey(""); // the key leaves the page's memory once saved
    setKeyMode("keep");
    if (next) {
      setForm(toForm(next));
      setLoaded(JSON.stringify(toForm(next)));
    }
    invalidate("jit");
  };
  const discard = () => {
    if (q.data) setForm(toForm(q.data));
    setNewKey("");
    setKeyMode("keep");
  };
  return { q, form, set, keyMode, setKeyMode, newKey, setNewKey, thresholdsOk, quotasOk, valid, dirty, save, discard };
}

export type VirusTotalForm = ReturnType<typeof useVirusTotalForm>;

/** The VirusTotal settings and usage. Saving is the caller's: `actions` goes in the first card's header. */
export function VirusTotalFields({ vt, actions }: { vt: VirusTotalForm; actions?: ReactNode }) {
  const invalidate = useInvalidate();
  const [testing, setTesting] = useState(false);
  const [test, setTest] = useState<{ ok: boolean; message: string } | null>(null);
  const ids = { key: useRowId(), tier: useRowId(), min: useRowId(), day: useRowId(), deny: useRowId(), revM: useRowId(), revS: useRowId() };
  const { q, form, set, keyMode, setKeyMode, newKey, setNewKey } = vt;

  if (q.isLoading || (!form && !q.error)) return <Loading />;
  if (q.error || !q.data || !form) return <ErrorNote error={q.error} />;
  const s = q.data;
  const hasKey = s.has_api_key && keyMode !== "remove";
  const willHaveKey = keyMode === "replace" ? newKey.trim().length > 0 : hasKey;

  const runTest = async () => {
    setTesting(true);
    setTest(null);
    try {
      setTest(await jitApi.testVirustotal());
    } catch (e) {
      setTest({ ok: false, message: errorMessage(e) });
    } finally {
      setTesting(false);
      invalidate("jit");
    }
  };

  const u = s.usage;
  const count = (id: string, v: number, k: keyof Form, unit: string, max?: number) => (
    <NumberControl id={id} shown={v} unit={unit} min={1} max={max} onChange={(n) => set({ [k]: n ?? 0 } as Partial<Form>)} />
  );
  return (
    <div className="space-y-4">
      <Card title="VirusTotal" actions={actions}
        help="For each file someone asks to run as administrator, the server looks up the file's SHA-256 on VirusTotal and shows the result on the request, beside the malware scan.">
        <p className="mb-4 max-w-3xl text-[13px] text-ink-600">
          Only the file's hash is sent: never the file, its name or path, the device, the user, or the client. A lookup still tells VirusTotal that someone has a file with that hash.
        </p>
        <SettingRow label="Look up files on VirusTotal" note={form.enabled && !willHaveKey ? <RowNote tone="warn">Lookups need an API key; without one, nothing is sent.</RowNote> : undefined}>
          <SwitchControl label="Look up files on VirusTotal" checked={form.enabled} onChange={(v) => set({ enabled: v })} />
        </SettingRow>
        <SettingRow label="API key" htmlFor={keyMode === "replace" ? ids.key : undefined}>
          {keyMode === "replace" ? (
            <>
              <Input id={ids.key} type="password" autoComplete="new-password" spellCheck={false} className="w-96 max-w-full font-mono" value={newKey} onChange={(e) => setNewKey(e.target.value)} placeholder="Paste the new key" />
              <Button variant="ghost" onClick={() => { setNewKey(""); setKeyMode("keep"); }}>Cancel</Button>
            </>
          ) : hasKey ? (
            <>
              <Badge tone="green"><KeyRound className="size-3" aria-hidden />Saved</Badge>
              {u?.key_invalid && <Badge tone="red">VirusTotal refused the key</Badge>}
              <Button size="sm" onClick={() => setKeyMode("replace")}>Replace</Button>
              <Button size="sm" variant="ghost" onClick={() => setKeyMode("remove")}>Remove</Button>
            </>
          ) : (
            <>
              <span className="text-[13px] text-ink-500">{keyMode === "remove" ? "Removed when you save." : "None saved."}</span>
              {keyMode === "remove" ? <Button size="sm" variant="ghost" onClick={() => setKeyMode("keep")}>Keep the key</Button> : <Button size="sm" onClick={() => setKeyMode("replace")}>Add a key</Button>}
            </>
          )}
        </SettingRow>
        <SettingRow label="API plan" htmlFor={ids.tier} help="The free public plan allows 4 lookups a minute and 500 a day. Lookups over the limit wait and are retried, oldest request first.">
          <ChoiceControl id={ids.tier} value={form.tier} options={[{ value: "public", label: "Public (free)" }, { value: "premium", label: "Premium" }]}
            onChange={(v) => {
              const tier = v as Form["tier"];
              set(tier === "public" ? { tier, ...PUBLIC_QUOTA } : { tier });
            }} />
        </SettingRow>
        <SettingRow label="Most lookups per minute" htmlFor={ids.min} error={form.per_minute > 0 ? undefined : "At least 1."}>{count(ids.min, form.per_minute, "per_minute", "lookups")}</SettingRow>
        <SettingRow label="Most lookups per day" htmlFor={ids.day} error={form.per_day > 0 ? undefined : "At least 1."}>{count(ids.day, form.per_day, "per_day", "lookups")}</SettingRow>
      </Card>

      <Card title="What a result does" help="A result of no detections does not mean a file is safe, and a hash VirusTotal has never seen is simply unknown.">
        <SettingRow label="Deny when this many engines say malicious" htmlFor={ids.deny}
          note={<RowNote>Denied everywhere, including automatic and offline rules. An approver cannot override it.</RowNote>}>
          {count(ids.deny, form.deny_at_malicious, "deny_at_malicious", "engines", 100)}
        </SettingRow>
        <SettingRow label="Send to a technician when this many say malicious" htmlFor={ids.revM} help="Such a request is never approved automatically.">
          {count(ids.revM, form.review_at_malicious, "review_at_malicious", "engines", 100)}
        </SettingRow>
        <SettingRow label="Send to a technician when this many say suspicious" htmlFor={ids.revS} help="Such a request is never approved automatically.">
          {count(ids.revS, form.review_at_suspicious, "review_at_suspicious", "engines", 100)}
        </SettingRow>
        {!vt.thresholdsOk && <p className="mt-2 text-[12.5px] text-red-700">Each number of engines must be a whole number from 1 to 100.</p>}
        {vt.thresholdsOk && form.review_at_malicious > form.deny_at_malicious && (
          <p className="mt-2 text-[12.5px] text-amber-800">The technician number is above the deny number, so files are denied before they would go to a technician.</p>
        )}
        <SettingRow label="End admin sessions at once when a file reaches the deny number" help="Admin sessions already running for that file end without time to save work, and an alert is raised.">
          <SwitchControl label="End admin sessions at once when a file reaches the deny number" checked={form.revoke_on_detection} onChange={(v) => set({ revoke_on_detection: v })} />
        </SettingRow>
        <SettingRow label="Deny when there is no result" help="When off, such requests go to a technician, who sees that the VirusTotal result is missing.">
          <SwitchControl label="Deny when there is no result" checked={form.deny_on_reputation_unavailable} onChange={(v) => set({ deny_on_reputation_unavailable: v })} />
        </SettingRow>
      </Card>

      <Card title="Usage" actions={<Button size="sm" icon={FlaskConical} loading={testing} disabled={!s.has_api_key || vt.dirty} onClick={runTest}
        title={vt.dirty ? "Save your changes before testing." : "Looks up the hash of the harmless EICAR test file. It counts against the limits."}>Test key</Button>}>
        <dl className="grid gap-2 text-[13px] sm:grid-cols-2">
          <div className="flex gap-3"><dt className="w-36 text-ink-500">Lookups today</dt><dd>{u?.today ?? 0} of {s.per_day}</dd></div>
          <div className="flex gap-3"><dt className="w-36 text-ink-500">This minute</dt><dd>{u?.minute ?? 0} of {s.per_minute}</dd></div>
          <div className="flex gap-3 sm:col-span-2">
            <dt className="w-36 shrink-0 text-ink-500">Last error</dt>
            <dd className="min-w-0">{u?.last_error ? <span className="text-red-700">{u.last_error}{u.last_error_at ? ` (${fmtDateTime(u.last_error_at)})` : ""}</span> : <span className="text-ink-500">None</span>}</dd>
          </div>
        </dl>
        {vt.dirty && <p className="mt-2 text-[12.5px] text-ink-500">Save your changes before testing the key.</p>}
        {test && (
          <p className={test.ok ? "mt-3 flex items-center gap-1.5 text-[13px] text-emerald-700" : "mt-3 text-[13px] text-red-700"}>
            {test.ok && <ShieldCheck className="size-4" aria-hidden />}{test.ok ? "The key works. " : "The test failed. "}{test.message}
          </p>
        )}
      </Card>
    </div>
  );
}

/** Administration > Settings > VirusTotal: the same settings with their own Save. */
export function VirusTotalTab() {
  const { toast } = useFeedback();
  const vt = useVirusTotalForm();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const save = async () => {
    setBusy(true);
    setError(null);
    try {
      await vt.save();
      toast("Saved.");
    } catch (e) {
      setError(new Error(errorMessage(e)));
    } finally {
      setBusy(false);
    }
  };
  return (
    <>
      <ErrorNote error={error} className="mb-3" />
      <VirusTotalFields vt={vt} actions={<Button variant="primary" icon={Save} loading={busy} disabled={!vt.valid || !vt.dirty} onClick={save}>Save</Button>} />
    </>
  );
}
