// Secret handling shared by credentials and license keys: on-demand reveal that auto-hides, masked fields, TOTP, password generator.
import { Eye, EyeOff, RefreshCw, ShieldCheck, Undo2, Wand2 } from "lucide-react";
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Button, Checkbox, cx, ErrorNote, Input, Spinner, Textarea } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { CopyButton } from "./common";

export const REVEAL_SECONDS = 60;

/**
 * Fetches secrets on demand and forgets them after `REVEAL_SECONDS` or on unmount.
 * The plaintext lives only in this component's state: it never enters the TanStack Query cache.
 */
export function useReveal<T>(path: string) {
  const [secret, setSecret] = useState<T | null>(null);
  const [left, setLeft] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  const hide = useCallback(() => {
    setSecret(null);
    setLeft(0);
  }, []);
  const reveal = useCallback(async () => {
    setBusy(true);
    setError(null);
    try {
      const s = await api.post<T>(path);
      if (!alive.current) return;
      setSecret(s);
      setLeft(REVEAL_SECONDS);
    } catch (e) {
      if (alive.current) setError(new Error(errorMessage(e)));
    } finally {
      if (alive.current) setBusy(false);
    }
  }, [path]);

  const shown = secret !== null;
  useEffect(() => {
    if (!shown) return;
    const t = setInterval(() => setLeft((n) => n - 1), 1000);
    return () => clearInterval(t);
  }, [shown]);
  useEffect(() => {
    if (shown && left <= 0) hide();
  }, [shown, left, hide]);

  return { secret, left, busy, error, reveal, hide };
}

export function AuditNote({ children = "Every reveal is recorded in the audit log with your name and the time." }: { children?: ReactNode }) {
  return (
    <p className="flex items-start gap-1.5 text-[12px] text-ink-500">
      <ShieldCheck className="mt-px size-3.5 shrink-0 text-ink-400" />
      <span>{children}</span>
    </p>
  );
}

/** "Hides in 42s" bar shown while secrets are visible. */
export function RevealTimer({ left, onHide }: { left: number; onHide: () => void }) {
  return (
    <div className="flex items-center gap-2.5 rounded-md bg-amber-50 px-3 py-1.5 text-[12.5px] text-amber-900">
      <div className="h-1 flex-1 overflow-hidden rounded-full bg-amber-200">
        <div className="h-full rounded-full bg-amber-500 transition-[width] duration-1000 ease-linear" style={{ width: `${Math.max(0, (left / REVEAL_SECONDS) * 100)}%` }} />
      </div>
      <span className="tabular-nums">Hides in {Math.max(0, left)}s</span>
      <Button size="sm" variant="ghost" icon={EyeOff} onClick={onHide} className="h-6! text-amber-900! hover:bg-amber-100!">Hide now</Button>
    </div>
  );
}

/** One revealed value: masked until "Show", with a copy button. */
export function SecretField({ label, value, multiline, startVisible }: { label: string; value: string; multiline?: boolean; startVisible?: boolean }) {
  const [visible, setVisible] = useState(!!startVisible);
  if (!value) {
    return (
      <div>
        <div className="mb-1 text-[12px] font-medium text-ink-500">{label}</div>
        <div className="rounded-md border border-dashed border-ink-200 px-3 py-1.5 text-[13px] text-ink-400">Not set</div>
      </div>
    );
  }
  return (
    <div>
      <div className="mb-1 text-[12px] font-medium text-ink-500">{label}</div>
      <div className="flex items-start gap-1 rounded-md border border-ink-200 bg-ink-50 py-1 pr-1 pl-3">
        <div className={cx("min-w-0 flex-1 py-1 font-mono text-[13px] text-ink-900", multiline ? "break-words whitespace-pre-wrap" : "break-all")} aria-label={visible ? undefined : `${label} hidden`}>
          {visible ? value : <span className="tracking-[0.2em] text-ink-500 select-none">••••••••••••</span>}
        </div>
        <Button size="sm" variant="ghost" icon={visible ? EyeOff : Eye} aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`} aria-pressed={visible} onClick={() => setVisible(!visible)}>
          {visible ? "Hide" : "Show"}
        </Button>
        <CopyButton text={value} ariaLabel={`Copy ${label.toLowerCase()}`} />
      </div>
    </div>
  );
}

/** Live TOTP code with a countdown ring. Polls `path` (`{ code, seconds_remaining }`) each time the code rolls over. */
export function OtpCode({ path }: { path: string }) {
  const [code, setCode] = useState<string | null>(null);
  const [expires, setExpires] = useState(0);
  const [period, setPeriod] = useState(30);
  const [now, setNow] = useState(Date.now());
  const [error, setError] = useState<unknown>(null);
  const [attempt, setAttempt] = useState(0);

  useEffect(() => {
    let stale = false;
    setError(null);
    api.get<{ code: string; seconds_remaining: number }>(path)
      .then((r) => {
        if (stale) return;
        setCode(r.code);
        setPeriod(Math.max(30, r.seconds_remaining));
        setExpires(Date.now() + r.seconds_remaining * 1000);
        setNow(Date.now());
      })
      .catch((e) => { if (!stale) { setCode(null); setError(new Error(errorMessage(e))); } });
    return () => { stale = true; };
  }, [path, attempt]);

  useEffect(() => {
    if (!code) return;
    const t = setInterval(() => setNow(Date.now()), 250);
    return () => clearInterval(t);
  }, [code]);
  // When the code runs out, fetch the next one (slightly late so the server has rolled over).
  // Each fetch is an audited view, so ask exactly once per expiry, not once per clock tick.
  const askedFor = useRef(0);
  useEffect(() => {
    if (code && now >= expires + 300 && askedFor.current !== expires) {
      askedFor.current = expires;
      setAttempt((n) => n + 1);
    }
  }, [code, now, expires]);

  if (error) {
    return (
      <div className="space-y-2">
        <ErrorNote error={error} />
        <Button size="sm" icon={RefreshCw} onClick={() => setAttempt((n) => n + 1)}>Try again</Button>
      </div>
    );
  }
  if (!code) return <div className="flex items-center gap-2 text-[13px] text-ink-500"><Spinner className="size-4" />Getting the current code…</div>;

  const left = Math.max(0, (expires - now) / 1000);
  const frac = Math.min(1, left / period);
  const r = 15;
  const c = 2 * Math.PI * r;
  const urgent = left <= 5;
  return (
    <div className="flex items-center gap-3 rounded-md border border-ink-200 bg-ink-50 px-3 py-2">
      <svg viewBox="0 0 36 36" className="size-10 shrink-0 -rotate-90" role="img" aria-label={`${Math.ceil(left)} seconds until the code changes`}>
        <circle cx="18" cy="18" r={r} fill="none" strokeWidth="3" className="stroke-ink-200" />
        <circle cx="18" cy="18" r={r} fill="none" strokeWidth="3" strokeLinecap="round" strokeDasharray={c} strokeDashoffset={c * (1 - frac)} className={cx("transition-[stroke-dashoffset] duration-300 ease-linear", urgent ? "stroke-red-500" : "stroke-emerald-500")} />
        <text x="18" y="18" textAnchor="middle" dominantBaseline="central" transform="rotate(90 18 18)" className={cx("text-[11px] font-semibold tabular-nums", urgent ? "fill-red-600" : "fill-ink-700")}>{Math.ceil(left)}</text>
      </svg>
      <div className="min-w-0 flex-1">
        <div className={cx("font-mono text-2xl leading-none font-semibold tracking-[0.12em] tabular-nums", urgent ? "text-red-600" : "text-ink-900")}>{code.slice(0, 3)} {code.slice(3)}</div>
        <div className="mt-1 text-[12px] text-ink-500">One-time code · refreshes automatically</div>
      </div>
      <CopyButton text={code} label="Copy code" />
    </div>
  );
}

// ---------------------------------------------------------------- password generator

const SETS = {
  lower: "abcdefghijklmnopqrstuvwxyz",
  upper: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
  digits: "0123456789",
  symbols: "!@#$%^&*()-_=+[]{};:,.?",
};
const LOOKALIKE = /[O0oIl1|]/g;

export type GeneratorOptions = { length: number; lower: boolean; upper: boolean; digits: boolean; symbols: boolean; avoidLookalike: boolean };
export const defaultGenerator: GeneratorOptions = { length: 20, lower: true, upper: true, digits: true, symbols: true, avoidLookalike: true };

function randomInt(max: number): number {
  // Rejection sampling keeps the distribution uniform.
  const limit = Math.floor(0x100000000 / max) * max;
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0]! < limit) return buf[0]! % max;
  }
}

export function generatePassword(o: GeneratorOptions): string {
  const sets = (["lower", "upper", "digits", "symbols"] as const)
    .filter((k) => o[k])
    .map((k) => (o.avoidLookalike ? SETS[k].replace(LOOKALIKE, "") : SETS[k]));
  if (!sets.length) return "";
  const all = sets.join("");
  const chars: string[] = [];
  // One from each chosen class, then fill, then shuffle.
  for (const s of sets) if (chars.length < o.length) chars.push(s[randomInt(s.length)]!);
  while (chars.length < o.length) chars.push(all[randomInt(all.length)]!);
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j]!, chars[i]!];
  }
  return chars.join("");
}

/** Length and character-class options; `onGenerate` receives each new password. */
export function PasswordGenerator({ onGenerate }: { onGenerate: (password: string) => void }) {
  const [o, setO] = useState<GeneratorOptions>(defaultGenerator);
  const none = !o.lower && !o.upper && !o.digits && !o.symbols;
  const set = (patch: Partial<GeneratorOptions>) => setO((cur) => ({ ...cur, ...patch }));
  return (
    <div className="rounded-lg border border-ink-200 bg-ink-50/70 p-3">
      <div className="flex items-center gap-3">
        <label htmlFor="pwgen-length" className="text-[13px] font-medium text-ink-700">Length</label>
        <input id="pwgen-length" type="range" min={8} max={64} value={o.length} onChange={(e) => set({ length: Number(e.target.value) })} className="flex-1 accent-brand-600" />
        <span className="w-7 text-right text-[13px] font-semibold text-ink-900 tabular-nums">{o.length}</span>
      </div>
      <div className="mt-2.5 flex flex-wrap gap-x-4 gap-y-1.5">
        <Checkbox checked={o.lower} onChange={(v) => set({ lower: v })} label="a-z" />
        <Checkbox checked={o.upper} onChange={(v) => set({ upper: v })} label="A-Z" />
        <Checkbox checked={o.digits} onChange={(v) => set({ digits: v })} label="0-9" />
        <Checkbox checked={o.symbols} onChange={(v) => set({ symbols: v })} label="Symbols" />
        <Checkbox checked={o.avoidLookalike} onChange={(v) => set({ avoidLookalike: v })} label="Skip look-alikes (O, 0, l, 1)" />
      </div>
      <div className="mt-3 flex items-center gap-2">
        <Button size="sm" variant="primary" icon={Wand2} disabled={none} onClick={() => onGenerate(generatePassword(o))}>Generate password</Button>
        {none && <span className="text-[12px] text-red-600">Choose at least one character type.</span>}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- write-only inputs for edit forms

export type SecretDraft = { value: string; clear: boolean };
export const emptySecret: SecretDraft = { value: "", clear: false };

/** Adds a secret to a request body: on create only when filled; on edit, omitted to keep or "" to clear. */
export function putSecret(body: Record<string, unknown>, name: string, d: SecretDraft, editing: boolean) {
  if (d.clear && editing) body[name] = "";
  else if (d.value !== "") body[name] = d.value;
}

/**
 * Input for a write-only secret. When a value is already stored, leaving it blank keeps it and "Remove" clears it.
 * `visible` shows the typed text (used after generating a password).
 */
export function SecretInput({ label, stored, draft, onChange, multiline, visible, onToggleVisible, placeholder, mono = true, hint, action }: {
  label: string; stored: boolean; draft: SecretDraft; onChange: (d: SecretDraft) => void; multiline?: boolean;
  visible?: boolean; onToggleVisible?: () => void; placeholder?: string; mono?: boolean; hint?: ReactNode; action?: ReactNode;
}) {
  const ph = stored ? "Stored. Leave blank to keep it" : placeholder;
  return (
    <div>
      <div className="mb-1 flex items-center justify-between gap-2">
        <span className="text-[13px] font-medium text-ink-700">{label}</span>
        {stored && !draft.clear && draft.value === "" && (
          <button type="button" className="text-[12px] font-medium text-red-600 hover:underline" onClick={() => onChange({ value: "", clear: true })}>Remove stored value</button>
        )}
      </div>
      {draft.clear ? (
        <div className="flex h-9 items-center justify-between gap-2 rounded-md border border-red-200 bg-red-50 px-3 text-[13px] text-red-800">
          Will be removed when you save
          <Button size="sm" variant="ghost" icon={Undo2} className="h-6!" onClick={() => onChange({ value: "", clear: false })}>Keep</Button>
        </div>
      ) : multiline ? (
        <Textarea rows={3} value={draft.value} placeholder={ph} onChange={(e) => onChange({ value: e.target.value, clear: false })} />
      ) : (
        <div className="flex gap-1.5">
          <div className="relative min-w-0 flex-1">
            <Input
              type={onToggleVisible && !visible ? "password" : "text"}
              autoComplete={onToggleVisible ? "new-password" : "off"}
              value={draft.value}
              placeholder={ph}
              onChange={(e) => onChange({ value: e.target.value, clear: false })}
              className={cx(mono && "font-mono", onToggleVisible && "pr-9!")}
            />
            {onToggleVisible && (
              <button type="button" aria-label={visible ? `Hide ${label.toLowerCase()}` : `Show ${label.toLowerCase()}`} onClick={onToggleVisible} className="absolute top-1/2 right-1.5 flex size-6 -translate-y-1/2 items-center justify-center rounded text-ink-400 hover:bg-ink-100 hover:text-ink-700">
                {visible ? <EyeOff className="size-4" /> : <Eye className="size-4" />}
              </button>
            )}
          </div>
          {action}
        </div>
      )}
      {hint && !draft.clear && <span className="mt-1 block text-xs text-ink-500">{hint}</span>}
    </div>
  );
}
