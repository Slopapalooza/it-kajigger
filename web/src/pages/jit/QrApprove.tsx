// QR technician sign-in approval, opened on a phone from the code on a device's sign-in or unlock screen.
// Loading the page approves nothing: the technician compares the device, types the 6-digit code shown on that
// screen, and presses Approve. Signed-out visitors sign in normally (with two-factor) and come back here.
import { useQuery } from "@tanstack/react-query";
import { Ban, CheckCircle2, Clock, QrCode, ShieldAlert, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Navigate, useLocation, useParams } from "react-router";
import { BrandLogo } from "@/components/BrandLogo";
import { Button, ErrorNote, Field, Input, Loading, Select } from "@/components/ui";
import { ApiError, errorMessage } from "@/lib/api";
import { can, useAuthStatus } from "@/lib/scope";
import { jitApi, PERM } from "./api";
import { fmtLeft, PlainText, SECOND_FACTOR_TEXT, secondFactorProblem, useNow } from "./shared";

const CHALLENGE_ID = /^[A-Za-z0-9_-]{8,128}$/;

const isStaleState = (e: unknown): e is ApiError => e instanceof ApiError && e.status === 409 && e.code === "stale_state" && !!e.message.trim();

/**
 * Grant-producing actions need a person signed in with a second factor, never an API key (D21). The server answers
 * 401 or 403; the code names the reason (matched loosely, with the message as a fallback).
 */
function signInProblem(e: unknown): string | null {
  const p = secondFactorProblem(e, "Approving a technician sign-in");
  return p && p === SECOND_FACTOR_TEXT ? `${p} Scan the code on the device again afterwards.` : p;
}

type Outcome =
  | { kind: "approved" } | { kind: "denied" } | { kind: "canceled" } | { kind: "refused"; reason: string | null }
  | { kind: "failed"; reason: string | null } | { kind: "stale"; message: string };

/** What an approve or deny answer means when it is not the expected state. */
const ENDED: Record<string, string> = {
  expired: "The request expired before the answer arrived.",
  failed: "The server ended this request: too many wrong codes, or it refused to issue access.",
};

const CANCELED_TITLE = "The device asked for a new code";
const CANCELED_TEXT = "This sign-in request was canceled on the device, or replaced by a new code. If the device shows a new QR code, scan that one.";

function Shell({ children }: { children: ReactNode }) {
  const { data } = useAuthStatus();
  return (
    <div className="min-h-dvh bg-ink-50 px-4 py-6">
      <div className="mx-auto w-full max-w-md">
        <div className="mb-4 flex justify-center">
          {data?.logo_url ? <BrandLogo src={data.logo_url} alt={data.company_name ?? ""} className="h-10" /> : <span className="text-base font-semibold text-ink-800">{data?.company_name ?? "IT-Kajigger"}</span>}
        </div>
        <main className="rounded-xl border border-ink-200 bg-white p-5 shadow-card">{children}</main>
      </div>
    </div>
  );
}

export default function QrApprove() {
  const status = useAuthStatus();
  const location = useLocation();
  // Wait for a refetch in progress too: right after signing in, the cached answer may still say "signed out".
  if (status.isLoading || (status.isFetching && !status.data?.user)) return <Shell><Loading /></Shell>;
  if (!status.data?.user) {
    // The sign-in page sends the technician back here afterwards (password and single sign-on both honor "from").
    return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  }
  return <Approve />;
}

function Approve() {
  const { challengeId = "" } = useParams();
  const status = useAuthStatus();
  const user = status.data!.user!;
  const allowed = can(user, PERM.technician) && user.role !== "readonly";
  const valid = CHALLENGE_ID.test(challengeId);
  const fetchedAt = useRef(0);
  const q = useQuery({
    queryKey: ["jit", "qr", challengeId],
    queryFn: async () => {
      const c = await jitApi.qr(challengeId);
      fetchedAt.current = Date.now();
      return c;
    },
    enabled: valid && allowed,
    retry: false,
    refetchOnWindowFocus: false,
  });
  const c = q.data;
  const now = useNow(500);
  const [code, setCode] = useState("");
  const [minutes, setMinutes] = useState<number | null>(null);
  const [busy, setBusy] = useState<null | "approve" | "deny">(null);
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState<Outcome | null>(null);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (c && minutes === null) setMinutes(Math.min(c.default_minutes ?? 30, c.max_minutes ?? 60));
  }, [c, minutes]);

  if (!valid) return <Shell><Problem icon={XCircle} title="This link is not valid">Scan the code on the device screen again.</Problem></Shell>;
  if (!allowed) return <Shell><Problem icon={ShieldAlert} title="Your role cannot approve technician sign-ins">Ask an administrator for the "Use Technician Mode and QR sign-in" permission.</Problem></Shell>;
  if (q.isLoading) return <Shell><Loading /></Shell>;
  if (q.error || !c) {
    const signIn = signInProblem(q.error);
    if (signIn) return <Shell><Problem icon={ShieldAlert} title="Sign in again to approve">{signIn}</Problem></Shell>;
    const nf = q.error instanceof ApiError && (q.error.status === 404 || q.error.status === 403);
    return <Shell><Problem icon={XCircle} title={nf ? "This sign-in request was not found" : "Could not load the request"}>{nf ? "It may have expired, or it belongs to a client you cannot access. Scan the code on the device again." : errorMessage(q.error)}</Problem></Shell>;
  }

  // Count down from the server's "seconds left" when it gives one, so a phone with a wrong clock still shows the truth.
  const deadline = c.expires_in_s !== null && c.expires_in_s !== undefined ? fetchedAt.current + c.expires_in_s * 1000 : new Date(c.expires_at).getTime();
  const left = deadline - now;
  const expired = left <= 0 || c.state === "expired";
  const maxMinutes = c.max_minutes ?? 60;
  const defaultMinutes = Math.min(c.default_minutes ?? 30, maxMinutes);
  // The policy's default and maximum are always offered, whatever they are.
  const choices = [...new Set([15, 30, 45, 60, defaultMinutes, maxMinutes])].filter((m) => m > 0 && m <= maxMinutes).sort((a, b) => a - b);
  const codeLen = c.match_code_length && c.match_code_length >= 4 && c.match_code_length <= 12 ? c.match_code_length : 6;
  const codeOk = code.length === codeLen && /^\d+$/.test(code);

  const approve = async () => {
    if (!codeOk || expired || busy) return;
    setBusy("approve");
    setError(null);
    try {
      const res = await jitApi.qrApprove(c.challenge_id, code, minutes ?? defaultMinutes);
      // "Approved" only when the answer says so and a grant was issued; anything else is shown as it is.
      if (res?.grant_state === "refused") setDone({ kind: "refused", reason: res.grant_refusal ?? null });
      else if (res?.state === "approved") setDone({ kind: "approved" });
      else if (res?.state === "denied") setDone({ kind: "denied" });
      else if (res?.state === "canceled") setDone({ kind: "canceled" });
      else setDone({ kind: "failed", reason: (res?.state && ENDED[res.state]) || null });
    } catch (e) {
      if (isStaleState(e)) return setDone({ kind: "stale", message: e.message });
      setCode("");
      codeRef.current?.focus();
      void q.refetch(); // attempts left, or the challenge failed after too many wrong codes
      setError(new Error(signInProblem(e) ?? (e instanceof ApiError && e.status === 422
        ? `That code does not match, or the request expired. Type the ${codeLen} digits shown on the device screen. Five wrong codes cancel the request.`
        : errorMessage(e))));
    } finally {
      setBusy(null);
    }
  };
  const deny = async () => {
    if (busy) return;
    setBusy("deny");
    setError(null);
    try {
      const res = await jitApi.qrDeny(c.challenge_id);
      if (!res?.state || res.state === "denied") setDone({ kind: "denied" });
      else if (res.state === "canceled") setDone({ kind: "canceled" });
      else setDone({ kind: "failed", reason: ENDED[res.state] ?? null });
    } catch (e) {
      if (isStaleState(e)) return setDone({ kind: "stale", message: e.message });
      setError(new Error(signInProblem(e) ?? errorMessage(e)));
    } finally {
      setBusy(null);
    }
  };

  if (done?.kind === "approved") {
    return <Shell><Problem icon={CheckCircle2} tone="green" title="Approved">The device can now sign in with a temporary administrator account. The account is deleted when the time ends; the device's Admin access tab shows when that is confirmed.</Problem></Shell>;
  }
  if (done?.kind === "refused") {
    return <Shell><Problem icon={ShieldAlert} title="Not approved: the server refused to issue access">{done.reason ? <PlainText value={done.reason} /> : "No reason was given."} The device does not sign in.</Problem></Shell>;
  }
  if (done?.kind === "stale") {
    // The server's 409 answer is a full sentence about the request's state (already approved, denied, expired, canceled).
    return <Shell><Problem icon={XCircle} title="This request can no longer be answered"><PlainText value={done.message} /></Problem></Shell>;
  }
  if (done?.kind === "canceled" || c.state === "canceled") return <Shell><Problem icon={Ban} title={CANCELED_TITLE}>{CANCELED_TEXT}</Problem></Shell>;
  if (done?.kind === "failed") {
    return <Shell><Problem icon={XCircle} title="The approval did not go through">{done.reason ?? "The server did not confirm it."} Start again from the device.</Problem></Shell>;
  }
  if (done?.kind === "denied" || c.state === "denied") return <Shell><Problem icon={Ban} title="Denied">The sign-in was declined.</Problem></Shell>;
  if (c.state === "approved" || c.state === "account_created" || c.state === "credential_released" || c.state === "signed_in") {
    const step = { approved: "Approved; the device has not picked it up yet.", account_created: "The device created the temporary account.", credential_released: "The device is signing in.", signed_in: "The technician is signed in." }[c.state];
    return <Shell><Problem icon={CheckCircle2} tone="green" title="Already approved">{step} Nothing more to do here.</Problem></Shell>;
  }
  if (c.state === "failed") return <Shell><Problem icon={XCircle} title="This sign-in request failed">Too many wrong codes were typed, or the server refused to issue access. Ask for a new code on the device.</Problem></Shell>;

  return (
    <Shell>
      <h1 className="flex items-center gap-2 text-lg font-semibold text-ink-900"><QrCode className="size-5 text-brand-600" aria-hidden />
        {c.surface === "unlock" ? "Approve unlocking a technician's admin session" : "Approve a technician sign-in"}
      </h1>
      <p className="mt-1 text-[13px] text-ink-600">Signed in as {user.name}. Approve only a sign-in you started yourself, at a screen you can see.</p>

      <dl className="mt-4 divide-y divide-ink-100 rounded-lg border border-ink-200 text-[14px]">
        <Row label="Client"><PlainText value={c.client_name} /></Row>
        <Row label="Device"><strong className="font-semibold"><PlainText value={c.device_name} /></strong></Row>
        {c.hostname && c.hostname !== c.device_name && <Row label="Host name"><PlainText value={c.hostname} mono /></Row>}
        {c.asset && <Row label="Asset"><PlainText value={c.asset} /></Row>}
        {(c.manufacturer || c.model) && <Row label="Model"><PlainText value={[c.manufacturer, c.model].filter(Boolean).join(" ")} /></Row>}
        <Row label="Screen">{c.surface === "unlock" ? "Unlock of a technician's admin session" : "Sign-in"}</Row>
        <Row label="Expires">
          <span role="timer" aria-live="off" className={expired ? "font-semibold text-red-700" : left < 15_000 ? "font-semibold text-red-700 tabular-nums" : "tabular-nums"}>
            {expired ? "Expired" : `${fmtLeft(left)} left`}
          </span>
        </Row>
      </dl>

      {expired ? (
        <Problem icon={Clock} title="This request expired">Choose "Temporary technician access" on the device again to get a new code.</Problem>
      ) : (
        <form className="mt-5 space-y-4" onSubmit={(e) => { e.preventDefault(); void approve(); }}>
          <Field label="Code shown on the device screen" required hint={`Compare the device name above with the screen, then type the ${codeLen} digits it shows.${c.attempts_left !== null && c.attempts_left !== undefined && c.attempts_left < 5 ? ` ${c.attempts_left} tries left.` : ""}`}>
            <Input
              ref={codeRef}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, "").slice(0, codeLen))}
              inputMode="numeric"
              autoComplete="off"
              pattern={`[0-9]{${codeLen}}`}
              maxLength={codeLen}
              aria-describedby="qr-code-help"
              className="h-12 text-center font-mono text-2xl tracking-[0.4em]"
            />
          </Field>
          <span id="qr-code-help" className="sr-only">{codeLen} digits</span>
          {c.surface === "logon" && (
            <Field label="Access lasts">
              <Select value={minutes ?? defaultMinutes} onChange={(e) => setMinutes(Number(e.target.value))}>
                {choices.map((m) => <option key={m} value={m}>{m} minutes{m === defaultMinutes ? " (default)" : m === maxMinutes ? " (longest allowed)" : ""}</option>)}
              </Select>
            </Field>
          )}
          <ErrorNote error={error} />
          <div className="grid grid-cols-2 gap-2">
            <Button type="button" variant="secondary" className="h-11" icon={Ban} loading={busy === "deny"} onClick={deny}>Deny</Button>
            <Button type="submit" variant="primary" className="h-11" loading={busy === "approve"} disabled={!codeOk}>Approve</Button>
          </div>
          <p className="text-[12px] text-ink-500">
            Scanning a code does not prove you are at the device. The temporary account is a full administrator while it exists, and it is deleted when the time ends.
          </p>
        </form>
      )}
    </Shell>
  );
}

function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <div className="flex gap-3 px-3 py-2">
      <dt className="w-20 shrink-0 text-ink-500">{label}</dt>
      <dd className="min-w-0 flex-1 text-ink-900">{children}</dd>
    </div>
  );
}

function Problem({ icon: Icon, title, children, tone }: { icon: typeof XCircle; title: string; children?: ReactNode; tone?: "green" }) {
  return (
    <div className="mt-4 flex flex-col items-center py-6 text-center">
      <Icon className={tone === "green" ? "mb-2 size-8 text-emerald-600" : "mb-2 size-8 text-ink-400"} aria-hidden />
      <p className="font-semibold text-ink-900">{title}</p>
      {children && <p className="mt-1 max-w-sm text-[13px] text-ink-600">{children}</p>}
    </div>
  );
}
