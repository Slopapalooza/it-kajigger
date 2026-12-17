// "Remote support code": makes a code that lets someone run ITKJ Remote Support on a computer IT-Kajigger does not manage
// (docs/remote-access.md "Remote support"). The code is shown once; the dialog then follows the request until the
// person is waiting, and connects.
import { useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Headset, Mail, MonitorPlay } from "lucide-react";
import { useRef, useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Badge, Button, Checkbox, ErrorNote, Field, Input, Modal, Select, Spinner, Textarea, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useInvalidate, useIsAdmin, useUser } from "@/lib/scope";
import { ClientSelect } from "@/pages/psa/pickers";
import { minutesLabel } from "./guest";
import { REMOTE_SETTINGS_PATH, useRemoteSettings } from "./remote";
import {
  cancelSupport, CODE_CHOICES, connectSupport, createSupportCode, isSupportEntered, supportStateLabel, supportStateTone, supportWho,
  useSupportRequest, type SupportRequest,
} from "./support";

export type SupportCodeFor = { clientId?: number; ticketId?: number; ticketLabel?: string; forName?: string; email?: string };

export function SupportCodeDialog({ target = {}, onClose }: { target?: SupportCodeFor; onClose: () => void }) {
  const isAdmin = useIsAdmin();
  const user = useUser();
  const qc = useQueryClient();
  const settings = useRemoteSettings();
  const support = settings.data?.support;
  const [f, setF] = useState({
    for_name: target.forName ?? "", email: target.email ?? "", send_email: false, note: "",
    client_id: target.clientId ?? null as number | null, code_minutes: 0,
  });
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((x) => ({ ...x, [k]: v }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [made, setMade] = useState<SupportRequest | null>(null);

  if (made) return <SupportRequestDialog made={made} onClose={onClose} />;

  if (support && !support.ready) {
    return (
      <Modal open onClose={onClose} title="Remote support code" footer={<Button onClick={onClose}>Close</Button>}>
        <p className="text-sm text-ink-700">{support.not_ready_reason}</p>
        {isAdmin && <Link to={REMOTE_SETTINGS_PATH} className="mt-2 inline-block text-sm font-medium text-brand-700 hover:underline">Open the remote access settings</Link>}
      </Modal>
    );
  }

  const maxMinutes = (support?.max_code_days ?? 3) * 1440;
  const minutes = f.code_minutes || Math.min(support?.code_minutes ?? 1440, maxMinutes);
  const choices = [...new Set([...CODE_CHOICES.filter((m) => m <= maxMinutes), minutes])].sort((a, b) => a - b);
  const short = minutes <= (support?.short_code_minutes ?? 60);
  const needsClient = !target.ticketId && !target.clientId && !user.all_clients;

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const r = await createSupportCode({
        client_id: f.client_id ?? undefined, ticket_id: target.ticketId, note: f.note.trim() || undefined, for_name: f.for_name.trim() || undefined,
        email: f.email.trim() || undefined, send_email: f.send_email && !!f.email.trim(), code_minutes: minutes,
      });
      setMade(r);
      void qc.invalidateQueries({ queryKey: ["rmm-support"] });
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title="Remote support code"
      description="The person runs ITKJ Remote Support on their computer and enters the code. When they are waiting, you connect; they accept on their screen. Every code and session is in the audit log."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Headset} type="submit" form="support-code" disabled={saving || !settings.data}>Make code</Button>
        </>
      }
    >
      <form id="support-code" onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        <Field label="Who it is for" hint="Shown next to the request, so you see whether the right person entered the code.">
          <Input value={f.for_name} onChange={(e) => set("for_name", e.target.value)} maxLength={100} placeholder="Pat Smith" autoFocus />
        </Field>
        <Field label="Their email" hint={f.email ? undefined : "To send the code and instructions from IT-Kajigger. Optional."}>
          <Input type="email" value={f.email} onChange={(e) => set("email", e.target.value)} maxLength={254} />
        </Field>
        {target.ticketId ? (
          <Field label="Ticket" className="sm:col-span-2">
            <p className="py-1.5 text-sm text-ink-800">{target.ticketLabel ?? `#${target.ticketId}`}. A note is added to it when the session ends.</p>
          </Field>
        ) : !target.clientId ? (
          <Field label="Client" required={needsClient} hint={needsClient ? undefined : "Optional. Technicians limited to some clients see codes of those clients only."}>
            <ClientSelect value={f.client_id} onChange={(v) => set("client_id", v)} required={needsClient} placeholder={needsClient ? "Choose a client" : "No client"} />
          </Field>
        ) : null}
        <Field label="The code works for" hint={short ? "Six digits, easy to read out on the phone." : "Nine digits, for a code sent ahead."}>
          <Select value={minutes} onChange={(e) => set("code_minutes", Number(e.target.value))}>
            {choices.map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
          </Select>
        </Field>
        <Field label="Note" hint="Recorded in the audit log, and shown in the list." className="sm:col-span-2">
          <Textarea value={f.note} onChange={(e) => set("note", e.target.value)} maxLength={500} rows={2} placeholder="Printer will not print" />
        </Field>
        <div className="sm:col-span-2">
          <Checkbox
            checked={f.send_email && !!f.email.trim()}
            onChange={(v) => set("send_email", v)}
            disabled={!f.email.trim()}
            label="Email the code and the instructions"
          />
        </div>
        {error != null && <ErrorNote error={error} className="sm:col-span-2" />}
      </form>
    </Modal>
  );
}

/** The new code, shown once, and then the request as it goes: entered, waiting, connected, ended. */
function SupportRequestDialog({ made, onClose }: { made: SupportRequest; onClose: () => void }) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const live = useSupportRequest(made.id);
  const r = live.data ?? made;
  const [copied, setCopied] = useState<string | null>(null);
  const copy = async (what: string, text: string) => {
    if (await copyText(text)) {
      setCopied(what);
      toast(`${what} copied`);
    } else {
      toast("It could not be copied. Select it and copy it yourself.", "error");
    }
  };
  const cancel = async () => {
    const entered = isSupportEntered(r);
    if (!(await confirm({
      title: entered ? `End remote support for ${supportWho(r)}?` : "Cancel this code?",
      message: entered ? "The session closes, and the code stops working." : "Nobody can use it any more.",
      confirmLabel: entered ? "End" : "Cancel code", danger: entered,
    }))) return;
    try {
      await cancelSupport(r.id);
      invalidate("rmm-support", "list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const over = r.state === "ended" || r.state === "expired" || r.state === "canceled";
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={r.for_name ? `Remote support for ${r.for_name}` : "Remote support"}
      footer={
        <>
          {!over && <Button onClick={() => void cancel()}>{isSupportEntered(r) ? "End" : "Cancel code"}</Button>}
          <Button variant="primary" onClick={onClose}>{over ? "Done" : "Close"}</Button>
        </>
      }
    >
      {made.code && (
        <div className="rounded-lg border border-ink-200 bg-ink-50 p-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <div className="text-xs font-medium uppercase tracking-wide text-ink-500">Support code</div>
              <div className="mt-1 font-mono text-3xl font-semibold tracking-wider text-ink-900 tabular-nums" aria-label={`Support code ${made.code.split("").join(" ")}`}>
                {made.code_display}
              </div>
            </div>
            <Button icon={copied === "Code" ? Check : Copy} onClick={() => void copy("Code", made.code_display ?? made.code ?? "")}>Copy</Button>
          </div>
          <p className="mt-2 text-[13px] text-ink-600">
            Works until {fmtDateTime(made.code_expires_at)}. <strong>Shown only once:</strong> once this closes, nobody can read it again.
          </p>
          {made.code_note && <p className="mt-1 text-[13px] text-amber-800">{made.code_note}</p>}
        </div>
      )}
      {made.email_sent && <p className="mt-3 flex items-center gap-1.5 text-sm text-emerald-700"><Mail className="size-4" />The code and the instructions were emailed.</p>}
      {made.email_error && <p className="mt-3 text-sm text-red-700">{made.email_error}</p>}
      {made.page_url && r.state === "code" && (
        <div className="mt-4 text-sm text-ink-700">
          <p className="font-medium text-ink-900">Tell them:</p>
          <ol className="mt-1 list-decimal space-y-1 pl-5">
            <li>
              Open <span className="font-mono text-[13px]">{made.page_url}</span>{" "}
              <button type="button" className="text-brand-700 hover:underline" onClick={() => void copy("Address", made.page_url!)}>copy</button>{" "}
              and download ITKJ Remote Support.
            </li>
            <li>Run it, and enter your name and the code.</li>
            <li>When I connect, choose Accept.</li>
          </ol>
        </div>
      )}
      <div className="mt-5 border-t border-ink-100 pt-4">
        <SupportRequestStatus request={r} />
      </div>
    </Modal>
  );
}

/** Where a request stands, with Connect when the person is waiting. */
export function SupportRequestStatus({ request: r }: { request: SupportRequest }) {
  if (r.state === "code") {
    return (
      <p className="flex items-center gap-2 text-sm text-ink-600">
        <Spinner className="size-4" />
        {r.code_expired ? "The code has expired." : "Waiting for someone to enter the code. You can close this: the request shows on Remote sessions."}
      </p>
    );
  }
  if (r.state === "ended" || r.state === "expired" || r.state === "canceled") {
    return (
      <div className="text-sm">
        <Badge tone={supportStateTone[r.state]} dot>{supportStateLabel[r.state]}</Badge>
        {r.end_reason && <p className="mt-1.5 text-ink-700">{r.end_reason}</p>}
      </div>
    );
  }
  return (
    <div className="flex flex-wrap items-start justify-between gap-3">
      <SupportWhoDetails request={r} />
      <SupportConnectButton request={r} />
    </div>
  );
}

/** Who entered the code, from where, and anything that does not add up. */
export function SupportWhoDetails({ request: r }: { request: SupportRequest }) {
  return (
    <div className="min-w-0 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-ink-900">{supportWho(r)}</span>
        <Badge tone={supportStateTone[r.state]} dot>{r.live_session?.status === "connected" ? `Connected: ${r.live_session.user_name}` : supportStateLabel[r.state]}</Badge>
      </div>
      <div className="mt-0.5 text-[12.5px] text-ink-500">
        {[r.os, r.windows_user && `signed in as ${r.windows_user}`, r.entered_ip && `from ${r.entered_ip}`, r.entered_at && `entered ${timeAgo(r.entered_at)}`]
          .filter(Boolean).join(", ")}
      </div>
      {r.name_differs && <div className="mt-1 text-[12.5px] text-amber-800">The code was made for {r.for_name}.</div>}
      {r.reused_at && (
        <div className="mt-1 text-[12.5px] text-amber-800">
          The code was entered again from {r.reused_ip}{r.reused_name ? ` by "${r.reused_name}"` : ""} {timeAgo(r.reused_at)}. Make sure this is the right computer.
        </div>
      )}
    </div>
  );
}

/** Connect (and a View only tick) for a waiting request; the session's state otherwise. */
export function SupportConnectButton({ request: r, size }: { request: SupportRequest; size?: "sm" }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const frame = useRef<HTMLIFrameElement>(null);
  const [viewOnly, setViewOnly] = useState(false);
  const [busy, setBusy] = useState(false);
  const s = r.live_session;
  if (r.state !== "waiting" && r.state !== "connected") return null;
  if (s && (s.status === "connected" || s.reconnecting)) return null;
  if (!r.app_ready) {
    return <span className="flex items-center gap-1.5 text-[12.5px] text-ink-500"><Spinner className="size-3.5" />ITKJ Remote Support is starting</span>;
  }
  const connect = async () => {
    setBusy(true);
    try {
      await connectSupport(r.id, frame.current, { view_only: viewOnly });
      toast("Opening ITKJ Remote Viewer. The person accepts on their screen.");
      invalidate("rmm-support", "list");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex items-center gap-3">
      {s && s.status === "launched" && <span className="text-[12.5px] text-ink-500">{s.no_answer ? "No answer yet" : "Connecting…"}</span>}
      <Checkbox checked={viewOnly} onChange={setViewOnly} label="View only" />
      <Button size={size} variant="primary" icon={MonitorPlay} loading={busy} onClick={() => void connect()}>{s ? "Connect again" : "Connect"}</Button>
      {/* The launch link is opened here: a custom-protocol address never loads a page, so the frame stays empty. */}
      <iframe ref={frame} title="ITKJ Remote Viewer launcher" aria-hidden tabIndex={-1} className="hidden" />
    </div>
  );
}
