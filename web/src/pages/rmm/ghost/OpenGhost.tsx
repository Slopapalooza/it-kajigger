// The device header's Ghost Shell button and the dialog that opens a workspace.
import { Ghost, ShieldAlert } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useNavigate } from "react-router";
import { Button, cx, ErrorNote, Field, Input, Modal, Select, Textarea, Tooltip } from "@/components/ui";
import { api, ApiError } from "@/lib/api";
import { useInvalidate, useScope } from "@/lib/scope";
import { PANEL_LABEL, PANELS, useEligibility, type Eligibility, type Workspace } from "./api";

export function GhostButton({ deviceId, osFamily }: { deviceId: number; osFamily: string | null | undefined }) {
  const scope = useScope();
  const navigate = useNavigate();
  const [open, setOpen] = useState(false);
  const { data } = useEligibility(deviceId, osFamily === "windows");
  if (osFamily !== "windows" || !data) return null;
  if (data.open) {
    return (
      <Button className={ghostButtonClass} icon={Ghost} onClick={() => navigate(scope.forClient(data.device.client_id, `/devices/${deviceId}/ghost`))}>
        Return to Ghost Shell
      </Button>
    );
  }
  if (!data.available) {
    return (
      <Tooltip content={data.reason}>
        <span>
          <Button icon={Ghost} disabled className="pointer-events-none">Ghost Shell</Button>
        </span>
      </Tooltip>
    );
  }
  return (
    <>
      <Button className={ghostButtonClass} icon={Ghost} onClick={() => setOpen(true)}>Ghost Shell</Button>
      {open && <OpenGhostDialog info={data} onClose={() => setOpen(false)} />}
    </>
  );
}

const ghostButtonClass = "border-violet-300 bg-violet-50 text-violet-900 hover:bg-violet-100 [&_svg]:text-violet-700";

function Tags({ items, writable }: { items: string[]; writable?: boolean }) {
  if (!items.length) return <span className="text-ink-500">None</span>;
  return (
    <>
      {items.map((p) => (
        <span key={p} className={cx("rounded-md border px-1.5 py-px text-xs", writable ? "border-brand-300 bg-brand-50 text-brand-800" : "border-ink-200 bg-white text-ink-700")}>
          {PANEL_LABEL[p as keyof typeof PANEL_LABEL] ?? p}
        </span>
      ))}
    </>
  );
}

/** The address of a workspace's view, such as Disk space with a folder open. */
export const ghostView = (deviceId: number, view?: Record<string, string>) => `/devices/${deviceId}/ghost${view ? `?${new URLSearchParams(view)}` : ""}`;

/** `view` is what the workspace opens with; without it, its first panel. */
export function OpenGhostDialog({ info, view, onClose }: { info: Eligibility; view?: Record<string, string>; onClose: () => void }) {
  const scope = useScope();
  const navigate = useNavigate();
  const invalidate = useInvalidate();
  const p = info.policy;
  const [ticket, setTicket] = useState("");
  const [purpose, setPurpose] = useState("");
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  useEffect(() => setError(null), [code, ticket]);
  const user = info.device.last_user ? info.device.last_user.split("\\").pop() : null;
  const who = user ?? "The signed-in user";
  const readOnly = p.read.filter((x) => !p.write.includes(x));
  // The authenticator code is asked for only when the device's policy turns it on.
  const needCode = p.require_code;
  const codeMissing = needCode && (!info.totp_enabled || !/^\d{6}$/.test(code.trim()));

  const submit = async () => {
    setBusy(true);
    setError(null);
    try {
      const ws = await api.post<Workspace>(`/rmm/devices/${info.device.id}/ghost`, {
        code: needCode ? code.trim() : undefined, ticket_id: ticket ? Number(ticket) : null, purpose,
      });
      invalidate("ghost-eligibility", "ghost-workspaces");
      navigate(scope.forClient(ws.client_id, ghostView(ws.device_id, view)));
    } catch (e) {
      setError(e);
      if (e instanceof ApiError && e.code === "totp_invalid") setCode("");
      setBusy(false);
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      title={<span className="flex items-center gap-2.5"><span className="flex size-8 items-center justify-center rounded-lg bg-[#2e1f5e] text-violet-300"><Ghost className="size-[18px]" /></span>Open Ghost Shell on {info.device.name}</span>}
      description={`Work on this device in the background. ${who} keeps working, and nothing on their screen changes.`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={Ghost} loading={busy} disabled={codeMissing} onClick={() => void submit()}>
            Open workspace
          </Button>
        </>
      }
    >
      <div className="space-y-4 text-sm">
        <Field label="Ticket" hint="Optional. Recorded with every change you make.">
          <Select value={ticket} onChange={(e) => setTicket(e.target.value)}>
            <option value="">No ticket</option>
            {info.tickets.map((t) => (
              <option key={t.id} value={t.id}>#{t.number} · {t.subject}{t.this_device ? " (this device)" : ""}</option>
            ))}
          </Select>
        </Field>
        <Field label="Reason" hint="Optional. Recorded in the audit log.">
          <Textarea rows={2} value={purpose} maxLength={500} onChange={(e) => setPurpose(e.target.value)} placeholder="What you are going to do" />
        </Field>
        <div className="space-y-2 rounded-lg border border-ink-100 bg-ink-50 p-3 text-[13px]">
          <Row label="Can change"><Tags items={p.write} writable /></Row>
          <Row label="Read only"><Tags items={readOnly} /></Row>
          <Row label="Terminal">
            {p.terminal === "system" && info.switches.terminal
              ? <span className="rounded-md border border-brand-300 bg-brand-50 px-1.5 py-px text-xs text-brand-800">PowerShell or Command Prompt, as SYSTEM</span>
              : <span className="text-ink-500">Off</span>}
          </Row>
          <Row label="Length">{p.hours} hours, renewable</Row>
          <Row label={user ? `${user} sees` : "The user sees"}>
            {p.notice === "tray" ? "A small tray notice that someone is working in the background" : "Nothing"}
          </Row>
          <p className="text-xs text-ink-500">
            From the policy{" "}
            {info.policy_id
              ? <Link to={scope.to(`/policies/${info.policy_id}?section=ghost`)} className="font-medium text-brand-700 hover:underline">{info.policy_name}</Link>
              : `"${info.policy_name}"`}
            . Restarts and other disruptive changes still ask you to confirm.
          </p>
          {PANELS.every((x) => !p.read.includes(x)) && <p className="text-xs text-amber-800">The policy allows no panels; only the terminal is available.</p>}
        </div>
        {!needCode ? null : info.totp_enabled ? (
          <Field label="Authenticator code" hint="Asked for every time a workspace opens on this device.">
            <Input
              className="max-w-56 tracking-[0.2em]"
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="6-digit code"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              onKeyDown={(e) => e.key === "Enter" && !codeMissing && void submit()}
              autoFocus
            />
          </Field>
        ) : (
          <div className="flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
            <ShieldAlert className="mt-0.5 size-4 shrink-0" />
            <span>The policy "{info.policy_name}" asks for an authenticator code, and your account has no two-step sign-in yet. Turn it on in <Link to={scope.to("/account")} className="font-medium underline">My account</Link>, then come back.</span>
          </div>
        )}
        <ErrorNote error={error} />
      </div>
    </Modal>
  );
}

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className="flex flex-wrap items-center gap-1.5">
      <b className="min-w-26 font-semibold text-ink-700">{label}</b>
      {children}
    </div>
  );
}
