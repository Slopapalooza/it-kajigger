// "Invite a guest": makes a link that lets someone outside the company see or control this device through ITKJ Remote
// until it expires (docs/remote-access.md "Guest access"). The link is shown once.
import { useQueryClient } from "@tanstack/react-query";
import { Check, Copy, Mail, UserPlus } from "lucide-react";
import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { Button, Checkbox, ErrorNote, Field, Input, Modal, Select, Textarea, useFeedback } from "@/components/ui";
import { copyText } from "@/lib/clipboard";
import { fmtDateTime } from "@/lib/format";
import { useIsAdmin } from "@/lib/scope";
import { useDevicePolicy } from "./device/policy";
import { createGuestLink, EXPIRY_CHOICES, minutesLabel, SESSION_CHOICES, type GuestAccess, type GuestLink } from "./guest";
import { REMOTE_SETTINGS_PATH, useRemoteSettings, type RemoteTarget } from "./remote";
import { deviceName } from "./types";

export function GuestInviteDialog({ device, onClose }: { device: RemoteTarget; onClose: () => void }) {
  const name = deviceName(device);
  const isAdmin = useIsAdmin();
  const qc = useQueryClient();
  const settings = useRemoteSettings();
  const guest = settings.data?.guest;
  const policy = useDevicePolicy(device.id).data?.config?.remote ?? {};
  const allows = (k: string) => policy[k] !== false;
  const policyAccess = device.remote?.access ?? (policy.access as string | undefined) ?? "prompt_if_signed_in";
  const guestAllowed = policy.guest?.links !== false;

  const [f, setF] = useState({
    guest_name: "", guest_org: "", guest_email: "", reason: "", message: "", device_label: name,
    access: "prompt" as GuestAccess, control: true, clipboard: false, file_transfer: false, audio: false,
    session_minutes: guest?.default_session_minutes ?? 180, expires_in_minutes: 1440, single_use: false, send_email: false,
  });
  const [singleTouched, setSingleTouched] = useState(false);
  const set = <K extends keyof typeof f>(k: K, v: (typeof f)[K]) => setF((x) => ({ ...x, [k]: v }));
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [made, setMade] = useState<GuestLink | null>(null);

  const maxMinutes = (guest?.max_link_days ?? 7) * 1440;
  const expiries = EXPIRY_CHOICES.filter((m) => m <= maxMinutes);
  const sessions = SESSION_CHOICES.filter((m) => m <= (guest?.max_session_minutes ?? 720));

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const link = await createGuestLink(device.id, {
        ...f,
        guest_email: f.guest_email.trim() || undefined,
        send_email: f.send_email && !!f.guest_email.trim(),
      });
      setMade(link);
      void qc.invalidateQueries({ queryKey: ["rmm-guest-links"] });
    } catch (err) {
      setError(err);
    } finally {
      setSaving(false);
    }
  };

  if (made) return <LinkMade link={made} onClose={onClose} />;

  const notReady = guest && !guest.ready ? guest.not_ready_reason : !guestAllowed ? "This device's policy does not allow guest links." : null;
  if (notReady) {
    return (
      <Modal open onClose={onClose} title={`Invite a guest to ${name}`} footer={<Button onClick={onClose}>Close</Button>}>
        <p className="text-sm text-ink-700">{notReady}</p>
        {guest && !guest.ready && (isAdmin
          ? <Link to={REMOTE_SETTINGS_PATH} className="mt-2 inline-block text-sm font-medium text-brand-700 hover:underline">Open the remote access settings</Link>
          : <p className="mt-2 text-sm text-ink-500">An administrator turns guest access on under Administration › Remote access.</p>)}
      </Modal>
    );
  }

  const unattendedLabel = policyAccess === "prompt_if_signed_in" ? "Connect without asking when nobody is signed in" : "Connect without asking";
  return (
    <Modal
      open
      onClose={onClose}
      size="lg"
      title={`Invite a guest to ${name}`}
      description="Someone outside the company, such as a software vendor's support, gets a link to see or control this computer until it expires. Every session is in the audit log."
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={UserPlus} type="submit" form="guest-invite" disabled={saving || !settings.data}>Make link</Button>
        </>
      }
    >
      <form id="guest-invite" onSubmit={submit} className="grid gap-4 sm:grid-cols-2">
        <Field label="Guest's name" required>
          <Input value={f.guest_name} onChange={(e) => set("guest_name", e.target.value)} maxLength={100} required autoFocus />
        </Field>
        <Field label="Organization">
          <Input value={f.guest_org} onChange={(e) => set("guest_org", e.target.value)} maxLength={100} placeholder="Acme Payroll" />
        </Field>
        <Field label="Reason" required hint="Recorded in the audit log, and shown in the session list." className="sm:col-span-2">
          <Input value={f.reason} onChange={(e) => set("reason", e.target.value)} maxLength={500} required placeholder="Payroll export fails after the update" />
        </Field>
        <Field label="Message to the guest" hint="Shown on the guest's page, and in the email." className="sm:col-span-2">
          <Textarea value={f.message} onChange={(e) => set("message", e.target.value)} maxLength={1000} rows={2} />
        </Field>
        <Field label="Computer name the guest sees">
          <Input value={f.device_label} onChange={(e) => set("device_label", e.target.value)} maxLength={100} />
        </Field>
        <Field label="Guest's email" hint={f.guest_email ? undefined : "To send the link from IT-Kajigger. Optional."}>
          <Input type="email" value={f.guest_email} onChange={(e) => set("guest_email", e.target.value)} maxLength={254} />
        </Field>

        <Field
          label="When the guest connects"
          className="sm:col-span-2"
          hint={policyAccess === "prompt" ? "This device's policy asks the person at the computer for every session." : undefined}
        >
          <Select
            value={f.access}
            onChange={(e) => {
              const access = e.target.value as GuestAccess;
              setF((x) => ({ ...x, access, single_use: singleTouched ? x.single_use : access === "unattended" }));
            }}
          >
            <option value="prompt">The person at the computer accepts each session</option>
            <option value="unattended" disabled={policyAccess === "prompt"}>{unattendedLabel}</option>
          </Select>
        </Field>
        <Field label="The guest can">
          <Select value={f.control ? "control" : "view"} onChange={(e) => set("control", e.target.value === "control")}>
            <option value="control">See the screen and use the keyboard and mouse</option>
            <option value="view">See the screen only</option>
          </Select>
        </Field>
        <div className="flex flex-col gap-1.5 pt-6">
          <Checkbox checked={f.clipboard} onChange={(v) => set("clipboard", v)} disabled={!allows("clipboard")} label={`Clipboard${allows("clipboard") ? "" : " (the policy does not allow it)"}`} />
          <Checkbox checked={f.file_transfer} onChange={(v) => set("file_transfer", v)} disabled={!allows("file_transfer")} label={`File transfer${allows("file_transfer") ? "" : " (the policy does not allow it)"}`} />
          <Checkbox checked={f.audio} onChange={(v) => set("audio", v)} disabled={!allows("audio")} label={`Audio${allows("audio") ? "" : " (the policy does not allow it)"}`} />
        </div>
        <Field label="Each session lasts up to" hint="The guest is warned 15 minutes before the end, then disconnected.">
          <Select value={f.session_minutes} onChange={(e) => set("session_minutes", Number(e.target.value))}>
            {sessions.map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
          </Select>
        </Field>
        <Field label="The link works for" hint={`This server allows up to ${minutesLabel(maxMinutes)}.`}>
          <Select value={f.expires_in_minutes} onChange={(e) => set("expires_in_minutes", Number(e.target.value))}>
            {expiries.map((m) => <option key={m} value={m}>{minutesLabel(m)}</option>)}
          </Select>
        </Field>
        <div className="flex flex-col gap-1.5 sm:col-span-2">
          <Checkbox
            checked={f.single_use}
            onChange={(v) => { setSingleTouched(true); set("single_use", v); }}
            label="One session only"
            help="After the guest's first session connects, the link stops working. Otherwise the guest can start new sessions until the link expires."
          />
          <Checkbox
            checked={f.send_email && !!f.guest_email.trim()}
            onChange={(v) => set("send_email", v)}
            disabled={!f.guest_email.trim()}
            label="Email the link to the guest"
          />
        </div>
        {error != null && <ErrorNote error={error} className="sm:col-span-2" />}
      </form>
    </Modal>
  );
}

/** The link, shown once: it cannot be read again once this closes. */
function LinkMade({ link, onClose }: { link: GuestLink; onClose: () => void }) {
  const { toast } = useFeedback();
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    if (link.url && (await copyText(link.url))) {
      setCopied(true);
      toast("Link copied");
    } else {
      toast("The link could not be copied. Select it and copy it yourself.", "error");
    }
  };
  return (
    <Modal open onClose={onClose} size="lg" title={`Link for ${link.guest_name}`} footer={<Button variant="primary" onClick={onClose}>Done</Button>}>
      <p className="text-sm text-ink-700">
        Send this link to {link.guest_name}. <strong>It is shown only once:</strong> once this closes, nobody can read it again. If it gets lost, withdraw it and make a new one.
      </p>
      <div className="mt-3 flex gap-2">
        <Input readOnly value={link.url ?? ""} onFocus={(e) => e.currentTarget.select()} className="font-mono text-[12.5px]" aria-label="Guest link" />
        <Button icon={copied ? Check : Copy} onClick={copy}>{copied ? "Copied" : "Copy"}</Button>
      </div>
      {link.email_sent && <p className="mt-3 flex items-center gap-1.5 text-sm text-emerald-700"><Mail className="size-4" />Emailed to {link.guest_email}.</p>}
      {link.email_error && <p className="mt-3 text-sm text-red-700">{link.email_error}</p>}
      <ul className="mt-4 list-disc space-y-1 pl-5 text-sm text-ink-600">
        <li>It works until {fmtDateTime(link.expires_at)}{link.max_sessions === 1 ? ", for one session" : ""}.</li>
        <li>Each session lasts up to {minutesLabel(link.session_minutes)}.</li>
        <li>You get an email when the guest connects. Withdraw the link or end the session under Guest links, or on the device's page.</li>
      </ul>
    </Modal>
  );
}
