import { Info } from "lucide-react";
import { Link } from "react-router";
import { cx, Switch } from "@/components/ui";
import { useIsAdmin } from "@/lib/scope";
import { REMOTE_SETTINGS_PATH, useRemoteSettings } from "@/pages/rmm/remote";
import { PanelHeader, Section, Setting, usePolicy, useSectionValue, WindowsOnlyNote } from "../frame";
import { isObj, type Obj } from "../inherit";

type Access = "prompt" | "prompt_if_signed_in" | "unattended";

const ACCESS: { value: Access; label: string; help: string }[] = [
  { value: "prompt", label: "Ask the signed-in user", help: "Someone at the device has to accept every session. With nobody signed in, a session cannot start." },
  { value: "prompt_if_signed_in", label: "Ask if someone is signed in, otherwise connect unattended", help: "People at the device are asked first. Devices nobody is using, such as servers, can still be reached." },
  { value: "unattended", label: "Always connect unattended", help: "Technicians connect without asking anyone at the device." },
];

/**
 * What the server assumes for a key the policy leaves out. They are shown as the current value, and written out when
 * remote control is switched on, so what is saved is always what is shown.
 */
const DEFAULTS: Obj = { access: "prompt_if_signed_in", clipboard: true, file_transfer: true, audio: true };

/** An on/off setting that counts as on until a policy says otherwise. */
function AllowSetting({ path, label, help }: { path: string; label: string; help: string }) {
  return (
    <Setting<boolean> path={path} label={label} help={help} describe={(v) => (v ? "on" : "off")}>
      {(v, set, disabled) => {
        const on = v ?? true;
        return <Switch checked={on} onChange={set} disabled={disabled} label={<span className="w-6 text-[13px] text-ink-600">{on ? "On" : "Off"}</span>} />;
      }}
    </Setting>
  );
}

/** The master switch. Turning it on also writes the settings below that have no value yet. */
function EnabledSetting() {
  const p = usePolicy();
  const current: Obj = {
    access: useSectionValue("access"), clipboard: useSectionValue("clipboard"), file_transfer: useSectionValue("file_transfer"), audio: useSectionValue("audio"),
  };
  return (
    <Setting<boolean>
      path="enabled"
      label="Allow remote control"
      help="Technicians can start screen-sharing sessions on devices under this policy."
      hint="Installs ITKJ Remote on the devices. When off, the agent removes it."
    >
      {(v, _set, disabled) => (
        <Switch
          checked={!!v}
          disabled={disabled}
          label={<span className="w-6 text-[13px] text-ink-600">{v ? "On" : "Off"}</span>}
          onChange={(on) => p.setConfig((c) => {
            const own = isObj(c.remote) ? c.remote : {};
            const missing = on ? Object.fromEntries(Object.entries(DEFAULTS).filter(([k]) => current[k] === undefined || current[k] === null)) : {};
            return { ...c, remote: { ...own, ...missing, enabled: on } };
          })}
        />
      )}
    </Setting>
  );
}

function SessionSettings() {
  const enabled = useSectionValue<boolean>("enabled");
  if (!enabled) return null;
  return (
    <>
      <Setting<Access> path="access" label="How a session starts" stack describe={(v) => ACCESS.find((a) => a.value === v)?.label ?? String(v)}>
        {(v, set, disabled) => (
          <div role="radiogroup" aria-label="How a session starts" className="space-y-1.5">
            {ACCESS.map((a) => {
              const checked = a.value === (v ?? DEFAULTS.access);
              return (
                <button
                  key={a.value}
                  type="button"
                  role="radio"
                  aria-checked={checked}
                  disabled={disabled}
                  onClick={() => set(a.value)}
                  className={cx(
                    "flex w-full items-start gap-2.5 rounded-lg border px-3 py-2 text-left transition-colors",
                    checked ? "border-brand-500 bg-brand-50/60 ring-1 ring-brand-500/30" : "border-ink-200 bg-white enabled:hover:bg-ink-50",
                    disabled && "cursor-default opacity-75",
                  )}
                >
                  <span className={cx("mt-0.5 flex size-4 shrink-0 items-center justify-center rounded-full border", checked ? "border-brand-600" : "border-ink-300")}>
                    {checked && <span className="size-2 rounded-full bg-brand-600" />}
                  </span>
                  <span className="min-w-0">
                    <span className="block text-sm font-medium text-ink-900">{a.label}</span>
                    <span className="block text-[12.5px] leading-snug text-ink-500">{a.help}</span>
                  </span>
                </button>
              );
            })}
          </div>
        )}
      </Setting>
      <AllowSetting path="clipboard" label="Clipboard" help="Copy and paste between the technician's computer and the device during a session." />
      <AllowSetting path="file_transfer" label="File transfer" help="Send files to the device and fetch files from it during a session. Every transfer is recorded in the device's activity." />
      <AllowSetting path="audio" label="Audio" help="Play the device's sound on the technician's computer." />
      <AllowSetting
        path="guest.links"
        label="Guest links"
        help="Technicians with the permission can make links that let someone outside the company, such as a software vendor's support, see or control a device until the link expires. Guests get no more than this policy allows. Needs guest access to be on for the server (Administration › Remote access)."
      />
    </>
  );
}

/** Says when the section has no effect yet because the instance itself is not set up. */
function InstanceNote() {
  const isAdmin = useIsAdmin();
  const { data } = useRemoteSettings();
  if (!data || data.ready) return null;
  return (
    <div className="mb-3 flex items-start gap-2.5 rounded-lg border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900">
      <Info className="mt-0.5 size-4 shrink-0" />
      <span>
        {data.enabled
          ? `Remote access is not set up for this server yet${data.not_ready_reason ? `: ${data.not_ready_reason.trim().replace(/[.\s]+$/, "")}` : ""}. These settings are saved, and take effect once the setup is finished.`
          : "Remote access is turned off for this server. These settings are saved, and take effect once it is switched on."}{" "}
        {isAdmin ? <Link to={REMOTE_SETTINGS_PATH} className="font-semibold underline">Open the remote access settings</Link> : "An administrator does that under Administration › Remote access."}
      </span>
    </div>
  );
}

export default function RemoteSection() {
  return (
    <>
      <PanelHeader
        title="Remote access"
        description="Every session is started from IT-Kajigger and recorded in the audit log."
      />
      <WindowsOnlyNote what="Remote control with ITKJ Remote" />
      <InstanceNote />
      <Section sectionKey="remote" title="Remote control">
        <EnabledSetting />
        <SessionSettings />
      </Section>
    </>
  );
}
