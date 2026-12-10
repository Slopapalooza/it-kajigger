import { Camera, ShieldAlert } from "lucide-react";
import { Link } from "react-router";
import { getPath, mergeConfig } from "../inherit";
import { BoolSetting, NumberSetting, PanelHeader, Section, usePolicy, useSectionValue, WindowsOnlyNote } from "../frame";

/** Desktop previews (docs/agent-protocol.md section 13). Off by default. */
export const DesktopPreviewIcon = Camera;

/** The notice needs the tray icon, which the Agent and tray section can turn off. */
function TrayOffWarning() {
  const { config, parentEffective } = usePolicy();
  const notify = useSectionValue<boolean>("notify_user");
  const effective = parentEffective ? mergeConfig(parentEffective, config) : config;
  const trayOn = getPath(effective, ["tray", "enabled"]) !== false;
  if (!notify || trayOn) return null;
  return (
    <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-900">
      The tray icon is off in this policy (Agent and tray), so the user will not see the notice. Turn the tray icon on, or tell users another way.
    </p>
  );
}

function Details() {
  const enabled = useSectionValue<boolean>("enabled");
  if (!enabled) return null;
  return (
    <>
      <NumberSetting
        path="interval_minutes"
        label="Take a preview every"
        help="Each preview is a picture about 1280 pixels wide, usually 100 to 300 KB. Technicians can also take one at any time with Capture now on the device page."
        min={2}
        max={60}
        suffix="minutes"
        fallback={5}
      />
      <BoolSetting
        path="notify_user"
        label="Tell the user"
        help="The tray icon shows a notification once each time the user signs in, and mentions the previews in its tooltip and About box."
        fallback={false}
      />
      <TrayOffWarning />
      <NumberSetting
        path="keep"
        label="Keep"
        help="How many of the newest previews the server keeps for each device, as a short history."
        hint={<>None is kept longer than the desktop preview period under <Link to="/admin/settings?tab=retention" className="font-medium text-brand-700 hover:underline">Data retention</Link> (24 hours by default).</>}
        min={1}
        max={12}
        suffix="previews"
        fallback={1}
      />
    </>
  );
}

export default function DesktopPreviewSection() {
  return (
    <>
      <PanelHeader
        title="Desktop previews"
        description="A small picture of the signed-in user's screen, taken every few minutes and shown on the device page."
      />
      <WindowsOnlyNote what="Taking desktop previews" />
      <div className="mb-4 flex items-start gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3">
        <ShieldAlert className="mt-0.5 size-5 shrink-0 text-amber-700" />
        <div className="space-y-1.5 text-[13px] leading-relaxed text-amber-950">
          <p className="font-semibold">These are pictures of someone's screen</p>
          <p>
            A preview shows whatever is open: email, personal messages, HR or medical records. Turn previews on only where the client has agreed to it and its
            users have been told, as your agreements and the law where they work require. The tray notice below can help with telling them, but it is not a
            substitute for that.
          </p>
          <p>
            Only technicians whose role has <span className="font-medium">See desktop previews</span> can see them, and every viewing is recorded in the audit log.
            Turning previews off deletes the ones the server kept.
          </p>
        </div>
      </div>
      <Section sectionKey="desktop_preview" title="Previews">
        <BoolSetting
          path="enabled"
          label="Desktop previews"
          help="Take previews on devices under this policy. No preview is taken while the computer is locked, on the sign-in screen or a UAC prompt, or when nobody is signed in at the console. Remote desktop sessions are never captured."
          fallback={false}
        />
        <Details />
      </Section>
    </>
  );
}
