import { KeyRound } from "lucide-react";
import { Link } from "react-router";
import { BoolSetting, PanelHeader, Section, useSectionValue, WindowsOnlyNote } from "../frame";

/**
 * Admin access (JIT admin, docs/jit-admin.md 4.1): whether devices get Admin Access (the module), QR technician
 * sign-in, and requests from the UAC prompt (the `native_uac` route, docs/agent-protocol.md 14.5), each its own switch.
 */
export const AdminAccessIcon = KeyRound;

function Details() {
  const enabled = useSectionValue<boolean>("enabled");
  if (!enabled) return null;
  return (
    <>
    <BoolSetting
      path="qr_login"
      label="QR sign-in"
      help={'Adds a "Temporary technician access" tile to the Windows sign-in and unlock screens. A technician scans its QR code with a phone, approves it in this portal with the code the screen shows, and the device signs in with a temporary administrator account.'}
      hint={<><Link to="/jit/settings?tab=qr" className="font-medium text-brand-700 hover:underline">Admin access settings</Link> must also allow QR sign-in. Scanning the code does not prove the technician is at the computer.</>}
      fallback={false}
    />
    <BoolSetting
      path="native_uac"
      label="Request access from the UAC prompt"
      help={'When a program asks Windows for administrator rights, the UAC prompt offers "Request access from IT" under More choices. A technician sees what the prompt showed and what Admin Access could check about the file; on approval, Windows starts the program as a temporary administrator.'}
      hint={<>Needs agent 0.1.52 or later. Works on Windows 10 (21H2 and 22H2) and Windows 11, joined to a domain or not, but is not acceptance tested on any Windows version yet: try it on a few devices first. Devices where it cannot be used say why under <Link to="/jit/capabilities" className="font-medium text-brand-700 hover:underline">Admin access › Device support</Link>. A technician decides every such request: automatic rules do not apply to it yet.</>}
      fallback={false}
    />
    </>
  );
}

export default function AdminAccessSection() {
  return (
    <>
      <PanelHeader
        title="Admin access"
        description="Users stay standard users. When someone needs administrator rights for a piece of work, they ask, a technician or a rule approves, and the device takes the rights away again on time."
      />
      <WindowsOnlyNote what="Admin access" />
      <Section sectionKey="jit" title="Admin access">
        <BoolSetting
          path="enabled"
          label="Admin access"
          help="Installs Admin Access on devices under this policy, so their users can ask for administrator rights and technicians can approve them. Requests, rules, and settings are under Admin access in the menu."
          hint="Turning it off removes Admin Access from these devices."
          fallback={false}
        />
        <Details />
      </Section>
    </>
  );
}
