import { ShieldCheck } from "lucide-react";
import { BoolSetting, ListSetting, PanelHeader, Section, TextSetting, WindowsOnlyNote } from "../frame";

const octet = "(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)";
const IPV4 = new RegExp(`^${octet}(\\.${octet}){3}$`);
const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/i;

function isIPv6(s: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(s) || !s.includes(":")) return false;
  const halves = s.split("::");
  if (halves.length > 2) return false;
  const groups = halves.flatMap((h) => (h === "" ? [] : h.split(":")));
  if (groups.some((g) => !/^[0-9a-f]{1,4}$/i.test(g))) return false;
  return halves.length === 2 ? groups.length <= 7 : groups.length === 8;
}

/** Accepts an IPv4 or IPv6 address, a CIDR range, or a fully qualified domain name. Returns a message when invalid. */
export function validateAllowEntry(raw: string): string | null {
  const v = raw.trim();
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(v)) return "Enter a host name or address only, without http:// or https://.";
  if (/\s/.test(v)) return "An entry cannot contain spaces. Add one address at a time.";
  if (v.includes("*")) return "Wildcards are not supported. The agent resolves each name to its addresses.";
  if (v.includes("/")) {
    const [addr, bits, ...rest] = v.split("/");
    const n = Number(bits);
    if (rest.length || !/^\d{1,3}$/.test(bits ?? "")) return "A range looks like 10.0.0.0/8.";
    if (IPV4.test(addr!)) return n <= 32 ? null : "An IPv4 prefix length is between 0 and 32.";
    if (isIPv6(addr!)) return n <= 128 ? null : "An IPv6 prefix length is between 0 and 128.";
    return "A range starts with an IP address, for example 10.0.0.0/8.";
  }
  if (IPV4.test(v) || isIPv6(v)) return null;
  if (/^[\d.]+$/.test(v)) return "That is not a valid IPv4 address.";
  if (/:\d+$/.test(v) && !isIPv6(v)) return "Leave out the port. Lockdown allows all traffic to an address.";
  if (v.includes(":")) return "That is not a valid IPv6 address.";
  const labels = v.replace(/\.$/, "").split(".");
  if (labels.length < 2) return "Enter a fully qualified name such as dc01.corp.local, or an IP address.";
  if (v.length > 253 || labels.some((l) => !LABEL.test(l))) return "That is not a valid host name.";
  return null;
}

export default function LockdownSection() {
  return (
    <>
      <PanelHeader
        title="Lockdown"
        help="Isolates a device from the network. A technician starts it from the device page, or the Antivirus section starts it when a threat is found."
      />
      <WindowsOnlyNote what="Network lockdown (it uses Windows Firewall)" />
      <div className="mb-4 flex items-start gap-3 rounded-xl border border-emerald-200 bg-emerald-50 px-4 py-3">
        <ShieldCheck className="mt-0.5 size-5 shrink-0 text-emerald-600" />
        <div className="text-[13px] leading-relaxed text-emerald-900">
          <p className="font-semibold">The IT-Kajigger server is always allowed</p>
          <p className="mt-0.5">
            You can still see, script, and release a locked-down device. If the agent cannot reach the server after locking down, it undoes the lockdown within a
            minute and reports the failure.
          </p>
        </div>
      </div>
      <Section sectionKey="lockdown" title="While a device is locked down" description="Everything not listed here is blocked in both directions.">
        <ListSetting
          path="allow"
          label="Also allow"
          help="Addresses the device may still reach, such as a domain controller or your remote support service. The agent resolves names to addresses and refreshes them every few minutes."
          hint="An IP address, a range such as 10.0.0.0/8, or a fully qualified name."
          placeholder="For example dc01.corp.local"
          emptyText="Nothing else is allowed. Only the IT-Kajigger server is reachable."
          validate={validateAllowEntry}
        />
        <BoolSetting path="allow_dns" fallback label="Allow DNS"
          help="Keeps name lookups working for everything on the device. Without it, the agent still reaches this server at the addresses it knows. Agents up to 0.1.43 cannot: update them first, or list your DNS servers above, or a locked-down device does not come back once its connection ends. Before this server moves to a new private address, or changes its address while a locked-down device is offline, release the device or list your DNS servers above." />
        <BoolSetting path="allow_dhcp" fallback label="Allow DHCP" help="Lets the device renew its IP address, so it stays on the network during a long lockdown." />
        <TextSetting
          path="message"
          label="Message to the user"
          help="Shown by the tray icon while the device is locked down. Say what happened and how to reach you."
          multiline
          placeholder="This computer has been isolated from the network by your IT provider because of a security issue. Please contact support."
        />
      </Section>
    </>
  );
}
