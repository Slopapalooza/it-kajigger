// Network sections: firewall rules (agent protocol 16.27) and VPN connections (16.28). Enterprise Wi-Fi (16.26) is part
// of the Wi-Fi form in forms.tsx.
import { Plus, Trash2 } from "lucide-react";
import { Button, Checkbox, cx, Field, IconButton, Input, Select, Switch } from "@/components/ui";
import {
  ADDRESS_KEYWORDS, blocksDhcp, cidrProblem, FIREWALL_PROFILES, FIREWALL_PROTOCOLS, isHostName, portProblem, programProblem, remoteAddressProblem, VPN_TUNNELS,
  vpnNameProblem, vpnServerProblem, type VpnTunnel,
} from "@/lib/configStage3";
import { randomId, Segmented, StringList } from "../shared";
import { intIn } from "./fields";
import { Warn } from "./forms-join";
import type { PartDef, PartFieldsProps, Problems } from "./forms";

// ---------------------------------------------------------------- firewall rules (16.27)

type RuleDraft = {
  uid: string; name: string; direction: "in" | "out"; action: "allow" | "block"; protocol: string; number: string;
  local_ports: string[]; remote_ports: string[]; remote_addresses: string[]; program: string; profiles: string[]; enabled: boolean;
};
export type FirewallDraft = { rules: RuleDraft[] };
const blankRule = (): RuleDraft => ({
  uid: randomId("rule-"), name: "", direction: "in", action: "allow", protocol: "tcp", number: "", local_ports: [], remote_ports: [], remote_addresses: [],
  program: "", profiles: ["domain", "private", "public"], enabled: true,
});
const hasPorts = (r: RuleDraft) => r.protocol === "tcp" || r.protocol === "udp";

/** An outbound block that could match the agent's own connection (16.27): the agent refuses it, so say so here. */
function mayBlockAgent(r: RuleDraft): boolean {
  if (r.direction !== "out" || r.action !== "block" || !["any", "tcp"].includes(r.protocol)) return false;
  const port = window.location.port || (window.location.protocol === "http:" ? "80" : "443");
  const portHit = !r.remote_ports.length || r.remote_ports.some((p) => {
    const [a, b] = p.split("-").map(Number);
    return Number(port) >= a! && Number(port) <= (b ?? a!);
  });
  const addrHit = !r.remote_addresses.length || r.remote_addresses.includes("internet");
  return portHit && addrHit && !r.program;
}

function RuleCard({ r, onChange, onRemove, error }: { r: RuleDraft; onChange: (r: RuleDraft) => void; onRemove: () => void; error?: string }) {
  const patch = (p: Partial<RuleDraft>) => onChange({ ...r, ...p });
  return (
    <li className="space-y-3 px-4 py-4">
      <div className="flex flex-wrap items-center gap-2">
        <Input aria-label="Rule name" className="min-w-48 flex-1" value={r.name} maxLength={80} placeholder="Line-of-business app" onChange={(e) => patch({ name: e.target.value })} />
        <Switch checked={r.enabled} onChange={(enabled) => patch({ enabled })} label="Enabled" />
        <IconButton size="sm" icon={Trash2} label="Remove this rule" onClick={onRemove} />
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <Segmented<RuleDraft["direction"]> label="Direction" value={r.direction} onChange={(direction) => patch({ direction })}
          options={[{ value: "in", label: "Inbound" }, { value: "out", label: "Outbound" }]} />
        <Segmented<RuleDraft["action"]> label="Action" value={r.action} onChange={(action) => patch({ action })}
          options={[{ value: "allow", label: "Allow" }, { value: "block", label: "Block" }]} />
        <Select aria-label="Protocol" className="w-40" value={r.protocol} onChange={(e) => patch({ protocol: e.target.value })}>
          {FIREWALL_PROTOCOLS.map((p) => <option key={p.value} value={p.value}>{p.label}</option>)}
        </Select>
        {r.protocol === "number" && <Input aria-label="Protocol number" inputMode="numeric" className="w-24" placeholder="0-255" value={r.number} onChange={(e) => patch({ number: e.target.value.replace(/\D/g, "") })} />}
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        {hasPorts(r) && (
          <>
            <Field label="Local ports" hint="Empty: any. A port or a range such as 9000-9010.">
              <StringList value={r.local_ports} onChange={(local_ports) => patch({ local_ports })} placeholder="8443" emptyText="Any port." validate={portProblem} />
            </Field>
            <Field label="Remote ports" hint="Empty: any.">
              <StringList value={r.remote_ports} onChange={(remote_ports) => patch({ remote_ports })} placeholder="445" emptyText="Any port." validate={portProblem} />
            </Field>
          </>
        )}
        <Field label="Remote addresses" hint="Empty: any. An address, a range (10.20.0.0/16 or 10.0.0.1-10.0.0.50), or a keyword below.">
          <div className="space-y-1.5">
            <StringList value={r.remote_addresses} onChange={(remote_addresses) => patch({ remote_addresses })} placeholder="10.20.0.0/16" emptyText="Any address." validate={remoteAddressProblem} />
            <div className="flex flex-wrap gap-1">
              {ADDRESS_KEYWORDS.filter((k) => !r.remote_addresses.includes(k.value)).map((k) => (
                <button key={k.value} type="button" className="rounded-md border border-ink-200 px-1.5 py-0.5 text-[11.5px] text-ink-600 hover:bg-ink-50"
                  onClick={() => patch({ remote_addresses: [...r.remote_addresses, k.value] })}>+ {k.label}</button>
              ))}
            </div>
          </div>
        </Field>
        <Field label="Program" hint="Optional: the rule applies only to this program. A full path, or one starting with %ProgramFiles%.">
          <Input className="font-mono text-[13px]" value={r.program} placeholder="%ProgramFiles%\Acme\server.exe" onChange={(e) => patch({ program: e.target.value })} />
        </Field>
      </div>
      <div role="group" aria-label="Network profiles" className="flex flex-wrap items-center gap-4 text-[13px]">
        <span className="font-medium text-ink-700">Profiles</span>
        {FIREWALL_PROFILES.map((p) => (
          <Checkbox key={p.value} label={p.label} checked={r.profiles.includes(p.value)}
            onChange={(on) => patch({ profiles: on ? [...new Set([...r.profiles, p.value])] : r.profiles.filter((x) => x !== p.value) })} />
        ))}
      </div>
      {mayBlockAgent(r) && !error && <Warn>This rule could block the agent's connection to this server; devices refuse it then. Narrow it with remote ports, addresses, or a program.</Warn>}
      {error && <p className="text-xs text-red-600">{error}</p>}
    </li>
  );
}

function FirewallFields({ draft: d, set, problems }: PartFieldsProps<FirewallDraft>) {
  const change = (next: RuleDraft) => set((x) => ({ ...x, rules: x.rules.map((r) => (r.uid === next.uid ? next : r)) }));
  return (
    <div className="space-y-3">
      <p className="text-[13px] text-ink-600">
        Rules go into Windows Firewall in a group of their own; rules from other parts and configurations add up. Block rules win over allow
        rules, and while a device is isolated its isolation rules win over these. Removing this part deletes its rules.
      </p>
      <ul className={cx("divide-y divide-ink-100 rounded-xl border border-ink-200 bg-white", !d.rules.length && "hidden")}>
        {d.rules.map((r) => (
          <RuleCard key={r.uid} r={r} error={problems[`rule-${r.uid}`]} onChange={change} onRemove={() => set((x) => ({ ...x, rules: x.rules.filter((y) => y.uid !== r.uid) }))} />
        ))}
      </ul>
      <Button size="sm" icon={Plus} disabled={d.rules.length >= 100} onClick={() => set((x) => ({ ...x, rules: [...x.rules, blankRule()] }))}>Add a rule</Button>
      {problems.rules && <p className="text-[13px] text-red-600">{problems.rules}</p>}
    </div>
  );
}

export const firewallDef: PartDef<FirewallDraft> = {
  blank: () => ({ rules: [blankRule()] }),
  draftOf: (s) => ({
    rules: ((s.rules ?? []) as Record<string, any>[]).map((r) => ({
      uid: randomId("rule-"), name: r.name ?? "", direction: r.direction === "out" ? "out" : "in", action: r.action === "block" ? "block" : "allow",
      protocol: typeof r.protocol === "number" ? "number" : r.protocol ?? "any", number: typeof r.protocol === "number" ? String(r.protocol) : "",
      local_ports: r.local_ports ?? [], remote_ports: r.remote_ports ?? [], remote_addresses: r.remote_addresses ?? [], program: r.program ?? "",
      profiles: r.profiles ?? ["domain", "private", "public"], enabled: r.enabled !== false,
    })),
  }),
  settingsOf: (d) => ({
    rules: d.rules.map((r) => ({
      name: r.name.trim(), direction: r.direction, action: r.action, protocol: r.protocol === "number" ? Number(r.number) : r.protocol,
      ...(hasPorts(r) && r.local_ports.length ? { local_ports: r.local_ports } : {}), ...(hasPorts(r) && r.remote_ports.length ? { remote_ports: r.remote_ports } : {}),
      ...(r.remote_addresses.length ? { remote_addresses: r.remote_addresses } : {}), ...(r.program.trim() ? { program: r.program.trim() } : {}),
      profiles: r.profiles, enabled: r.enabled,
    })),
  }),
  labelOf: (d) => (d.rules.length === 1 ? d.rules[0]!.name.trim() || "New rule" : `${d.rules[0]?.name.trim() || "Rules"} and ${d.rules.length - 1} more`),
  problemsOf: (d) => {
    const out: Problems = {};
    if (d.rules.length < 1 || d.rules.length > 100) out.rules = "Add 1 to 100 rules.";
    const names = new Set<string>();
    for (const r of d.rules) {
      const key = `rule-${r.uid}`;
      const n = r.name.trim();
      let p: string | null = null;
      if (!n || n.length > 80 || /[\u0000-\u001f\u007f]/.test(n)) p = "Give the rule a name of 1 to 80 characters.";
      else if (names.has(n.toLowerCase())) p = "Another rule of this part has this name.";
      else if (r.protocol === "number" && intIn(r.number, 0, 255) === null) p = "A protocol number is 0 to 255.";
      else if (r.local_ports.length > 20 || r.remote_ports.length > 20) p = "At most 20 ports or ranges each.";
      else if (r.remote_addresses.length > 50) p = "At most 50 remote addresses.";
      else if (!r.profiles.length) p = "Choose at least one profile.";
      else p = programProblem(r.program.trim()) ?? [...r.local_ports, ...r.remote_ports].map(portProblem).find(Boolean) ?? r.remote_addresses.map(remoteAddressProblem).find(Boolean) ?? null;
      if (!p && blocksDhcp({ ...r, protocol: r.protocol === "number" ? r.number : r.protocol, ...(hasPorts(r) ? {} : { local_ports: [], remote_ports: [] }), program: r.program.trim() }))
        p = "This rule would block DHCP, so devices would lose their network address when it runs out. Use TCP, or UDP with remote ports other than 67 and 547 (all but DNS and DHCP: 1-52, 54-66, 68-546, 548-65535).";
      if (p) out[key] = p;
      names.add(n.toLowerCase());
    }
    return out;
  },
  // Rules of different parts never conflict: they add up.
  conflictKeys: () => [],
  Fields: FirewallFields,
};

// ---------------------------------------------------------------- VPN (16.28)

export type VpnDraft = {
  name: string; server: string; tunnel: VpnTunnel; authentication: string; psk: string; split: boolean; routes: string[]; dns_suffix: string;
  remember: boolean; replace: boolean;
};

function VpnFields({ draft: d, set, problems, stored }: PartFieldsProps<VpnDraft>) {
  const patch = (p: Partial<VpnDraft>) => set((x) => ({ ...x, ...p }));
  const tunnel = VPN_TUNNELS.find((t) => t.value === d.tunnel)!;
  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Name" required error={problems.name} hint="As users see it in Windows' network list.">
          <Input value={d.name} maxLength={100} placeholder="Acme VPN" onChange={(e) => patch({ name: e.target.value })} />
        </Field>
        <Field label="Server" required error={problems.server}>
          <Input value={d.server} placeholder="vpn.acme.example" onChange={(e) => patch({ server: e.target.value.trim() })} />
        </Field>
      </div>
      <div className="grid gap-4 md:grid-cols-2">
        <Field label="Type" hint="PPTP, PAP, and CHAP are not offered: they are weak.">
          <Select value={d.tunnel} onChange={(e) => {
            const t = VPN_TUNNELS.find((x) => x.value === e.target.value)!;
            patch({ tunnel: t.value, authentication: t.auth.some((a) => a.value === d.authentication) ? d.authentication : t.auth[0]!.value });
          }}>
            {VPN_TUNNELS.map((t) => <option key={t.value} value={t.value}>{t.label}</option>)}
          </Select>
        </Field>
        <Field label="Sign-in">
          <Select value={d.authentication} onChange={(e) => patch({ authentication: e.target.value })}>
            {tunnel.auth.map((a) => <option key={a.value} value={a.value}>{a.label}</option>)}
          </Select>
        </Field>
      </div>
      {d.authentication === "machine_certificate" && (
        <p className="text-[12.5px] text-ink-500">Each device needs a certificate for client authentication that the VPN server trusts; IT-Kajigger does not issue them. Devices without one say so.</p>
      )}
      {d.tunnel === "l2tp" && (
        <Field label="Pre-shared key" required={!stored.psk} error={problems.psk} hint="Never shown again after you save. Windows keeps it where only the system can read it.">
          <Input type="password" autoComplete="new-password" className="font-mono" value={d.psk}
            placeholder={stored.psk ? "Stored. Leave blank to keep it" : "1 to 255 characters"} onChange={(e) => patch({ psk: e.target.value })} />
        </Field>
      )}
      {d.tunnel !== "l2tp" && stored.psk && <p className="text-[12.5px] text-ink-500">Saving deletes the stored pre-shared key.</p>}
      <Switch checked={d.split} onChange={(split) => patch({ split })} label="Split tunneling" help="Only traffic for the routes below goes through the VPN; the rest goes straight to the internet." />
      {d.split && (
        <Field label="Routes" error={problems.routes} hint="Up to 50 ranges reached through the VPN.">
          <StringList value={d.routes} onChange={(routes) => patch({ routes })} placeholder="10.20.0.0/16" emptyText="No routes yet." validate={cidrProblem} />
        </Field>
      )}
      <Field label="DNS suffix" error={problems.dns_suffix} hint="Optional: added to short names while connected.">
        <Input value={d.dns_suffix} placeholder="corp.example" onChange={(e) => patch({ dns_suffix: e.target.value.trim() })} />
      </Field>
      <div className="flex flex-col items-start gap-2">
        <Switch checked={d.remember} onChange={(remember) => patch({ remember })} label="Remember users' sign-in" help="Windows keeps the user name and password after the first connection." />
        <Switch checked={d.replace} onChange={(replace) => patch({ replace })} label="Replace a connection of the same name"
          help="Off: a device that already has an all-users connection of this name reports it and changes nothing. On: it is replaced, and removing this part deletes it." />
      </div>
      <p className="text-[12.5px] text-ink-500">A connection in use is never changed or removed: the device waits until it disconnects.</p>
    </div>
  );
}

export const vpnDef: PartDef<VpnDraft> = {
  blank: () => ({ name: "", server: "", tunnel: "ikev2", authentication: "eap_mschapv2", psk: "", split: false, routes: [], dns_suffix: "", remember: true, replace: false }),
  draftOf: (s) => {
    const tunnel = (VPN_TUNNELS.some((t) => t.value === s.tunnel) ? s.tunnel : "ikev2") as VpnTunnel;
    return {
      name: s.name ?? "", server: s.server ?? "", tunnel, authentication: s.authentication ?? VPN_TUNNELS.find((t) => t.value === tunnel)!.auth[0]!.value, psk: "",
      split: !!s.split_tunneling, routes: s.routes ?? [], dns_suffix: s.dns_suffix ?? "", remember: s.remember_credentials !== false, replace: !!s.replace_existing,
    };
  },
  settingsOf: (d) => ({
    name: d.name.trim(), server: d.server, tunnel: d.tunnel, authentication: d.authentication, split_tunneling: d.split,
    ...(d.split && d.routes.length ? { routes: d.routes } : {}), ...(d.dns_suffix ? { dns_suffix: d.dns_suffix } : {}),
    remember_credentials: d.remember, replace_existing: d.replace,
  }),
  secretsOf: (d) => (d.tunnel === "l2tp" && d.psk ? { psk: d.psk } : undefined),
  labelOf: (d) => d.name.trim() || "New VPN connection",
  problemsOf: (d, stored) => {
    const out: Problems = {};
    const n = vpnNameProblem(d.name.trim());
    if (n) out.name = n;
    const s = vpnServerProblem(d.server);
    if (s) out.server = s;
    if (d.tunnel === "l2tp") {
      if (!d.psk && !stored.psk) out.psk = "Enter the pre-shared key.";
      else if (d.psk && (d.psk.length > 255 || !/^[\x20-\x7e]+$/.test(d.psk))) out.psk = "1 to 255 printable ASCII characters.";
    }
    if (d.split && d.routes.length > 50) out.routes = "At most 50 routes.";
    if (d.dns_suffix && !isHostName(d.dns_suffix)) out.dns_suffix = "A DNS name, such as corp.example.";
    return out;
  },
  conflictKeys: (d) => [`vpn:${d.name.trim().toLowerCase()}`],
  Fields: VpnFields,
};
