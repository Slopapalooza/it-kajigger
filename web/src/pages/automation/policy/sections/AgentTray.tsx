import { useQuery } from "@tanstack/react-query";
import { api } from "@/lib/api";
import { BoolSetting, NumberSetting, PanelHeader, Section, SettingGroup, TextSetting, useSectionValue } from "../frame";
import { TRUST_SIGNING_SENTENCE } from "../types";

type Company = { name?: string; phone?: string; email?: string };

function TrayDetails({ company }: { company: Company | undefined }) {
  const enabled = useSectionValue<boolean>("enabled");
  if (!enabled) return null;
  const fallback = (v: string | undefined, what: string) => (v ? `From company settings: ${v}` : `No ${what} in company settings`);
  return (
    <>
      <BoolSetting path="help_request" fallback label="Let users request help" help="Adds Request help to the tray menu. A request opens a ticket for the device's client, with an optional screenshot." />
      <SettingGroup title="Contact details in the tray" help="Shown when the user opens the tray icon. An empty field uses your company's details from Administration › Settings." />
      <TextSetting path="company_name" label="Company name" placeholder={fallback(company?.name, "name")} />
      <TextSetting path="support_phone" label="Support phone" placeholder={fallback(company?.phone, "phone number")} type="tel" />
      <TextSetting path="support_email" label="Support email" placeholder={fallback(company?.email, "email address")} type="email" />
    </>
  );
}

export default function AgentTraySection() {
  const { data: company } = useQuery({ queryKey: ["settings", "company"], queryFn: () => api.get<Company>("/settings/company"), staleTime: 60_000 });
  return (
    <>
      <PanelHeader title="Agent and tray" />
      <div className="space-y-4">
        <Section sectionKey="agent" title="Agent check-in">
          <NumberSetting path="heartbeat_seconds" label="Heartbeat interval" help="How often the agent sends CPU, memory, disk and network readings. Shorter intervals raise alerts sooner and use a little more bandwidth." min={15} max={3600} suffix="seconds" fallback={60} />
          <NumberSetting path="inventory_minutes" label="Inventory interval" help="How often hardware, software, and patch status are collected in full." min={5} max={1440} suffix="minutes" fallback={60} />
          <NumberSetting path="threat_poll_seconds" label="Threat check interval" help="How often the agent asks Microsoft Defender for new detections." min={15} max={3600} suffix="seconds" fallback={60} />
          <BoolSetting path="escrow_recovery_keys" fallback label="Store BitLocker recovery keys" help="The agent sends each drive's BitLocker recovery key to this server, which keeps it encrypted and records every viewing in the audit log. With this off, the agent reports only whether drives are encrypted." />
          <BoolSetting path="trust_signing_certificate" label="Add this server's signing certificate to the device" help={`So Windows shows a verified publisher for the programs this server signs. ${TRUST_SIGNING_SENTENCE}`}
            hint="Only for a self-signed certificate (Administration › Code signing)." />
        </Section>
        <Section sectionKey="tray" title="Tray icon">
          <BoolSetting path="enabled" fallback label="Show the tray icon" help="An icon in the Windows notification area with your contact details, the lockdown message while a device is locked down, and notices from Ghost Shell and desktop previews. Servers usually have it off." />
          <TrayDetails company={company} />
        </Section>
      </div>
    </>
  );
}
