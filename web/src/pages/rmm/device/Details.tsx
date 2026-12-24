// Details tab: hardware inventory reported by the agent.
import type { ReactNode } from "react";
import { Badge, Card, DL } from "@/components/ui";
import { fmtBytes, fmtDateTime, titleCase } from "@/lib/format";
import { Ago, dash, fmtBps } from "../parts";
import { useDevice } from "./context";
import { CustomFieldsCard } from "@/components/CustomFieldsCard";
import { useCan } from "@/lib/scope";
import { AdminPasswordCard } from "./AdminPasswordCard";

function Table({ head, rows }: { head: string[]; rows: ReactNode[][] }) {
  return (
    <div className="overflow-x-auto">
      <table className="w-full text-left text-[13px]">
        <thead>
          <tr className="border-b border-ink-100 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
            {head.map((h) => <th key={h} className="px-4 py-2 font-semibold whitespace-nowrap">{h}</th>)}
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i} className="border-b border-ink-100 align-top last:border-0">
              {r.map((c, j) => <td key={j} className="px-4 py-2 text-ink-800">{c === null || c === undefined || c === "" ? dash : c}</td>)}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

const yesNo = (v: boolean | null | undefined, yes: string, no: string) =>
  v === null || v === undefined ? null : <Badge tone={v ? "green" : "red"} dot>{v ? yes : no}</Badge>;

function bitlockerOn(status: string | undefined): boolean {
  const s = (status ?? "").toLowerCase();
  return s === "on" || s === "1" || s === "protected" || s === "protection on";
}

export default function DetailsTab() {
  const { device } = useDevice();
  const canEdit = useCan("devices.manage");
  const canReveal = useCan("credentials.reveal");
  const canManage = useCan("automation.edit");
  const sys = device.inventory?.system ?? {};
  const disks = sys.disks ?? [];
  const nics = sys.nics ?? [];
  const gpus = sys.gpus ?? [];
  const bitlocker = sys.bitlocker ?? [];
  const mono = (v: string | null | undefined) => (v ? <span className="font-mono text-[12.5px]">{v}</span> : null);

  return (
    <div className="grid grid-cols-1 items-start gap-4 xl:grid-cols-2">
      <Card title="System">
        <DL items={[
          ["Manufacturer", device.manufacturer],
          ["Model", device.model ? <>{device.model}{device.is_virtual ? <Badge className="ml-2" tone="blue">Virtual machine</Badge> : null}</> : null],
          ["Serial number", mono(device.serial)],
          ["Processor", device.cpu_model],
          ["Cores", device.cpu_cores],
          ["Memory", device.ram_bytes ? fmtBytes(device.ram_bytes, 0) : null],
          ["Architecture", device.arch],
          ["Operating system", [device.os_name, device.os_version].filter(Boolean).join(" ")],
          ["OS build", device.os_build],
          ["Domain", device.domain],
          ["Time zone", device.timezone],
          ["Last restart", device.last_boot_at ? <>{fmtDateTime(device.last_boot_at)} (<Ago ts={device.last_boot_at} />)</> : null],
          ["BIOS", sys.bios ? [sys.bios.vendor, sys.bios.version, sys.bios.date && `(${sys.bios.date})`].filter(Boolean).join(" ") : null],
          ["Graphics", gpus.length ? <ul>{gpus.map((g, i) => <li key={i}>{g.name}{g.driver_version ? <span className="text-ink-500"> · driver {g.driver_version}</span> : null}</li>)}</ul> : null],
        ]} />
      </Card>
      <div className="min-w-0 space-y-4">
        <AdminPasswordCard />
        <Card title="Security">
          <DL items={[
            ["Secure Boot", yesNo(sys.secure_boot, "Enabled", "Disabled")],
            ["TPM", sys.tpm ? (sys.tpm.present ? <Badge tone="green" dot>Present{sys.tpm.version ? ` · version ${sys.tpm.version}` : ""}</Badge> : <Badge tone="red" dot>Not present</Badge>) : null],
            ["BitLocker", bitlocker.length ? (
              <span className="flex flex-wrap gap-1.5">
                {bitlocker.map((b, i) => <Badge key={i} tone={bitlockerOn(b.protection_status) ? "green" : "red"} dot>{b.volume} {bitlockerOn(b.protection_status) ? "protected" : `protection ${b.protection_status ?? "off"}`}</Badge>)}
              </span>
            ) : null],
          ]} />
        </Card>
        <Card title="Identifiers">
          <DL items={[
            ["Device ID", <span className="tabular-nums">{device.id}</span>],
            ["Machine ID", mono(device.machine_id)],
            ["Host name", device.hostname],
            ["IP addresses", device.local_ips?.length ? <span className="font-mono text-[12.5px]">{device.local_ips.join(", ")}</span> : null],
            ["Public IP", mono(device.public_ip)],
            ["MAC addresses", device.mac_addresses?.length ? <span className="font-mono text-[12.5px]">{device.mac_addresses.join(", ")}</span> : null],
            ["Agent version", device.agent_version],
            ["Last inventory", device.last_inventory_at ? <>{fmtDateTime(device.last_inventory_at)} (<Ago ts={device.last_inventory_at} />)</> : null],
          ]} />
        </Card>
        <CustomFieldsCard path={`/rmm/devices/${device.id}/custom-fields`} canEdit={canEdit} canReveal={canReveal} manageLink={canManage ? "/custom-fields" : undefined} />
      </div>
      <Card title="Disks" pad={false} className="xl:col-span-2">
        {disks.length === 0 ? <p className="px-4 py-6 text-center text-[13px] text-ink-500">The agent has not reported any physical disks.</p> : (
          <Table
            head={["Model", "Type", "Size", "Serial number", "Health"]}
            rows={disks.map((d) => [
              d.model, d.media_type, d.size ? <span className="tabular-nums">{fmtBytes(d.size, 0)}</span> : null, mono(d.serial),
              d.health ? <Badge tone={/healthy|ok/i.test(d.health) ? "green" : /warn|caution/i.test(d.health) ? "yellow" : "red"} dot>{titleCase(d.health)}</Badge> : null,
            ])}
          />
        )}
      </Card>
      <Card title="Network adapters" pad={false} className="xl:col-span-2">
        {nics.length === 0 ? <p className="px-4 py-6 text-center text-[13px] text-ink-500">The agent has not reported any network adapters.</p> : (
          <Table
            head={["Adapter", "MAC address", "IP addresses", "Gateway", "DNS servers", "Addressing", "Speed"]}
            rows={nics.map((n) => [
              <div><div className="font-medium text-ink-900">{n.name}</div>{n.description && <div className="text-[12px] text-ink-500">{n.description}</div>}</div>,
              mono(n.mac),
              n.ips?.length ? <span className="font-mono text-[12.5px]">{n.ips.join(", ")}</span> : null,
              mono(n.gateway),
              n.dns?.length ? <span className="font-mono text-[12.5px]">{n.dns.join(", ")}</span> : null,
              n.dhcp === undefined ? null : n.dhcp ? "DHCP" : "Static",
              n.speed_bps ? <span className="whitespace-nowrap tabular-nums">{fmtBps(n.speed_bps)}</span> : null,
            ])}
          />
        )}
      </Card>
    </div>
  );
}
