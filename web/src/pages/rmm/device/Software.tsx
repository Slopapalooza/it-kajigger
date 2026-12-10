// Software tab: installed software with Chocolatey install and uninstall.
import { PackagePlus, PackageSearch, Trash2 } from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";
import { DataTable, useList, type Column } from "@/components/table";
import { SoftwareName } from "@/components/SoftwareIcon";
import { Badge, Button, EmptyState, Field, Input, Modal } from "@/components/ui";
import { fmtBytes, fmtDate } from "@/lib/format";
import { useCan } from "@/lib/scope";
import { ChocoPackageInput } from "../ChocoPackageInput";
import { dash } from "../parts";
import { useDevice } from "./context";

type Software = { name: string; version: string | null; publisher: string | null; install_date: string | null; source: string | null; package_id: string | null; size_bytes: number | null; icon_hash: string | null };

const sourceLabel: Record<string, string> = { registry: "Installed program", choco: "Chocolatey", appx: "Store app" };

function InstallDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { device, act } = useDevice();
  const [pkg, setPkg] = useState("");
  const [version, setVersion] = useState("");
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    if (open) { setPkg(""); setVersion(""); }
  }, [open]);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    const res = await act("software_install", { package: pkg.trim(), ...(version.trim() ? { version: version.trim() } : {}) });
    setBusy(false);
    if (res) onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      size="sm"
      title="Install package"
      description={`Target: ${device.display_name || device.hostname}`}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" icon={PackagePlus} type="submit" form="install-form" loading={busy} disabled={!pkg.trim()}>Install</Button>
        </>
      }
    >
      <form id="install-form" onSubmit={submit} className="space-y-3.5">
        <Field label="Chocolatey package ID" required hint="Pick a common package or type to search the Chocolatey community repository. Any package ID can be typed.">
          <ChocoPackageInput required autoFocus value={pkg} onChange={setPkg} clientId={device.client_id} />
        </Field>
        <Field label="Version" hint="Leave empty to install the latest version.">
          <Input className="font-mono" value={version} onChange={(e) => setVersion(e.target.value)} />
        </Field>
      </form>
    </Modal>
  );
}

export default function SoftwareTab() {
  const { device, act } = useDevice();
  // Installing and uninstalling are device actions, which need devices.run.
  const canRun = useCan("devices.run");
  const list = useList<Software>(`/rmm/devices/${device.id}/software`, {}, { pageSize: 100, refetchInterval: 30_000 });
  const [installing, setInstalling] = useState(false);

  const columns: Column<Software>[] = [
    { key: "name", header: "Name", cell: (s) => <SoftwareName name={s.name} publisher={s.publisher} packageId={s.package_id} iconHash={s.icon_hash} className="font-medium text-ink-900" /> },
    { key: "version", header: "Version", cell: (s) => (s.version ? <span className="tabular-nums">{s.version}</span> : dash) },
    { key: "publisher", header: "Publisher", wide: true },
    { key: "install_date", header: "Installed", wide: true, cell: (s) => (s.install_date ? <span className="whitespace-nowrap tabular-nums">{fmtDate(s.install_date)}</span> : dash) },
    { key: "size_bytes", header: "Size", wide: true, cell: (s) => (s.size_bytes ? <span className="whitespace-nowrap tabular-nums">{fmtBytes(s.size_bytes)}</span> : dash) },
    {
      key: "source", header: "Source",
      cell: (s) => (s.source ? <span className="inline-flex items-center gap-1.5"><Badge tone={s.source === "choco" ? "blue" : "gray"}>{sourceLabel[s.source] ?? s.source}</Badge>{s.package_id && s.package_id.toLowerCase() !== s.name.toLowerCase() && <code className="text-[12px] text-ink-500">{s.package_id}</code>}</span> : dash),
    },
    ...(canRun ? [{
      key: "actions", header: "", className: "w-28 text-right",
      cell: (s: Software) => s.package_id && (
        <Button
          size="sm" icon={Trash2}
          onClick={() => void act("software_uninstall", { package: s.package_id }, { ask: { title: `Uninstall ${s.name}?`, message: <>The Chocolatey package <code>{s.package_id}</code> is removed from this device.</>, confirmLabel: "Uninstall", danger: true } })}
        >
          Uninstall
        </Button>
      ),
    } satisfies Column<Software>] : []),
  ];

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        rowKey={(s) => `${s.name}|${s.version}|${s.source}`}
        dense
        searchPlaceholder="Search installed software…"
        toolbar={<span className="text-[13px] text-ink-500 tabular-nums">{list.total} {list.total === 1 ? "title" : "titles"}</span>}
        actions={canRun && <Button variant="primary" icon={PackagePlus} onClick={() => setInstalling(true)}>Install package</Button>}
        empty={<EmptyState icon={PackageSearch} title={list.q ? "No software matches" : "No software reported yet"}>{list.q ? null : "The list fills in after the agent's next inventory."}</EmptyState>}
      />
      <InstallDialog open={installing} onClose={() => setInstalling(false)} />
    </>
  );
}
