import { useEffect, useState } from "react";
import { SoftwareName } from "@/components/SoftwareIcon";
import { Badge, Button, ErrorNote, Field, Input, Modal } from "@/components/ui";
import { ChocoPackageInput } from "@/pages/rmm/ChocoPackageInput";
import { randomId, Segmented } from "../../shared";
import { IdListView, ListInheritanceNote, PanelHeader, useIdList, WindowsOnlyNote } from "../frame";
import { clone } from "../inherit";
import { PACKAGE_ID as PACKAGE_ID_LABEL } from "@/pages/rmm/patchTerms";
import { PACKAGE_ID, type ManagedPackage } from "../types";

function PackageDialog({ open, onClose, initial, isNew, asOverride, parentName, others, onSave }: {
  open: boolean; onClose: () => void; initial: ManagedPackage | null; isNew: boolean; asOverride: boolean; parentName: string;
  others: ManagedPackage[]; onSave: (p: ManagedPackage) => void;
}) {
  const [p, setP] = useState<ManagedPackage | null>(initial);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => {
    if (open) {
      setP(initial);
      setError(null);
    }
  }, [open]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!p) return null;
  const submit = () => {
    const pkg = p.package.trim();
    if (!pkg) return setError(`Enter the ${PACKAGE_ID_LABEL}.`);
    if (!PACKAGE_ID.test(pkg)) return setError("A package ID can contain only letters, digits, dots, dashes, and underscores.");
    if (others.some((o) => o.id !== p.id && o.package.toLowerCase() === pkg.toLowerCase())) return setError(`${pkg} is already in this policy's list.`);
    const out: ManagedPackage = { ...p, package: pkg, name: p.name?.trim() || undefined, version: p.action === "install" ? p.version?.trim() || undefined : undefined };
    if (!out.name) delete out.name;
    if (!out.version) delete out.version;
    onSave(out);
    onClose();
  };
  return (
    <Modal
      open={open}
      onClose={onClose}
      title={isNew ? "Add a managed package" : asOverride ? `Override: ${initial?.name || initial?.package}` : `Edit: ${initial?.name || initial?.package}`}
      description={asOverride ? `Saving creates this policy's own version. ${parentName} is not changed.` : undefined}
      footer={
        <>
          <Button onClick={onClose}>Cancel</Button>
          <Button variant="primary" onClick={submit}>{isNew ? "Add package" : asOverride ? "Override" : "Apply"}</Button>
        </>
      }
    >
      <form className="space-y-4" onSubmit={(e) => { e.preventDefault(); submit(); }}>
        <div className="grid gap-4 sm:grid-cols-2">
          <Field label={PACKAGE_ID_LABEL} required hint="Pick a common package or type to search the Chocolatey community repository.">
            <ChocoPackageInput
              autoFocus
              value={p.package}
              onChange={(pkg) => setP((cur) => (cur ? { ...cur, package: pkg } : cur))}
              onPick={(pick) => setP((cur) => (cur ? { ...cur, package: pick.id, name: cur.name?.trim() ? cur.name : pick.name } : cur))}
            />
          </Field>
          <Field label="Display name" help="Optional. Used in job names and in this list.">
            <Input value={p.name ?? ""} placeholder="Google Chrome" onChange={(e) => setP({ ...p, name: e.target.value })} />
          </Field>
        </div>
        <div>
          <div className="mb-1 text-[13px] font-medium text-ink-700">What the policy does</div>
          <Segmented<"install" | "uninstall">
            value={p.action}
            onChange={(action) => setP({ ...p, action })}
            options={[{ value: "install", label: "Keep installed", tone: "green" }, { value: "uninstall", label: "Keep removed", tone: "red" }]}
          />
          <p className="mt-1 text-xs text-ink-500">
            {p.action === "install" ? "Installed on devices that do not have it. Checked again every few hours." : "Uninstalled wherever Chocolatey finds it. Checked again every few hours."}
          </p>
        </div>
        {p.action === "install" && (
          <Field
            label="Version"
            className="max-w-xs"
            hint="Empty installs the latest version. With a version, the package stays on it and its updates stay Pending for a technician."
          >
            <Input className="font-mono" value={p.version ?? ""} placeholder="Latest" onChange={(e) => setP({ ...p, version: e.target.value })} />
          </Field>
        )}
        {error && <ErrorNote error={new Error(error)} />}
      </form>
    </Modal>
  );
}

export default function SoftwareSection() {
  const list = useIdList<ManagedPackage>(["software", "packages"]);
  const [editing, setEditing] = useState<{ item: ManagedPackage; isNew: boolean; asOverride: boolean } | null>(null);
  const [open, setOpen] = useState(false);
  const start = (item: ManagedPackage, isNew: boolean, asOverride: boolean) => {
    setEditing({ item, isNew, asOverride });
    setOpen(true);
  };
  return (
    <>
      <PanelHeader title="Software deployment" help="Chocolatey packages the agent keeps installed or removed on every device under this policy. Devices that share an internet address start their downloads about 30 seconds apart, so at a large office the last ones start later." />
      <WindowsOnlyNote what="Software deployment through Chocolatey" />
      {list.hasParent && <ListInheritanceNote parentName={list.parentName} noun="packages" />}
      <IdListView<ManagedPackage>
        list={list}
        noun="package"
        addLabel="Add package"
        onAdd={() => start({ id: randomId("p"), package: "", name: "", action: "install" }, true, false)}
        onEdit={(entry, asOverride) => start(clone(entry.item), false, asOverride)}
        empty="No packages are managed by this policy."
        render={(p) => ({
          title: <SoftwareName name={p.name || p.package} packageId={p.package} />,
          meta: <Badge tone={p.action === "install" ? "green" : "red"}>{p.action === "install" ? "Keep installed" : "Keep removed"}</Badge>,
          summary: <><code className="font-mono text-[12px]">{p.package}</code>{p.action === "install" && <> · {p.version ? `stays on ${p.version}` : "latest version"}</>}</>,
        })}
      />
      <PackageDialog
        open={open}
        onClose={() => setOpen(false)}
        initial={editing?.item ?? null}
        isNew={editing?.isNew ?? false}
        asOverride={editing?.asOverride ?? false}
        parentName={list.parentName}
        others={list.entries.map((e) => e.item)}
        onSave={list.save}
      />
    </>
  );
}
