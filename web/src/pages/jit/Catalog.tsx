// Catalog: the typed tasks and approved applications users and Technician Mode can run. Parameters come from here,
// never from free text on the device (contract D9).
import { AlertTriangle, ListChecks, Package, Pencil, Plus, Trash2 } from "lucide-react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router";
import { useState } from "react";
import { LookupSelect, TagsInput } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, Checkbox, EmptyState, ErrorNote, Field, Input, Modal, PageHeader, Select, Tooltip, useFeedback } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, errorMessage, type List } from "@/lib/api";
import { useParam } from "@/pages/rmm/lists";
import { useCanEdit, useInvalidate, useMode, useScope } from "@/lib/scope";
import { jitApi, PERM, withGlobal, type CatalogBody, type CatalogItem, type Rule } from "./api";
import { CATEGORIES, CATEGORY_LABELS, categoryOf, TYPE_LABELS, TYPES_BY_CATEGORY, typeOf, type CatalogCategory, type ItemType } from "./catalogParts";
import { JitNav } from "./JitNav";
import { DigestReputation } from "./reputation";
import { PlainText, useAllClients } from "./shared";

const HEX64 = /^[0-9a-f]{64}$/;
/** Absolute drive-letter path without quotes or forward slashes (the broker checks it again in depth). */
const PATH = /^[A-Za-z]:\\[^"/<>|?*:]{1,1020}$/;
const SERVICE = /^[A-Za-z0-9_.-]{1,256}$/;
/** Printer and adapter names: no control characters or \ / , " * ? < > | % ^ & ; and no leading / or -. */
const NAME = /^(?![/-])[^\x00-\x1f\\/,"*?<>|%^&;]{1,256}$/;

/** IPv4 or IPv6 literal (the broker parses it again). */
const IP = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|[0-9A-Fa-f:]*:[0-9A-Fa-f:.]*)$/;

type ServerSet = { name: string; servers: string[] };

const str = (v: unknown) => (typeof v === "string" ? v : "");
const strs = (v: unknown) => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/** The digest a catalog item pins, if any (app items and software.install keep it in `allowed`). */
export const itemDigest = (c: Pick<CatalogItem, "allowed">) => str(c.allowed?.sha256).toLowerCase() || null;

/** A new rule prefilled to let users run a catalog item: the item for tasks, the exact digest and arguments for apps. */
export function ruleForItem(c: CatalogItem): Partial<Rule> {
  const digest = itemDigest(c);
  const base: Partial<Rule> = {
    name: `Run ${c.title}`, purpose: `Users may run the catalog item "${c.title}" without a technician.`, action: "auto_approve",
    scope_type: c.client_id ? "client" : "global", scope_id: c.client_id, client_id: c.client_id,
  };
  if (c.kind === "app" && digest) {
    return { ...base, kind: "app", privilege_mode: "elevated_app", match: { sha256: [digest], signer_subject: [], signer_thumbprint: [], item_ids: [], arguments_exact: str(c.allowed?.arguments) } };
  }
  if (c.kind === "app") {
    // Without a pinned digest no rule may approve it automatically: the rule can only route it to a technician.
    return {
      ...base, action: "support_approval", purpose: `Requests for the catalog item "${c.title}" go to a technician.`, kind: "app", privilege_mode: "elevated_app",
      match: { sha256: [], signer_subject: [], signer_thumbprint: [], item_ids: [c.item_id], arguments_exact: "" },
    };
  }
  return { ...base, kind: "task", privilege_mode: "task", match: { sha256: [], signer_subject: [], signer_thumbprint: [], item_ids: [c.item_id], arguments_exact: "" } };
}

function useOpenRule() {
  const scope = useScope();
  const navigate = useNavigate();
  return (c: CatalogItem) => navigate(scope.to("/jit/rules/new"), { state: { prefill: ruleForItem(c) } });
}

function ItemDialog({ item, onClose }: { item: CatalogItem | null; onClose: () => void }) {
  const allClients = useAllClients();
  const scope = useScope();
  const canRule = useCanEdit(PERM.policy);
  const openRule = useOpenRule();
  const { single, companyId } = useMode();
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const a = item?.allowed ?? {};
  const [v, setV] = useState<CatalogBody>(() => item
    ? { client_id: item.client_id, kind: item.kind, title: item.title, adapter: item.adapter ?? null, allowed: item.allowed ?? {}, auto: false, techmode_only: item.techmode_only, enabled: item.enabled }
    : { client_id: scope.clientId ?? (single ? companyId ?? null : null), kind: "task", title: "", adapter: "print.restart_spooler", allowed: {}, auto: false, techmode_only: false, enabled: true });
  // One field per key of the `allowed` shapes in docs/jit-admin.md section 6 (the broker validates them again).
  const [sha, setSha] = useState(str(a.sha256));
  const [path, setPath] = useState(str(a.path));
  const [args, setArgs] = useState(str(a.arguments));
  const [displayName, setDisplayName] = useState(str(a.display_name));
  const [fileType, setFileType] = useState(str(a.type) || "msi");
  const [properties, setProperties] = useState<string[]>(strs(a.properties));
  const [switches, setSwitches] = useState<string[]>(strs(a.switches));
  const [timeout, setTimeoutS] = useState(typeof a.timeout_s === "number" ? a.timeout_s : 1800);
  const [services, setServices] = useState<string[]>(strs(a.services));
  const [printers, setPrinters] = useState<string[]>(strs(a.printers));
  const [adapters, setAdapters] = useState<string[]>(strs(a.adapters));
  const [serverSets, setServerSets] = useState<ServerSet[]>(() => {
    const raw = Array.isArray(a.server_sets) ? (a.server_sets as unknown[]) : [];
    const sets = raw.map((x) => (x && typeof x === "object" ? { name: str((x as Record<string, unknown>).name), servers: strs((x as Record<string, unknown>).servers) } : null)).filter((x): x is ServerSet => !!x);
    return sets.length ? sets : [{ name: "Automatic (DHCP)", servers: [] }];
  });
  const type = typeOf(v);
  const category = categoryOf({ kind: v.kind, adapter: v.adapter });
  const setType = (t: ItemType) => set(t === "app" ? { kind: "app", adapter: null } : { kind: "task", adapter: t });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const set = (p: Partial<CatalogBody>) => setV((x) => ({ ...x, ...p }));

  const isApp = v.kind === "app";
  const adapter = isApp ? null : v.adapter;
  const isInstall = adapter === "software.install";
  // Applications may leave the digest out (then a technician confirms every run); packages always pin it.
  const showDigest = isApp || isInstall;
  const needsDigest = isInstall;
  const setNames = serverSets.map((x) => x.name.trim());
  const digest = sha.trim().toLowerCase();
  const p = path.trim();
  const pathProblem = !(isApp || isInstall) ? null
    : !p ? "Enter the full path on the device."
    : !PATH.test(p) || /(^|\\)\.{1,2}(\\|$)/.test(p) ? "A full local path such as C:\\Program Files\\Tool\\tool.exe (no .. parts, quotes, or forward slashes)."
    : isInstall && !p.toLowerCase().endsWith(`.${fileType}`) ? `The file must end in .${fileType} for this installer type.`
    : null;
  const badService = services.find((x) => !SERVICE.test(x));
  const badName = (list: string[]) => list.find((x) => !NAME.test(x) && x !== "*");
  const badSwitch = switches.find((x) => /[\s"'%^&|<>]/.test(x));
  const badProperty = properties.find((x) => !/^[A-Za-z_][A-Za-z0-9_.]*=/.test(x));
  const problems = [
    !v.title.trim() && "Give the item a title.",
    needsDigest && !HEX64.test(digest) && "Enter the file's SHA-256.",
    isApp && digest && !HEX64.test(digest) && "The SHA-256 must be 64 hexadecimal characters (or leave it empty).",
    adapter === "network.set_dns" && !adapters.length && "List at least one network adapter (or * for all).",
    adapter === "network.set_dns" && badName(adapters) && `"${badName(adapters)}" is not an adapter name the device accepts.`,
    adapter === "network.set_dns" && !(serverSets.length >= 1 && serverSets.length <= 16) && "Offer between 1 and 16 DNS server sets.",
    adapter === "network.set_dns" && setNames.some((n) => !n || n.length > 64) && "Give every DNS server set a name of 1 to 64 characters.",
    adapter === "network.set_dns" && new Set(setNames).size !== setNames.length && "DNS server set names must be different.",
    adapter === "network.set_dns" && serverSets.some((x) => x.servers.length > 4) && "A DNS server set holds at most 4 addresses.",
    adapter === "network.set_dns" && serverSets.some((x) => x.servers.some((ip) => !IP.test(ip))) && "DNS servers must be IPv4 or IPv6 addresses.",
    pathProblem,
    !isApp && !adapter && "Choose the task type.",
    adapter === "service.restart" && !services.length && "List at least one service.",
    adapter === "service.restart" && badService && `"${badService}" is not a service name (letters, digits, _ . - only).`,
    adapter === "print.clear_queue" && !printers.length && "List at least one printer.",
    adapter === "print.clear_queue" && badName(printers) && `"${badName(printers)}" is not a printer name the device accepts.`,
    adapter === "network.renew_dhcp" && badName(adapters) && `"${badName(adapters)}" is not an adapter name the device accepts.`,
    isInstall && fileType === "msi" && badProperty && `"${badProperty}" is not a NAME=value property.`,
    isInstall && fileType === "exe" && badSwitch && `"${badSwitch}" cannot be a switch: one token, no spaces, quotes, or % ^ & | < >.`,
    isInstall && !(timeout >= 60 && timeout <= 7200) && "The time limit must be between 60 and 7200 seconds.",
  ].filter(Boolean) as string[];
  if (!allClients && v.client_id === null) problems.push("Choose a client: items for every client need access to all clients.");
  const valid = problems.length === 0;

  const allowed = (): Record<string, unknown> => {
    const name = displayName.trim() ? { display_name: displayName.trim() } : {};
    if (isApp) return { path: p, ...(digest ? { sha256: digest } : {}), arguments: args, ...name };
    switch (adapter) {
      case "software.install":
        return { path: p, sha256: digest, type: fileType, ...(fileType === "msi" ? { properties } : { switches }), timeout_s: timeout };
      case "service.restart": return { services };
      case "print.clear_queue": return { printers };
      case "network.renew_dhcp": return adapters.length ? { adapters } : {};
      case "network.set_dns": return { adapters, server_sets: serverSets.map((x) => ({ name: x.name.trim(), servers: x.servers })) };
      default: return {};
    }
  };

  const save = async () => {
    setBusy(true);
    setError(null);
    const body: CatalogBody = { ...v, title: v.title.trim(), adapter: isApp ? null : v.adapter, allowed: allowed() };
    try {
      if (item) await jitApi.saveCatalog(item.id, body);
      else await jitApi.createCatalog(body);
      toast("Saved.");
      invalidate("list", "jit");
      onClose();
    } catch (e) {
      setError(new Error(errorMessage(e)));
      setBusy(false);
    }
  };

  return (
    <Modal open onClose={onClose} title={item ? "Edit catalog item" : "New catalog item"} size="lg"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" loading={busy} disabled={!valid} onClick={save}>Save</Button></>}>
      <div className="grid gap-4 sm:grid-cols-2">
        {item && <p className="text-[12px] text-ink-500 sm:col-span-2">Item ID <span className="font-mono">{item.item_id}</span>{item.revision ? ` · revision ${item.revision}` : ""}</p>}
        <Field label="Title" required className="sm:col-span-2" help="What users and technicians see in the catalog and the Technician Mode launcher."><Input maxLength={200} value={v.title} onChange={(e) => set({ title: e.target.value })} /></Field>
        <Field label="Category" help={CATEGORIES.find((c) => c.id === category)?.hint}>
          <Select value={category} onChange={(e) => setType(TYPES_BY_CATEGORY[e.target.value as CatalogCategory][0]!)}>
            {CATEGORIES.map((c) => <option key={c.id} value={c.id}>{c.label}</option>)}
          </Select>
        </Field>
        <Field label="Type" required>
          <Select value={type} disabled={TYPES_BY_CATEGORY[category].length === 1} onChange={(e) => setType(e.target.value as ItemType)}>
            {TYPES_BY_CATEGORY[category].map((t) => <option key={t} value={t}>{TYPE_LABELS[t]}</option>)}
          </Select>
        </Field>
        {!single && (
          <Field label="Client" hint={allClients ? undefined : "Items for every client need access to all clients."}>
            <LookupSelect lookup={{ path: "/clients" }} value={v.client_id} onChange={(c) => set({ client_id: c })} placeholder="All clients" />
          </Field>
        )}
        {adapter === "service.restart" && (
          <Field label="Services that may be restarted" required className="sm:col-span-2"
            hint="Service names, for example Spooler. Press Enter after each. Protected services (the agent, Admin Access, security, and core Windows services) are refused.">
            <TagsInput value={services} onChange={setServices} placeholder="Spooler" />
          </Field>
        )}
        {adapter === "print.clear_queue" && (
          <Field label="Printers whose queue may be cleared" required className="sm:col-span-2" hint="Local printer names as Windows shows them. Press Enter after each.">
            <TagsInput value={printers} onChange={setPrinters} placeholder="Front desk printer" />
          </Field>
        )}
        {adapter === "network.set_dns" && (
          <>
            <Field label="Network adapters" required className="sm:col-span-2" hint='Adapter names, for example Ethernet. "*" lets the user choose any adapter.'>
              <TagsInput value={adapters} onChange={setAdapters} placeholder="Ethernet" />
            </Field>
            <fieldset className="min-w-0 space-y-2 sm:col-span-2">
              <legend className="mb-1 text-[13px] font-medium text-ink-700">DNS server sets the user can choose</legend>
              <p className="text-[12.5px] text-ink-500">Each set has a name the user sees and up to 4 addresses. A set with no addresses means "obtain automatically" (DHCP).</p>
              {serverSets.map((x, i) => (
                <div key={i} className="grid gap-2 rounded-lg border border-ink-200 p-2.5 sm:grid-cols-[14rem_1fr_auto]">
                  <Input aria-label={`Name of DNS server set ${i + 1}`} maxLength={64} value={x.name} placeholder="Office DNS"
                    onChange={(e) => setServerSets(serverSets.map((y, j) => (j === i ? { ...y, name: e.target.value } : y)))} />
                  <TagsInput value={x.servers} placeholder={x.servers.length ? "" : "Empty: obtain automatically"}
                    onChange={(servers) => setServerSets(serverSets.map((y, j) => (j === i ? { ...y, servers: servers.map((s) => s.trim()) } : y)))} />
                  <Button size="sm" variant="ghost" icon={Trash2} aria-label={`Remove DNS server set ${x.name || i + 1}`} disabled={serverSets.length <= 1}
                    onClick={() => setServerSets(serverSets.filter((_, j) => j !== i))} />
                </div>
              ))}
              <Button size="sm" icon={Plus} disabled={serverSets.length >= 16} onClick={() => setServerSets([...serverSets, { name: "", servers: [] }])}>Add a set</Button>
            </fieldset>
          </>
        )}
        {adapter === "network.renew_dhcp" && (
          <Field label="Network adapters (optional)" className="sm:col-span-2" hint='Adapter names, for example Ethernet. "*" lets the user renew all adapters. Empty means all adapters at once only.'>
            <TagsInput value={adapters} onChange={setAdapters} placeholder="Ethernet" />
          </Field>
        )}
        {isInstall && (
          <p className="rounded-md border border-sky-200 bg-sky-50 px-3 py-2 text-[13px] text-sky-900 sm:col-span-2">
            The package must already be on the device at this path (put there by IT, for example with a script). The device never downloads it; it checks the path and digest before installing.
          </p>
        )}
        {showDigest && (
          <>
            <Field label={isInstall ? "Package path on the device" : "Program path on the device"} required className="sm:col-span-2" error={p ? pathProblem ?? undefined : undefined}>
              <Input className="font-mono" value={path} onChange={(e) => setPath(e.target.value)} spellCheck={false} placeholder={isInstall ? "C:\\Packages\\tool.msi" : "C:\\Program Files\\Tool\\tool.exe"} />
            </Field>
            <Field label="SHA-256 of the approved file" required={needsDigest} className="sm:col-span-2" error={digest && !HEX64.test(digest) ? "64 hexadecimal characters." : undefined}
              hint={isApp && !digest ? "Without a pinned SHA-256 the program needs a technician's confirmation every time; no rule can approve it automatically." : undefined}>
              <Input className="font-mono" value={sha} onChange={(e) => setSha(e.target.value)} spellCheck={false} />
              {HEX64.test(digest) && <span className="mt-1.5 block"><DigestReputation sha256={digest} /></span>}
            </Field>
            {isInstall ? (
              <>
                <Field label="Installer type">
                  <Select value={fileType} onChange={(e) => setFileType(e.target.value)}>
                    <option value="msi">MSI package</option>
                    <option value="exe">EXE installer</option>
                  </Select>
                </Field>
                <Field label="Time limit (seconds)" hint="60 to 7200.">
                  <Input type="number" min={60} max={7200} value={timeout} onChange={(e) => setTimeoutS(Number(e.target.value))} />
                </Field>
                {fileType === "msi" ? (
                  <Field label="MSI properties (optional)" className="sm:col-span-2" hint="NAME=value, for example ALLUSERS=1. The install always runs quietly without restarting.">
                    <TagsInput value={properties} onChange={setProperties} placeholder="ALLUSERS=1" />
                  </Field>
                ) : (
                  <Field label="Installer switches (optional)" className="sm:col-span-2" hint="One switch per entry, for example /S.">
                    <TagsInput value={switches} onChange={setSwitches} placeholder="/S" />
                  </Field>
                )}
              </>
            ) : (
              <Field label="Arguments" className="sm:col-span-2" hint="Exactly these; users cannot change them. Empty means none.">
                <Input className="font-mono" value={args} onChange={(e) => setArgs(e.target.value)} spellCheck={false} />
              </Field>
            )}
            {isApp && <Field label="Display name (optional)"><Input maxLength={200} value={displayName} onChange={(e) => setDisplayName(e.target.value)} /></Field>}
          </>
        )}
        {problems.length > 0 && (v.title.trim() || item) && (
          <ul className="list-disc space-y-0.5 pl-5 text-[12.5px] text-amber-900 sm:col-span-2">{problems.map((x) => <li key={x}>{x}</li>)}</ul>
        )}
        <div className="flex flex-col gap-2 sm:col-span-2">
          <Checkbox checked={v.techmode_only} onChange={(x) => set({ techmode_only: x })} label="Only in Technician Mode"
            help="Users do not see it; a technician launches it during a Technician Mode session." />
          <Checkbox checked={v.enabled} onChange={(x) => set({ enabled: x })} label="Offered on devices" help="Turn off to withdraw the item without deleting it." />
        </div>
        {item && (
          <p className="rounded-md border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-950 sm:col-span-2">
            Changing this item's type or parameters takes every published rule that names it out of force, until each rule is approved and published again against the new content.
          </p>
        )}
        <div className="rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-700 sm:col-span-2">
          A catalog item never approves anything by itself: users who run it wait for a technician unless a published rule names it.
          {item && canRule && <div className="mt-2"><Button size="sm" icon={ListChecks} onClick={() => openRule(item)}>Create a rule for this item</Button></div>}
          {!item && <span className="block text-ink-500">Save the item first; then you can create that rule.</span>}
        </div>
        <ErrorNote error={error} className="sm:col-span-2" />
      </div>
    </Modal>
  );
}

export default function Catalog() {
  const scope = useScope();
  const canEdit = useCanEdit(PERM.policy);
  const allClients = useAllClients();
  const { confirm, toast } = useFeedback();
  const invalidate = useInvalidate();
  const [editing, setEditing] = useState<CatalogItem | null | undefined>(undefined);
  const openRule = useOpenRule();
  const [categoryParam, setCategory] = useParam("category", "all");
  const tab = categoryParam === "all" || categoryParam in CATEGORY_LABELS ? categoryParam : "all";
  const list = useList<CatalogItem>(jitApi.catalogPath, withGlobal({ ...scope.query, category: tab === "all" ? undefined : tab }), { sort: "title", resetSortOn: tab });
  // Counts per category for the tabs (one light query; the catalog is small).
  const counts = useQuery({
    queryKey: ["list", jitApi.catalogPath, "counts", scope.query],
    queryFn: () => api.get<List<CatalogItem>>(jitApi.catalogPath, withGlobal({ ...scope.query, limit: 500 })),
  });
  const countOf = (id: string) => (counts.data ? (id === "all" ? counts.data.total : counts.data.items.filter((c) => categoryOf(c) === id).length) : undefined);

  const remove = async (c: CatalogItem) => {
    if (!(await confirm({ title: `Delete ${c.title}?`, message: "Devices stop offering it with their next policy. Rules that name it stop matching.", confirmLabel: "Delete", danger: true }))) return;
    try {
      await jitApi.deleteCatalog(c.id);
      toast("Deleted.");
      invalidate("list", "jit");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const canEditItem = (c: CatalogItem) => canEdit && (allClients || c.client_id !== null);
  const columns: Column<CatalogItem>[] = [
    {
      key: "title", header: "Item", sort: true,
      cell: (c) => {
        const category = CATEGORY_LABELS[categoryOf(c)];
        const type = c.kind === "app" ? null : TYPE_LABELS[typeOf(c)] ?? c.adapter;
        return (
          <div className="max-w-md min-w-48">
            {canEditItem(c)
              ? <button type="button" className="text-left font-medium text-ink-900 hover:text-brand-700 hover:underline" onClick={() => setEditing(c)}><PlainText value={c.title} /></button>
              : <div className="font-medium text-ink-900"><PlainText value={c.title} /></div>}
            <div className="text-[12px] text-ink-500">{type && type !== c.title ? `${category} · ${type}` : category}</div>
            {c.techmode_only && <div className="text-[12px] text-ink-600">Technicians only, in Technician Mode</div>}
          </div>
        );
      },
    },
    { key: "client_name", header: "Client", cell: (c) => <span className="whitespace-nowrap">{c.scope === "global" || c.client_id === null ? "Every client" : c.client_name}</span> },
    {
      key: "flags", header: "Status",
      cell: (c) => (
        <div className="min-w-40 text-[13px]">
          {c.enabled ? <span className="font-medium text-green-700">Offered on devices</span> : (
            <Tooltip content="Items saved in an older format were turned off by an update: open the item, check its parameters, and turn it back on.">
              <span tabIndex={0} className="inline-flex items-center gap-1 font-medium text-amber-800"><AlertTriangle className="size-3.5" aria-hidden />Turned off: not offered</span>
            </Tooltip>
          )}
          {c.kind === "app" && !itemDigest(c) && <div className="text-[12px] text-amber-800">No SHA-256: a technician confirms every run</div>}
        </div>
      ),
    },
    ...(canEdit ? [{
      key: "actions", header: "", className: "text-right",
      cell: (c: CatalogItem) => (
        <span className="inline-flex gap-1">
          <Button size="sm" variant="ghost" icon={ListChecks} aria-label={`Create rule for ${c.title}`} onClick={() => openRule(c)}><span className="max-xl:hidden">Create rule</span></Button>
          {canEditItem(c) && (
            <>
              <Button size="sm" variant="ghost" icon={Pencil} aria-label={`Edit ${c.title}`} onClick={() => setEditing(c)} />
              <Button size="sm" variant="ghost" icon={Trash2} aria-label={`Delete ${c.title}`} onClick={() => remove(c)} />
            </>
          )}
        </span>
      ),
    } satisfies Column<CatalogItem>] : []),
  ];

  return (
    <>
      <PageHeader icon={Package} title="Admin access catalog" subtitle={<ScopeNote />}
        actions={canEdit && <Button variant="primary" icon={Plus} onClick={() => setEditing(null)}>New item</Button>} />
      <JitNav />
      <DataTable columns={columns} list={list} searchPlaceholder="Search the catalog…"
        toolbar={
          <Select aria-label="Category" className="w-56" value={tab} onChange={(e) => setCategory(e.target.value)}>
            {[{ id: "all", label: "All categories" }, ...CATEGORIES].map((c) => {
              const n = countOf(c.id);
              return <option key={c.id} value={c.id}>{c.label}{n === undefined ? "" : ` (${n})`}</option>;
            })}
          </Select>
        }
        empty={<EmptyState icon={Package} title="The catalog is empty">Add typed tasks, such as restarting the print spooler, and approved installers. A rule naming an item lets users run it without a technician.</EmptyState>} />
      {editing !== undefined && <ItemDialog item={editing} onClose={() => setEditing(undefined)} />}
    </>
  );
}
