// The generic NetBox list: columns from the registry, filters from the field metadata, row actions.
// The list page shows one of these; detail pages embed them as related-record tabs with a parent filter.
import { ExternalLink, MoreHorizontal, Pencil, Plus, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Button, EmptyState, Menu, Select, type MenuItem } from "@/components/ui";
import type { Query } from "@/lib/api";
import { useCan, useNetBoxScope } from "@/lib/scope";
import { DASH, objectText, PathCell, resolvePath, type RenderCtx } from "./cells";
import type { Values } from "./fields";
import { nbIcon } from "./icons";
import { ObjectForm } from "./ObjectForm";
import { ChoiceSelect, RelationSelect, TenantSelect, type RelationValue } from "./RelationSelect";
import {
  article, columnLabel, fieldLabel, lowerLabel, metaUnits, netboxWebUrl, objectsPath, pagePath, sentenceCase, useMeta, useNbConfig, useRegistry, useSummary,
  useTenants, writableIn, type Meta, type MetaField, type NbRecord, type Registry, type RegistryEntry,
} from "./registry";
import { stateScreen } from "./states";
import { useDeleteObject } from "./useDelete";

const SORTABLE_TYPES = new Set(["string", "integer", "decimal", "float", "boolean", "date", "datetime", "slug", "email", "url", "choice"]);

/** NetBox orders by model fields; relations sort by the related record's own ordering. Computed fields cannot be sorted. */
function sortKey(meta: Meta | undefined, path: string): string | undefined {
  const first = path.split(".")[0]!;
  const f = meta?.byName[first];
  if (!f) return undefined;
  if (/_count$/.test(first) || first === "created" || first === "last_updated") return first;
  if (f.read_only) return undefined;
  if (SORTABLE_TYPES.has(f.type)) return first;
  return f.type === "object" && f.related ? first : undefined;
}

const CHOICE_PRIORITY = ["status", "role", "type", "kind", "protocol", "mode", "action", "term_side"];

/** Up to two choice filters (status first) and two related-object filters taken from the list columns. */
function pickFilters(meta: Meta | undefined, entry: RegistryEntry, registry: Registry, skip: Set<string>) {
  if (!meta) return { choices: [] as MetaField[], relations: [] as MetaField[] };
  const columnFields = [...new Set(entry.columns.map((c) => c.split(".")[0]!))];
  const isChoiceFilter = (f: MetaField) => f.type === "choice" && !f.many && !f.read_only && (f.choices?.length ?? 0) >= 2 && !skip.has(f.name);
  const rank = (f: MetaField) => {
    const p = CHOICE_PRIORITY.indexOf(f.name);
    return p >= 0 ? p : columnFields.includes(f.name) ? 50 : 999;
  };
  const choices = meta.fields.filter(isChoiceFilter).filter((f) => rank(f) < 999).sort((a, b) => rank(a) - rank(b)).slice(0, 2);
  const relations = columnFields
    .map((n) => meta.byName[n])
    .filter((f): f is MetaField => !!f && f.type === "object" && !!f.related && f.related !== "ipam/ip-addresses" && !!registry.byEndpoint[f.related] && !skip.has(f.name))
    .slice(0, 2);
  return { choices, relations };
}

type Props = {
  /** "dcim/devices" */
  endpoint: string;
  /** List filters that are always applied, such as `{device_id: 4}` on a device's Interfaces tab. */
  fixedQuery?: Query;
  /** Fields whose columns and filters are left out because the surrounding page already implies them. */
  hideFields?: string[];
  /** Form values for records created from this table. */
  defaults?: Values;
  /** Related-tab mode: compact rows, smaller pages. */
  embedded?: boolean;
  /** Let the page own the "Add" button: pass the open state of the create form. */
  creating?: boolean;
  onCreatingChange?: (open: boolean) => void;
  /** Replaces the default empty state. */
  empty?: ReactNode;
  /** Do not request anything (the list needs a parent that is not known yet). */
  disabled?: boolean;
};

export function ObjectTable({ endpoint, fixedQuery, hideFields, defaults, embedded, creating, onCreatingChange, empty, disabled }: Props) {
  const scope = useNetBoxScope();
  const { clientId } = scope;
  const canWrite = useCan("netbox.edit");
  const { registry } = useRegistry();
  const entry = registry?.byEndpoint[endpoint];
  const { meta } = useMeta(endpoint);
  const config = useNbConfig();
  const summary = useSummary(clientId);
  const showTenant = !clientId && entry?.scope === "tenant";
  const tenants = useTenants(showTenant);

  const [choiceFilters, setChoiceFilters] = useState<Record<string, string | number>>({});
  const [relationFilters, setRelationFilters] = useState<Record<string, RelationValue>>({});
  const [tenantFilter, setTenantFilter] = useState<RelationValue | null>(null);
  const [ownCreating, setOwnCreating] = useState(false);
  const [editId, setEditId] = useState<number | undefined>(undefined);
  const createOpen = creating ?? ownCreating;
  const setCreateOpen = onCreatingChange ?? setOwnCreating;

  const skip = useMemo(() => new Set([...(hideFields ?? []), "tenant"]), [hideFields]);
  const filters = useMemo(
    () => (entry && registry ? pickFilters(meta, entry, registry, skip) : { choices: [], relations: [] }),
    [meta, entry, registry, skip],
  );

  const query: Query = { ...choiceFilters, ...fixedQuery };
  for (const [field, v] of Object.entries(relationFilters)) query[`${field}_id`] = v.id;
  if (tenantFilter) query.tenant_id = tenantFilter.id;
  const filtered = Object.keys(choiceFilters).length + Object.keys(relationFilters).length + (tenantFilter ? 1 : 0) > 0;

  // Journal entries and the change log belong to one object; in client scope they cannot be listed without naming it.
  const needsObject = !!clientId && entry?.special === "object_scoped" && !fixedQuery;
  const list = useList<NbRecord>(objectsPath(clientId, endpoint), query, { pageSize: embedded ? 25 : 50, enabled: !!entry && !disabled && !needsObject });
  const writable = !!entry && canWrite && writableIn(entry, clientId) && !needsObject;
  const { remove, dialog } = useDeleteObject(entry);

  const ctx: RenderCtx = useMemo(() => ({ registry, to: scope.to, compact: true, units: metaUnits(meta) }), [registry, scope.base, meta]); // eslint-disable-line react-hooks/exhaustive-deps
  const tenantClient = useMemo(() => new Map((tenants.data?.items ?? []).map((t) => [t.id, t])), [tenants.data]);

  const columns = useMemo<Column<NbRecord>[]>(() => {
    if (!entry) return [];
    const paths = entry.columns.filter((p) => !skip.has(p.split(".")[0]!) || p === "tenant");
    const titlePath = paths.find((p) => !p.includes(".")) ?? paths[0];
    const cols: Column<NbRecord>[] = paths.map((path) => ({
      key: path,
      header: columnLabel(meta, path),
      sort: sortKey(meta, path),
      cell: (row) => {
        if (path !== titlePath) return <PathCell row={row} path={path} ctx={ctx} />;
        const { value, leaf } = resolvePath(row, path);
        const plain = typeof value === "string" || typeof value === "number";
        return (
          <Link to={scope.to(pagePath(endpoint, row.id))} className="font-medium whitespace-nowrap text-ink-900 hover:text-brand-700">
            {plain ? <PathCell row={{ [leaf]: value }} path={leaf} ctx={ctx} /> : value === null || value === undefined || value === "" ? objectText(row) : <PathCell row={row} path={path} ctx={ctx} />}
          </Link>
        );
      },
    }));
    if (showTenant) {
      // Right after the title, so the owner stays in view when a wide table scrolls sideways.
      cols.splice(Math.max(0, paths.indexOf(titlePath ?? "")) + 1, 0, {
        key: "tenant",
        header: "Tenant",
        sort: "tenant",
        cell: (row) => {
          if (!row.tenant) return DASH;
          const t = tenantClient.get(row.tenant.id);
          return t?.client_id
            ? <Link to={`/c/${t.client_id}${pagePath(endpoint)}`} className="whitespace-nowrap text-ink-900 underline-offset-2 hover:text-brand-700 hover:underline">{row.tenant.name}</Link>
            : <span className="whitespace-nowrap">{row.tenant.name}</span>;
        },
      });
    }
    cols.push({
      key: "__actions",
      header: "",
      className: "w-10 text-right",
      cell: (row) => {
        const items: MenuItem[] = [];
        if (writable) items.push({ label: "Edit", icon: Pencil, onSelect: () => setEditId(row.id) });
        const web = netboxWebUrl(config.data, endpoint, row.id);
        if (web) items.push({ label: "Open in NetBox", icon: ExternalLink, onSelect: () => window.open(web, "_blank", "noopener") });
        if (writable) items.push("separator", { label: "Delete", icon: Trash2, danger: true, onSelect: () => void remove(row) });
        if (!items.length) return null;
        // The menu renders in a portal, but its clicks still bubble to the row through React; keep them from opening the record.
        return (
          <span data-noclick onClick={(e) => e.stopPropagation()}>
            <Menu trigger={<Button variant="ghost" size="sm" icon={MoreHorizontal} aria-label={`Actions for ${objectText(row)}`} />} items={items} />
          </span>
        );
      },
    });
    return cols;
  }, [entry, meta, skip, ctx, showTenant, tenantClient, writable, config.data, endpoint]); // eslint-disable-line react-hooks/exhaustive-deps

  if (!entry) return null;
  // NetBox was disconnected or the client unlinked while the page was open: show the state, not a raw error.
  const screen = embedded ? null : stateScreen(list.error, clientId, scope.client?.name, lowerLabel(entry.label));
  if (screen) return <>{screen}</>;
  const label = lowerLabel(entry.label);
  const noun = lowerLabel(entry.label_singular);
  const addButton = writable ? <Button variant="primary" size={embedded ? "sm" : "md"} icon={Plus} onClick={() => setCreateOpen(true)}>Add {noun}</Button> : null;

  const setChoice = (name: string, v: string | number | undefined) =>
    setChoiceFilters((cur) => {
      const next = { ...cur };
      if (v === undefined || v === "") delete next[name];
      else next[name] = v;
      return next;
    });

  const toolbar = (
    <>
      {filters.choices.map((f) => {
        const name = fieldLabel(f, f.name);
        const choices = f.choices ?? [];
        return choices.length > 25 ? (
          <ChoiceSelect key={f.name} compact className="w-44" choices={choices} placeholder={`${name}: any`} ariaLabel={`Filter by ${name.toLowerCase()}`} value={choiceFilters[f.name] !== undefined ? [choiceFilters[f.name]!] : []} onChange={(v) => setChoice(f.name, v[0])} />
        ) : (
          <Select key={f.name} className="w-40" aria-label={`Filter by ${name.toLowerCase()}`} value={choiceFilters[f.name] ?? ""} onChange={(e) => setChoice(f.name, e.target.value)}>
            <option value="">{name}: any</option>
            {choices.map((c) => <option key={String(c.value)} value={String(c.value)}>{c.label}</option>)}
          </Select>
        );
      })}
      {filters.relations.map((f) => {
        const name = fieldLabel(f, f.name);
        return (
          <RelationSelect
            key={f.name} compact className="w-44" type={registry!.byEndpoint[f.related!]!} clientId={clientId} placeholder={`${name}: any`} ariaLabel={`Filter by ${name.toLowerCase()}`}
            value={relationFilters[f.name] ?? null}
            onChange={(v) => setRelationFilters((cur) => {
              const next = { ...cur };
              if (v) next[f.name] = v;
              else delete next[f.name];
              return next;
            })}
          />
        );
      })}
      {showTenant && <TenantSelect compact className="w-44" placeholder="Tenant: any" ariaLabel="Filter by tenant" value={tenantFilter} onChange={setTenantFilter} />}
      {filtered && (
        <Button size="sm" variant="ghost" onClick={() => { setChoiceFilters({}); setRelationFilters({}); setTenantFilter(null); }}>Clear filters</Button>
      )}
    </>
  );

  // Why an empty list is empty: a search or filter, a missing parent, or simply nothing recorded yet.
  const parentTypes = (entry.parents ?? []).map((p) => registry!.byKey[p.type]).filter((p): p is RegistryEntry => !!p);
  const noParents = !!clientId && !fixedQuery && (entry.scope === "parent" || entry.scope === "tenant_filter") && parentTypes.length > 0
    && !!summary.data && parentTypes.every((p) => summary.data!.counts[p.key] === 0);
  const Icon = nbIcon(entry.icon);
  let emptyState: ReactNode;
  if (needsObject) {
    emptyState = (
      <EmptyState icon={Icon} title={entry.endpoint === "core/object-changes" ? "The change log is shown on each record" : `${sentenceCase(entry.label)} are shown on each record`}>
        Open a site, device, or any other record of this client and use its {entry.endpoint === "core/object-changes" ? "Change log" : "Journal"} tab.
      </EmptyState>
    );
  } else if (list.q || filtered) {
    emptyState = <EmptyState icon={Icon} title={`No ${label} match`}>Try a different search or clear the filters.</EmptyState>;
  } else if (empty) {
    emptyState = empty;
  } else if (noParents) {
    const first = parentTypes[0]!;
    const names = parentTypes.map((p) => lowerLabel(p.label)).join(" or ");
    emptyState = (
      <EmptyState
        icon={Icon}
        title={`No ${label} yet`}
        action={<Link to={scope.to(pagePath(first.endpoint))}><Button>Go to {lowerLabel(first.label)}</Button></Link>}
      >
        {sentenceCase(entry.label)} belong to {article(lowerLabel(first.label_singular))} {parentTypes.map((p) => lowerLabel(p.label_singular)).join(" or ")}, and this client has no {names} in NetBox yet. Add one first.
      </EmptyState>
    );
  } else {
    emptyState = (
      <EmptyState icon={Icon} title={`No ${label} yet`} action={embedded ? undefined : addButton ?? undefined}>
        {clientId && entry.scope !== "global"
          ? `Nothing is recorded in NetBox for this client${fixedQuery ? " here" : ""}.`
          : "Nothing is recorded in NetBox."}
      </EmptyState>
    );
  }

  return (
    <>
      <DataTable
        columns={columns}
        list={list}
        dense={embedded}
        rowHref={(row) => scope.to(pagePath(endpoint, row.id))}
        searchPlaceholder={`Search ${label}…`}
        hideSearch={needsObject}
        toolbar={needsObject || embedded ? undefined : toolbar}
        actions={creating === undefined ? addButton : undefined}
        empty={emptyState}
      />
      {writable && (
        <>
          <ObjectForm open={createOpen} onClose={() => setCreateOpen(false)} endpoint={endpoint} defaults={defaults} />
          <ObjectForm open={editId !== undefined} onClose={() => setEditId(undefined)} endpoint={endpoint} id={editId} />
        </>
      )}
      {dialog}
    </>
  );
}
