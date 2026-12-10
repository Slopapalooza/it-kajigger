// Page: one NetBox record, at /netbox/:app/:model/:nbid in either scope. Attributes come from the record itself,
// labels from the field metadata, and the related-record tabs from the small map in related.ts.
import * as RTabs from "@radix-ui/react-tabs";
import { ChevronLeft, ExternalLink, Pencil, Trash2 } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { Link, useNavigate, useParams, useSearchParams } from "react-router";
import { Markdown } from "@/components/markdown";
import { Button, Card, DL, ErrorNote, Loading, MetaList, PageHeader } from "@/components/ui";
import { ApiError } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useCan, useNetBoxScope } from "@/lib/scope";
import { ChoiceBadge, isChoice, isEmpty, NbValue, type RenderCtx } from "./cells";
import { AvailableIps, ChangeLog, Journal, RackElevation } from "./DetailPanels";
import { nbIcon } from "./icons";
import { ObjectForm } from "./ObjectForm";
import { UnknownType } from "./ObjectList";
import { ObjectTable } from "./ObjectTable";
import {
  displayLabel, humanize, lowerLabel, metaUnits, netboxWebUrl, pagePath, sentenceCase, useMeta, useNbConfig, useRecord, useRegistry, useTenants, writableIn,
  type Meta, type NbRecord, type Registry, type RegistryEntry,
} from "./registry";
import { RELATED } from "./related";
import { NetBoxGate, NotFoundState, stateScreen } from "./states";
import { useDeleteObject } from "./useDelete";

/** Fields rendered elsewhere on the page, or that only make sense to NetBox itself. */
const SKIP = new Set(["id", "url", "display_url", "display", "custom_fields", "tags", "comments", "created", "last_updated"]);
/** Where the record sits. These get their own card so the context reads at a glance. */
const PLACEMENT = ["tenant", "region", "site", "location", "rack", "position", "face", "cluster", "device", "virtual_machine", "parent_device", "scope"];

const isJsonBlob = (v: unknown) => !!v && typeof v === "object" && !Array.isArray(v) && !isChoice(v) && !("id" in v) && !("display" in v) && !("url" in v);

type Parts = {
  attributes: [string, unknown][];
  placement: [string, unknown][];
  counts: [string, number][];
  blobs: [string, unknown][];
  custom: [string, unknown][];
};

/** Sorts a record's fields into the cards of the overview. Works on any record shape. */
function splitRecord(record: NbRecord, meta: Meta | undefined): Parts {
  const order = meta?.fields.length ? [...new Set([...meta.fields.map((f) => f.name), ...Object.keys(record)])] : Object.keys(record);
  const parts: Parts = { attributes: [], placement: [], counts: [], blobs: [], custom: [] };
  for (const key of order) {
    if (!(key in record) || SKIP.has(key) || key.startsWith("_")) continue;
    const value = record[key];
    if (isEmpty(value)) continue;
    // The two halves of a generic relation are noise next to the resolved object.
    const stem = key.replace(/_(type|id)$/, "");
    const isPairHalf = stem !== key && typeof record[`${stem}_type`] === "string" && /^[a-z_]+\.[a-z_]+$/.test(record[`${stem}_type`]);
    if (isPairHalf && (!isEmpty(record[stem]) || (/_object$/.test(stem) && !isEmpty(record[stem.replace(/_object$/, "")])))) continue;
    if (key === "primary_ip" && (record.primary_ip4 || record.primary_ip6)) continue;
    if (/_count$/.test(key) && typeof value === "number") {
      if (value > 0) parts.counts.push([key, value]);
    } else if (PLACEMENT.includes(key)) {
      parts.placement.push([key, value]);
    } else if (isJsonBlob(value)) {
      if (Object.keys(value as object).length) parts.blobs.push([key, value]);
    } else {
      parts.attributes.push([key, value]);
    }
  }
  parts.placement.sort((a, b) => PLACEMENT.indexOf(a[0]) - PLACEMENT.indexOf(b[0]));
  for (const [key, value] of Object.entries((record.custom_fields ?? {}) as Record<string, unknown>)) {
    if (!isEmpty(value)) parts.custom.push([key, value]);
  }
  return parts;
}

function Overview({ record, entry, meta, ctx, registry }: { record: NbRecord; entry: RegistryEntry; meta: Meta | undefined; ctx: RenderCtx; registry: Registry }) {
  const scope = useNetBoxScope();
  const parts = useMemo(() => splitRecord(record, meta), [record, meta]);
  const label = (key: string) => displayLabel(meta?.byName[key], key);
  const rows = (items: [string, unknown][]): [ReactNode, ReactNode][] => items.map(([k, v]) => [label(k), <NbValue key={k} value={v} name={k} ctx={ctx} />]);
  const tags = Array.isArray(record.tags) ? (record.tags as Record<string, any>[]) : [];
  const tenantClient = useTenants(!scope.clientId && !!record.tenant);
  const owner = record.tenant ? tenantClient.data?.items.find((t) => t.id === record.tenant.id) : undefined;

  return (
    <div className="grid gap-4 xl:grid-cols-3">
      <div className="min-w-0 space-y-4 xl:col-span-2">
        <Card title={`${sentenceCase(entry.label_singular)} details`}>
          {parts.attributes.length ? <DL cols={2} items={rows(parts.attributes)} /> : <p className="text-[13px] text-ink-500">NetBox holds no further details for this record.</p>}
        </Card>
        {typeof record.comments === "string" && record.comments.trim() && (
          <Card title="Comments"><Markdown>{record.comments}</Markdown></Card>
        )}
        {parts.blobs.map(([key, value]) => (
          <Card key={key} title={label(key)}>
            <pre className="max-h-80 overflow-auto rounded-md bg-ink-50 p-3 font-mono text-[12px] leading-relaxed text-ink-800">{JSON.stringify(value, null, 2)}</pre>
          </Card>
        ))}
      </div>
      <div className="min-w-0 space-y-4">
        {entry.key === "ipam.prefixes" && scope.clientId && <AvailableIps record={record} />}
        {parts.placement.length > 0 && (
          <Card title="Placement">
            <DL items={parts.placement.map(([k, v]) => [
              label(k),
              k === "tenant" && owner?.client_id
                ? <Link key={k} to={`/c/${owner.client_id}/netbox`} className="text-ink-900 underline-offset-2 hover:text-brand-700 hover:underline">{(v as any).name}</Link>
                : <NbValue key={k} value={v} name={k} ctx={ctx} />,
            ])} />
          </Card>
        )}
        {parts.counts.length > 0 && (
          <Card title="Related records">
            <div className="grid grid-cols-2 gap-x-6 gap-y-1.5 text-[13px]">
              {parts.counts.map(([k, n]) => (
                <div key={k} className="flex items-baseline justify-between gap-3">
                  <span className="truncate text-ink-600">{humanize(k)}</span>
                  <span className="font-semibold text-ink-900 tabular-nums">{n.toLocaleString()}</span>
                </div>
              ))}
            </div>
          </Card>
        )}
        {parts.custom.length > 0 && (
          <Card title="Custom fields"><DL items={parts.custom.map(([k, v]) => [humanize(k), <NbValue key={k} value={v} name={k} ctx={ctx} />])} /></Card>
        )}
        {tags.length > 0 && (
          <Card title="Tags"><NbValue value={tags} name="tags" ctx={{ ...ctx, registry }} /></Card>
        )}
        <Card title="Record">
          <DL items={[
            ["NetBox ID", <span key="id" className="font-mono text-[12.5px]">{record.id}</span>],
            ["Type", sentenceCase(entry.label_singular)],
            ...(record.created ? [["Created", <span key="c" title={timeAgo(record.created)}>{fmtDateTime(record.created)}</span>] as [ReactNode, ReactNode]] : []),
            ...(record.last_updated ? [["Last updated", <span key="u" title={fmtDateTime(record.last_updated)}>{timeAgo(record.last_updated)}</span>] as [ReactNode, ReactNode]] : []),
          ]} />
        </Card>
      </div>
    </div>
  );
}

function DetailBody({ entry, registry, id }: { entry: RegistryEntry; registry: Registry; id: number }) {
  const scope = useNetBoxScope();
  const { clientId } = scope;
  const navigate = useNavigate();
  const canWrite = useCan("netbox.edit");
  const config = useNbConfig();
  const { meta } = useMeta(entry.endpoint);
  const record = useRecord(clientId, entry.endpoint, id);
  const [params, setParams] = useSearchParams();
  const [editing, setEditing] = useState(false);
  const listPath = scope.to(pagePath(entry.endpoint));
  const { remove, dialog } = useDeleteObject(entry, () => navigate(listPath));
  const ctx: RenderCtx = useMemo(() => ({ registry, to: scope.to, units: metaUnits(meta) }), [registry, scope.base, meta]); // eslint-disable-line react-hooks/exhaustive-deps
  const tenants = useTenants(!clientId && entry.key === "dcim.racks");

  const back = (
    <Link to={listPath} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800">
      <ChevronLeft className="size-4" /> {sentenceCase(entry.label)}
    </Link>
  );

  if (record.isLoading) return <>{back}<Loading /></>;
  if (record.error || !record.data) {
    if (record.error instanceof ApiError && record.error.status === 404) {
      return (
        <>
          {back}
          <NotFoundState
            title={`${sentenceCase(entry.label_singular)} not found`}
            action={
              <div className="flex justify-center gap-2">
                <Link to={listPath}><Button variant="primary">Back to {lowerLabel(entry.label)}</Button></Link>
                {clientId && <Link to={pagePath(entry.endpoint, id)}><Button>Look in all clients</Button></Link>}
              </div>
            }
          >
            {clientId
              ? `NetBox has no ${lowerLabel(entry.label_singular)} with ID ${id} that belongs to ${scope.client?.name ?? "this client"}. It may have been deleted, or it may belong to another tenant.`
              : `NetBox has no ${lowerLabel(entry.label_singular)} with ID ${id}. It may have been deleted.`}
          </NotFoundState>
        </>
      );
    }
    return <>{back}{stateScreen(record.error, clientId, scope.client?.name, lowerLabel(entry.label)) ?? <ErrorNote error={record.error ?? new Error("The record could not be loaded.")} />}</>;
  }

  const rec = record.data;
  const writable = canWrite && writableIn(entry, clientId);
  const web = netboxWebUrl(config.data, entry.endpoint, rec.id);
  const related = RELATED[entry.key] ?? [];
  // The journal and the change log are tied to one object; in client scope the object has to belong to the tenant.
  const hasHistory = entry.scope !== "special" && !(clientId && entry.scope === "global");
  const tabs = [
    { id: "overview", label: "Overview" },
    ...(entry.key === "dcim.racks" ? [{ id: "elevation", label: "Elevation" }] : []),
    ...related.map((t) => ({ id: t.id, label: t.label })),
    ...(hasHistory ? [{ id: "journal", label: "Journal" }, { id: "changes", label: "Change log" }] : []),
  ];
  const tab = tabs.some((t) => t.id === params.get("tab")) ? params.get("tab")! : "overview";
  const setTab = (t: string) => setParams(t === "overview" ? {} : { tab: t }, { replace: true });
  const rackOwner = rec.tenant ? tenants.data?.items.find((t) => t.id === rec.tenant.id)?.client_id ?? undefined : undefined;

  return (
    <>
      {back}
      <PageHeader
        icon={nbIcon(entry.icon)}
        title={String(rec.display ?? rec.name ?? `#${rec.id}`)}
        subtitle={
          <MetaList>
            {sentenceCase(entry.label_singular)}
            {isChoice(rec.status) && <ChoiceBadge choice={rec.status} />}
            {typeof rec.description === "string" && rec.description && <span className="max-w-xl truncate">{rec.description}</span>}
            {!clientId && rec.tenant?.name && <>Tenant {rec.tenant.name}</>}
          </MetaList>
        }
        actions={
          <>
            {web && <a href={web} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open in NetBox</Button></a>}
            {writable && <Button icon={Pencil} onClick={() => setEditing(true)}>Edit</Button>}
            {writable && <Button icon={Trash2} onClick={() => void remove(rec)} aria-label="Delete">Delete</Button>}
          </>
        }
      />
      <RTabs.Root value={tab} onValueChange={setTab}>
        {/* Same look as the shared Tabs, without the stray vertical scrollbar its list gets. */}
        <RTabs.List className="mb-4 flex gap-1 overflow-x-auto overflow-y-hidden border-b border-ink-200">
          {tabs.map((t) => (
            <RTabs.Trigger
              key={t.id}
              value={t.id}
              className="flex items-center gap-1.5 border-b-2 border-transparent px-3 py-2 text-sm font-medium whitespace-nowrap text-ink-500 transition-colors hover:text-ink-800 data-[state=active]:border-brand-600 data-[state=active]:text-brand-700"
            >
              {t.label}
            </RTabs.Trigger>
          ))}
        </RTabs.List>
        <RTabs.Content value="overview" className="focus:outline-none">
          <Overview record={rec} entry={entry} meta={meta} ctx={ctx} registry={registry} />
        </RTabs.Content>
        {entry.key === "dcim.racks" && (
          <RTabs.Content value="elevation" className="focus:outline-none">
            <RackElevation record={rec} ownerClientId={rackOwner} />
          </RTabs.Content>
        )}
        {related.map((t) => (
          <RTabs.Content key={t.id} value={t.id} className="focus:outline-none">
            {tab === t.id && <ObjectTable embedded endpoint={t.endpoint} fixedQuery={t.query(rec)} hideFields={t.hide} defaults={t.defaults?.(rec)} />}
          </RTabs.Content>
        ))}
        {hasHistory && (
          <>
            <RTabs.Content value="journal" className="focus:outline-none">{tab === "journal" && <Journal entry={entry} record={rec} />}</RTabs.Content>
            <RTabs.Content value="changes" className="focus:outline-none">{tab === "changes" && <ChangeLog entry={entry} record={rec} />}</RTabs.Content>
          </>
        )}
      </RTabs.Root>
      {writable && <ObjectForm open={editing} onClose={() => setEditing(false)} endpoint={entry.endpoint} id={rec.id} />}
      {dialog}
    </>
  );
}

export default function ObjectDetail() {
  const { app, model, nbid } = useParams();
  const scope = useNetBoxScope();
  const { registry, isLoading, error } = useRegistry();
  const endpoint = `${app}/${model}`;
  if (isLoading) return <Loading />;
  if (error || !registry) return <ErrorNote error={error ?? new Error("The NetBox object registry could not be loaded.")} />;
  const entry = registry.byEndpoint[endpoint];
  const id = Number(nbid);
  if (!entry || !Number.isInteger(id) || id <= 0) return <UnknownType endpoint={`${endpoint}/${nbid ?? ""}`} />;
  return (
    <NetBoxGate entry={entry}>
      <DetailBody key={`${scope.clientId ?? 0}:${endpoint}:${id}`} entry={entry} registry={registry} id={id} />
    </NetBoxGate>
  );
}
