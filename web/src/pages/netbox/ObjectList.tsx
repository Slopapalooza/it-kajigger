// Page: the list of one NetBox object type, at /netbox/:app/:model (all clients) or /c/:clientId/netbox/:app/:model.
import { ExternalLink, Globe2, Lock, Plus } from "lucide-react";
import { useState, type ReactNode } from "react";
import { Link, useParams } from "react-router";
import { Button, ErrorNote, HelpTip, Loading, PageHeader } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useCan, useNetBoxScope } from "@/lib/scope";
import { nbIcon } from "./icons";
import { ObjectTable } from "./ObjectTable";
import { lowerLabel, netboxWebUrl, pagePath, sentenceCase, useNbConfig, useRegistry, writableIn, type RegistryEntry } from "./registry";
import { NetBoxGate, NotFoundState } from "./states";
import { TYPE_HELP } from "./typeHelp";

/** Shown above tables whose records cannot be changed from the current scope. */
export function ScopeBanner({ icon: Icon, children }: { icon: typeof Lock; children: ReactNode }) {
  return (
    <div className="mb-3 flex items-start gap-2.5 rounded-lg border border-sky-200 bg-sky-50 px-3.5 py-2.5 text-[13px] text-sky-900">
      <Icon className="mt-0.5 size-4 shrink-0 text-sky-600" />
      <div>{children}</div>
    </div>
  );
}

export function UnknownType({ endpoint }: { endpoint: string }) {
  const scope = useNetBoxScope();
  return (
    <NotFoundState title="Unknown NetBox object type" action={<Link to={scope.to("/netbox")}><Button>Browse all NetBox objects</Button></Link>}>
      <span className="font-mono text-[13px]">{endpoint}</span> is not one of the object types IT-Kajigger works with.
    </NotFoundState>
  );
}

function ListBody({ entry }: { entry: RegistryEntry }) {
  const scope = useNetBoxScope();
  const canWrite = useCan("netbox.edit");
  const config = useNbConfig();
  const [creating, setCreating] = useState(false);
  const writable = canWrite && writableIn(entry, scope.clientId) && !(scope.clientId && entry.special === "object_scoped");
  const web = netboxWebUrl(config.data, entry.endpoint);
  const sharedHere = !!scope.clientId && entry.scope === "global";
  const noun = lowerLabel(entry.label_singular);

  return (
    <>
      <PageHeader
        icon={nbIcon(entry.icon)}
        title={TYPE_HELP[entry.endpoint]
          ? <span className="inline-flex items-center gap-2">{sentenceCase(entry.label)}<HelpTip side="bottom" label={`What are ${lowerLabel(entry.label)}?`}>{TYPE_HELP[entry.endpoint]}</HelpTip></span>
          : sentenceCase(entry.label)}
        subtitle={sharedHere ? undefined : <ScopeNote />}
        actions={
          <>
            {web && <a href={web} target="_blank" rel="noreferrer"><Button icon={ExternalLink}>Open in NetBox</Button></a>}
            {writable && <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>Add {noun}</Button>}
          </>
        }
      />
      {sharedHere && (
        <ScopeBanner icon={Globe2}>
          {sentenceCase(entry.label)} are shared by all clients and read-only while a client is selected.{" "}
          {canWrite && !entry.read_only && (
            <Link to={pagePath(entry.endpoint)} className="font-semibold underline-offset-2 hover:underline">Manage {lowerLabel(entry.label)} in the all-clients view</Link>
          )}
        </ScopeBanner>
      )}
      {entry.read_only && (
        <ScopeBanner icon={Lock}>{sentenceCase(entry.label)} are read-only here. Change them in NetBox itself.</ScopeBanner>
      )}
      <ObjectTable endpoint={entry.endpoint} creating={creating} onCreatingChange={setCreating} />
    </>
  );
}

export default function ObjectList() {
  const { app, model } = useParams();
  const scope = useNetBoxScope();
  const { registry, isLoading, error } = useRegistry();
  const endpoint = `${app}/${model}`;
  if (isLoading) return <Loading />;
  if (error || !registry) return <ErrorNote error={error ?? new Error("The NetBox object registry could not be loaded.")} />;
  const entry = registry.byEndpoint[endpoint];
  if (!entry) return <UnknownType endpoint={endpoint} />;
  // The key resets search, filters, and paging when the type or the client changes.
  return (
    <NetBoxGate entry={entry}>
      <ListBody key={`${scope.clientId ?? 0}:${endpoint}`} entry={entry} />
    </NetBoxGate>
  );
}
