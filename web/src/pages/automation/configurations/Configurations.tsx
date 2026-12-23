// Configurations: named bundles of Windows settings defined once (Wi-Fi networks, browsers, Taskbar and Start)
// that policies and single devices apply. Failing configurations come first, so what needs a technician is at the top.
import { useQuery } from "@tanstack/react-query";
import { AlertOctagon, LibraryBig, Plus, Settings2 } from "lucide-react";
import { Link, useNavigate } from "react-router";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Button, EmptyState, PageHeader, Select, Tooltip } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { api, type List } from "@/lib/api";
import { fmtDateTime, plural, timeAgo } from "@/lib/format";
import { bundleSummary, CONFIG_GROUPS, CONFIG_TYPE_ORDER, CONFIG_TYPES, pilotWho, useCanEditConfigurations, type Configuration } from "@/lib/configurations";
import { useIsAdmin, useMode, useScope } from "@/lib/scope";
import { useState } from "react";
import { DeviceCountsLine, TypeChips } from "./parts";

function ProblemStrip() {
  const scope = useScope();
  const { data } = useQuery({
    queryKey: ["list", "/rmm/configurations", "failing", scope.query],
    queryFn: () => api.get<List<Configuration>>("/rmm/configurations", { ...scope.query, state: "failed", limit: 200 }),
    refetchInterval: 60_000,
  });
  const failing = (data?.items ?? []).filter((c) => (c.devices?.failed ?? 0) > 0);
  if (!failing.length) return null;
  const devices = failing.reduce((n, c) => n + (c.devices?.failed ?? 0), 0);
  return (
    <div className="mb-4 flex flex-wrap items-center gap-x-3 gap-y-1 rounded-xl border border-red-200 bg-red-50 px-4 py-3 text-[13.5px] text-red-900">
      <AlertOctagon className="size-4 shrink-0 text-red-600" aria-hidden />
      <span className="font-medium">{plural(failing.length, "configuration")} {failing.length === 1 ? "is" : "are"} failing on {plural(devices, "device")}.</span>
      <span className="flex flex-wrap gap-x-2">
        {failing.slice(0, 4).map((c) => (
          <Link key={c.id} to={scope.to(`/configurations/${c.id}?tab=devices&state=failed`)} className="font-medium text-red-800 underline-offset-2 hover:underline">{c.name}</Link>
        ))}
        {failing.length > 4 && <span>and {failing.length - 4} more</span>}
      </span>
    </div>
  );
}

export default function Configurations() {
  const scope = useScope();
  const navigate = useNavigate();
  const { single } = useMode();
  const canEdit = useCanEditConfigurations();
  const isAdmin = useIsAdmin();
  const [type, setType] = useState("");
  // Failing ones first by default, then by name.
  const list = useList<Configuration>("/rmm/configurations", { ...scope.query, type: type || undefined }, { sort: "-failed" });

  const columns: Column<Configuration>[] = [
    {
      key: "name", header: "Name", sort: true,
      cell: (c) => (
        <div className="min-w-0 max-w-md">
          <Link to={scope.to(`/configurations/${c.id}`)} className="font-medium text-ink-900 hover:text-brand-700">{c.name}</Link>
          {c.mode === "report" && <Tooltip content="Devices change nothing; they say what differs"><span className="ml-2"><Badge tone="yellow">Report only</Badge></span></Tooltip>}
          {c.rollout && <Tooltip content={`Revision ${c.revision} is on ${pilotWho(c.rollout) || "a few devices"} first`}><span className="ml-2"><Badge tone="blue">Pilot</Badge></span></Tooltip>}
          <p className="line-clamp-1 text-[12.5px] text-ink-500">{bundleSummary(c.parts)}</p>
        </div>
      ),
    },
    { key: "types", header: "Sets", className: "max-md:hidden", cell: (c) => <TypeChips parts={c.parts} /> },
    ...(!single ? [{
      key: "clients", header: "Available to", className: "max-lg:hidden",
      cell: (c: Configuration) => (c.all_clients ? <span className="text-ink-600">All clients</span> : (
        <Tooltip content={c.clients.map((x) => x.name).join(", ") || "No clients"}>
          <span className="line-clamp-2 max-w-56 text-ink-800">{c.clients.length > 2 ? `${c.clients.slice(0, 2).map((x) => x.name).join(", ")} and ${c.clients.length - 2} more` : c.clients.map((x) => x.name).join(", ")}</span>
        </Tooltip>
      )),
    } satisfies Column<Configuration>] : []),
    {
      key: "used_by", header: "Policies", className: "text-right tabular-nums max-xl:hidden",
      help: "Policies that list it. Device overrides are not counted.",
      cell: (c) => (c.used_by_count ? c.used_by_count : <span className="text-ink-300">0</span>),
    },
    { key: "devices", header: "Devices", sort: "failed", cell: (c) => <DeviceCountsLine d={c.devices} report={c.mode === "report"} /> },
    {
      key: "updated_at", header: "Updated", sort: true, className: "whitespace-nowrap max-2xl:hidden",
      cell: (c) => (
        <Tooltip content={fmtDateTime(c.updated_at)}>
          <span className="text-ink-600">{timeAgo(c.updated_at)}{c.updated_by_name && <span className="text-ink-400"> by {c.updated_by_name}</span>}</span>
        </Tooltip>
      ),
    },
  ];

  const newButton = canEdit && <Button variant="primary" icon={Plus} onClick={() => navigate(scope.to("/configurations/new"))}>New configuration</Button>;
  return (
    <>
      <PageHeader
        icon={Settings2}
        title="Configurations"
        subtitle={<><ScopeNote />{!scope.clientId && <span>Named bundles of Windows settings. Policies and single devices apply them.</span>}</>}
        actions={<>
          {isAdmin && <Button icon={LibraryBig} onClick={() => navigate(scope.to("/admin/policy-templates"))}>Policy templates</Button>}
          {newButton}
        </>}
      />
      <ProblemStrip />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(c) => scope.to(`/configurations/${c.id}`)}
        searchPlaceholder="Search configurations…"
        toolbar={
          <Select aria-label="Sets" className="w-56" value={type} onChange={(e) => setType(e.target.value)}>
            <option value="">Sets anything</option>
            {CONFIG_GROUPS.map((g) => (
              <optgroup key={g} label={g}>
                {CONFIG_TYPE_ORDER.filter((t) => CONFIG_TYPES[t].group === g).map((t) => <option key={t} value={t}>{CONFIG_TYPES[t].section}</option>)}
              </optgroup>
            ))}
          </Select>
        }
        empty={
          <EmptyState icon={Settings2} title={list.q || type ? "No configurations match" : "No configurations yet"} action={!list.q && !type ? newButton || undefined : undefined}>
            {list.q || type
              ? "Try a different search or type."
              : "Bundle Wi-Fi networks, browser settings, and the taskbar layout once, then add the bundle to a policy. Devices apply it, keep it applied, and undo it when it is removed."}
          </EmptyState>
        }
      />
    </>
  );
}
