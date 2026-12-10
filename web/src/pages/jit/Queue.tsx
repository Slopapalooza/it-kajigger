// Admin access requests: what waits for a technician, each row with the request in plain words, the device, who asked,
// how long it has waited, and its single worst risk. Above the list only what needs action: banners and nonzero counts.
import { AlertTriangle, KeyRound, OctagonPause, ShieldUser } from "lucide-react";
import { Link } from "react-router";
import { Stat } from "@/components/bits";
import { LookupSelect } from "@/components/form";
import { DataTable, useList, type Column } from "@/components/table";
import { Badge, Checkbox, cx, EmptyState, HelpTip, PageHeader, Select } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { useMode, useScope } from "@/lib/scope";
import { Banner, DeviceWithClient, TabBar } from "@/pages/rmm/parts";
import { useParam } from "@/pages/rmm/lists";
import { jitApi, type RequestRow } from "./api";
import { EmergencyButton } from "./Emergency";
import { JitNav, useSummary } from "./JitNav";
import { Countdown, flagLabel, FLAGS, kindLabel, PlainText, RequestStateBadge, riskFlags, riskText, When } from "./shared";

// Execution states live on attempts and admin sessions: an approved request stays approved, and the end of admin
// access is on the Admin sessions page ("End not confirmed", "Cleanup unfinished").
const TABS: { id: string; label: string; states: string }[] = [
  { id: "open", label: "Waiting", states: "awaiting_approval,awaiting_confirmation,evaluating,captured" },
  { id: "authorized", label: "Approved", states: "approved" },
  { id: "done", label: "Finished", states: "denied,canceled,expired,superseded,revoked" },
  { id: "all", label: "All", states: "" },
];

/**
 * Counts a technician acts on, beyond the requests listed below: admin sessions whose end the device could not
 * confirm, and cleanup left over. Each shows only when it is not zero; with nothing to act on, nothing shows. (The
 * device key change has its own banner; active sessions and pending policy updates need no action here.)
 */
export function SummaryTiles() {
  const scope = useScope();
  const { data } = useSummary();
  const tiles = [
    data?.closure_unverified ? (
      <Stat key="end" label="End not confirmed" value={data.closure_unverified} tone="red" to={scope.to("/jit/leases?tab=incidents")}
        help="The device could not confirm that admin rights were removed when the admin session ended."
        sub="Admin rights may still work on these devices: check them first" />
    ) : null,
    data?.disposal_open ? (
      <Stat key="cleanup" label="Cleanup unfinished" value={data.disposal_open} tone="yellow" to={scope.to("/jit/leases?tab=disposal")}
        help="Admin rights are removed, but the temporary account, its profile, or its files are not deleted yet. Most finish on their own."
        sub="Temporary accounts or profiles still to delete" />
    ) : null,
  ].filter(Boolean);
  if (!tiles.length) return null;
  return <div className="mb-4 grid gap-3 sm:grid-cols-2 xl:grid-cols-4">{tiles}</div>;
}

function KeyChangeBanner() {
  const scope = useScope();
  const { data } = useSummary();
  if (!data?.key_changes) return null;
  return (
    <Banner tone="red" icon={KeyRound}>
      <strong className="font-semibold">{data.key_changes === 1 ? "A device's key changed." : `${data.key_changes} devices' keys changed.`}</strong> That happens after a reinstall, or when a disk image was cloned. No approvals reach {data.key_changes === 1 ? "that device" : "those devices"} until someone with admin access security accepts the new key on the device's Admin access tab.
      {(data.key_change_devices?.length ?? 0) > 0 && (
        <span className="mt-1 flex flex-wrap gap-x-3 gap-y-1">
          {data.key_change_devices!.map((d) => (
            <Link key={d.device_id} className="font-semibold underline underline-offset-2" to={`/c/${d.client_id}/devices/${d.device_id}?tab=admin-access`}>
              {d.device_name}{scope.clientId ? "" : ` (${d.client_name})`}
            </Link>
          ))}
        </span>
      )}
    </Banner>
  );
}

function HaltBanner() {
  const { data } = useSummary();
  if (!data?.global_halt) return null;
  return (
    <Banner tone="red" icon={OctagonPause}>
      <strong className="font-semibold">Emergency stop is on for all clients.</strong> No admin access is approved until someone with admin access security turns it off.
    </Banner>
  );
}

/** The one risk a row shows: the worst flag, in its short label, with how many more there are. */
function TopRisk({ r }: { r: RequestRow }) {
  const risks = riskFlags(r.flags).filter((f, _, all) => !(f === "native_unidentified" && all.includes("unidentified")));
  const top = risks[0];
  if (!top) return null;
  const severe = (FLAGS[top]?.rank ?? 99) <= 3;
  return (
    <span className={cx("inline-flex items-start gap-1 text-[12.5px] font-medium", severe ? "text-red-700" : "text-amber-800")} title={riskText(top)}>
      <AlertTriangle className="mt-0.5 size-3.5 shrink-0" aria-hidden />
      <span>{flagLabel(top)}{risks.length > 1 && <span className="font-normal whitespace-nowrap text-ink-500"> +{risks.length - 1} more</span>}</span>
    </span>
  );
}

export default function Queue() {
  const scope = useScope();
  const { single } = useMode();
  const [tabParam, setTab] = useParam("tab", "open");
  const tab = TABS.find((t) => t.id === tabParam) ?? TABS[0]!;
  const [kind, setKind] = useParam("kind");
  const [evidence, setEvidence] = useParam("evidence");
  const [client, setClient] = useParam("client");
  const clientFilter = scope.clientId ? {} : client ? { client_id: client } : {};
  const list = useList<RequestRow>(jitApi.requestsPath, { ...scope.query, ...clientFilter, state: tab.states, kind, evidence }, { refetchInterval: 10_000, sort: tab.id === "open" ? "created_at" : "-created_at", resetSortOn: tab.id });

  const columns: Column<RequestRow>[] = [
    {
      key: "display_name", header: "Request",
      cell: (r) => (
        <div className="max-w-md min-w-48">
          <div className="font-medium text-ink-900"><PlainText value={r.display_name} empty={<span className="text-ink-500">Unnamed request</span>} /></div>
          <div className="mt-0.5 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[12px] text-ink-500">
            <span>{kindLabel(r.kind)}{r.route === "native_uac" ? " · UAC prompt" : ""}</span>
            {r.state !== "awaiting_approval" && <RequestStateBadge state={r.state} />}
            {r.needs_security && <Badge tone="gray">Needs security review</Badge>}
          </div>
          <div className="mt-0.5"><TopRisk r={r} /></div>
        </div>
      ),
    },
    {
      key: "device_name", header: "Device",
      cell: (r) => (
        <div>
          <DeviceWithClient id={r.device_id} clientId={r.client_id} name={r.device_name} online={r.device_online ?? undefined} clientName={scope.clientId ? null : r.client_name} tab="admin-access" />
          {r.device_online === false && <div className="pl-[18px] text-[12px] text-ink-500">Offline</div>}
        </div>
      ),
    },
    { key: "requester_name", header: "Requested by", cell: (r) => <span title={r.requester_sid}><PlainText value={r.requester_name} /></span> },
    {
      key: "created_at", header: tab.id === "open" ? "Waiting" : "Asked", sort: true,
      cell: (r) => (
        <div className="text-[13px]">
          <When ts={r.created_at} />
          {r.ask_count > 1 && <div className={cx("text-[12px] whitespace-nowrap", r.ask_count > 3 ? "font-medium text-amber-800" : "text-ink-500")}>asked {r.ask_count} times</div>}
          {tab.id === "open" && r.expires_at && <div className="text-[12px] whitespace-nowrap text-ink-500">expires in <Countdown to={r.expires_at} pastLabel="expired" /></div>}
        </div>
      ),
    },
    {
      key: "claimed_by", wide: true,
      header: <span className="inline-flex items-center gap-1">Claimed by<HelpTip>Claiming only tells other technicians you are looking at it; anyone who can approve can still decide.</HelpTip></span>,
      cell: (r) => r.claimed_by ? <span className="whitespace-nowrap">{r.claimed_by}</span> : <span className="text-ink-400">—</span>,
    },
  ];

  return (
    <>
      <PageHeader icon={ShieldUser} title="Admin access requests" subtitle={<ScopeNote />} actions={<EmergencyButton />} />
      <JitNav />
      <HaltBanner />
      <KeyChangeBanner />
      <SummaryTiles />
      <TabBar value={tab.id} onChange={setTab} tabs={TABS.map((t) => ({ id: t.id, label: t.label }))} />
      <DataTable
        columns={columns}
        list={list}
        rowHref={(r) => scope.to(`/jit/requests/${r.id}`)}
        searchPlaceholder="Search requests, devices, users…"
        toolbar={
          <>
            {!scope.clientId && !single && (
              <div className="w-52">
                <LookupSelect lookup={{ path: "/clients" }} value={client ? Number(client) : null} onChange={(v) => setClient(v ? String(v) : "")} placeholder="All clients" />
              </div>
            )}
            <Select className="w-48" aria-label="Kind" value={kind} onChange={(e) => setKind(e.target.value)}>
              <option value="">Any kind</option>
              {(["app", "task", "techmode", "techmode_launch"] as const).map((k) => <option key={k} value={k}>{kindLabel(k)}</option>)}
            </Select>
            <Checkbox checked={evidence === "problem"} onChange={(v) => setEvidence(v ? "problem" : "")} label={<span className="inline-flex items-center gap-1"><AlertTriangle className="size-3.5 text-amber-600" aria-hidden />Only requests with file problems</span>} />
          </>
        }
        empty={
          list.q || kind || evidence ? <EmptyState icon={ShieldUser} title="No requests match" />
            : tab.id === "open" ? <EmptyState icon={ShieldUser} title="No requests are waiting" />
            : <EmptyState icon={ShieldUser} title="No requests here" />
        }
      />
    </>
  );
}
