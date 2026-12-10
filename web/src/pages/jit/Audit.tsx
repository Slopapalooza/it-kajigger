// Admin access audit: the append-only event chain per device. A broken chain means rows are missing, reordered, or
// were changed; it is tamper-evident, not tamper-proof.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { CheckCircle2, ChevronDown, ChevronRight, CircleHelp, ScrollText, ShieldAlert, ShieldCheck } from "lucide-react";
import { Fragment, useEffect, useState } from "react";
import { Link } from "react-router";
import { Button, Card, EmptyState, ErrorNote, HelpTip, Input, Loading, PageHeader, Select, useDebounced, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { ScopeNote } from "@/layout/AppShell";

import { useInvalidate, useScope } from "@/lib/scope";
import { useParam } from "@/pages/rmm/lists";
import { Banner, DeviceLink } from "@/pages/rmm/parts";
import { jitApi, jitKey, type AuditList } from "./api";
import { JitNav } from "./JitNav";
import { REPORTED_PROCESS_NAME_LABEL, reportedProcessName } from "./eventFacts";
import { eventText, PlainText, sentence, When } from "./shared";

const PAGE = 100;

// The server matches `kind` as a prefix.
const KINDS = [
  { id: "", label: "Every event" }, { id: "request.", label: "Requests" }, { id: "decision.", label: "Decisions" },
  { id: "grant.", label: "Approvals sent to devices" }, { id: "lease.", label: "Admin sessions" }, { id: "task.", label: "Catalog tasks" },
  { id: "techmode.", label: "Technician Mode" }, { id: "qr.", label: "QR sign-in" }, { id: "broker.", label: "Admin Access on devices (and keys)" },
  { id: "broker.key", label: "Device keys only" }, { id: "policy.", label: "Device policy" }, { id: "rule.", label: "Rules" },
  { id: "catalog.", label: "Catalog" }, { id: "blocklist.", label: "Blocklist" }, { id: "guardrails.", label: "Safety limits" },
  { id: "settings.", label: "Settings" }, { id: "exception.", label: "Exceptions" }, { id: "emergency.", label: "Emergency controls" },
  { id: "reputation.", label: "Reputation (VirusTotal)" },
];

function ChainStatus({ ok }: { ok: boolean | null | undefined }) {
  if (ok === null || ok === undefined) return <span className="inline-flex items-center gap-1 text-ink-500"><CircleHelp className="size-3.5" aria-hidden />Not checked</span>;
  return ok
    ? <span className="inline-flex items-center gap-1 text-emerald-700"><CheckCircle2 className="size-3.5" aria-hidden />Chain intact</span>
    : <span className="inline-flex items-center gap-1 font-medium text-red-700"><ShieldAlert className="size-3.5" aria-hidden />Chain broken</span>;
}

const ACTORS: Record<string, string> = { technician: "Technician", broker: "Device", system: "Server", rule: "Rule" };

export default function Audit() {
  const scope = useScope();
  const [kind, setKind] = useParam("kind");
  const [device, setDevice] = useParam("device_id");
  const [requestParam, setRequest] = useParam("request_id");
  const [requestText, setRequestText] = useState(requestParam);
  const dRequest = useDebounced(requestText);
  const [page, setPage] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const requestId = /^\d+$/.test(dRequest.trim()) ? dRequest.trim() : "";
  useEffect(() => {
    if (requestId !== requestParam) setRequest(requestId);
  }, [requestId]); // eslint-disable-line react-hooks/exhaustive-deps
  const query = { ...scope.query, kind, device_id: device, request_id: requestParam, limit: PAGE, offset: page * PAGE };
  const res = useQuery({ queryKey: jitKey("audit", query), queryFn: () => jitApi.auditList(query), placeholderData: keepPreviousData });
  const data: AuditList | undefined = res.data;
  const names = new Map<string, string>();
  for (const r of data?.items ?? []) if (r.device_id) names.set(String(r.device_id), r.device_name ?? `Device ${r.device_id}`);
  const chains = Object.entries(data?.chains ?? {});
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [verifying, setVerifying] = useState(false);
  // Checks every chain on this page from its first row; the result is stored and shown with each device.
  const verifyFull = async () => {
    setVerifying(true);
    try {
      const out = await jitApi.auditList({ ...query, full: 1 });
      const results = Object.values(out.full_verification ?? {}).filter((x): x is { verified_at: string; ok: boolean } => !!x);
      const broken = results.filter((x) => !x.ok).length;
      toast(broken ? `Full history checked: ${broken} chain${broken === 1 ? " is" : "s are"} broken.` : `Full history checked: ${results.length} chain${results.length === 1 ? "" : "s"} intact.`, broken ? "error" : "success");
      invalidate("jit");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setVerifying(false);
    }
  };
  const broken = chains.filter(([, ok]) => !ok);

  return (
    <>
      <PageHeader icon={ScrollText} title="Admin access audit" subtitle={<ScopeNote />} />
      <JitNav />
      {broken.length > 0 && (
        <Banner tone="red" icon={ShieldAlert}>
          <strong className="font-semibold">The event chain is broken for {broken.length} device{broken.length === 1 ? "" : "s"}.</strong> Rows are missing, reordered, or were changed after they were written. Keep a copy of the log and investigate.
          <span className="mt-1 flex flex-wrap gap-x-3">
            {broken.map(([id]) => (
              <button key={id} className="font-semibold underline underline-offset-2" onClick={() => { setDevice(id); setPage(0); }}>
                {id === "0" ? "Server events" : names.get(id) ?? `Device ${id}`}
              </button>
            ))}
          </span>
        </Banner>
      )}
      {chains.length > 0 && (
        <Card title={broken.length ? `Event chain: broken for ${broken.length} of ${chains.length} device${chains.length === 1 ? "" : "s"}` : `Event chain: intact for ${chains.length === 1 ? "the 1 device" : `all ${chains.length} devices`} on this page`}
          className="mb-4" pad={false}
          help={'Each event stores a hash of the one before it, per device, so missing, reordered, or changed events show as a broken chain (tamper-evident, not tamper-proof). The status covers the rows on this page; "Verify full history" checks each listed device from its first event.'}
          actions={<Button size="sm" icon={ShieldCheck} loading={verifying} onClick={verifyFull}>Verify full history</Button>}>
          <details open={broken.length > 0} className="group">
          <summary className="cursor-pointer list-none px-4 py-2 text-[13px] text-brand-700 select-none hover:underline">
            <span className="group-open:hidden">Show each device</span><span className="hidden group-open:inline">Hide the list</span>
          </summary>
          <ul className="grid gap-x-6 px-4 pb-2 sm:grid-cols-2 lg:grid-cols-3">
            {chains.map(([id, ok]) => {
              const full = data?.full_verification?.[id];
              return (
                <li key={id} className="border-b border-ink-100 py-1.5 text-[13px]">
                  <div className="flex items-center justify-between gap-2">
                    {id === "0" ? <span>Server events</span> : <DeviceLink id={Number(id)} clientId={undefined} name={names.get(id) ?? `Device ${id}`} tab="admin-access" />}
                    <ChainStatus ok={ok} />
                  </div>
                  <div className="text-[12px] text-ink-500">
                    {full ? (
                      <>Full history {full.ok ? "intact" : <span className="font-medium text-red-700">broken</span>}, checked <When ts={full.verified_at} /></>
                    ) : "Full history never checked"}
                  </div>
                </li>
              );
            })}
          </ul>
          </details>
        </Card>
      )}
      <div className="overflow-hidden rounded-xl border border-ink-200 bg-white shadow-card">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <Select className="w-52" aria-label="Kind of event" value={kind} onChange={(e) => { setKind(e.target.value); setPage(0); }}>
            {KINDS.map((k) => <option key={k.id} value={k.id}>{k.label}</option>)}
          </Select>
          <Input className="w-40" inputMode="numeric" placeholder="Request number" aria-label="Request number" value={requestText} onChange={(e) => { setRequestText(e.target.value); setPage(0); }} />
          {device && <Button size="sm" variant="ghost" onClick={() => { setDevice(""); setPage(0); }}>Show every device</Button>}
        </div>
        {res.isLoading ? <Loading /> : res.error ? <div className="p-4"><ErrorNote error={res.error} /></div> : !data?.items.length ? (
          <EmptyState icon={ScrollText} title="No events" />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left text-[13px]">
              <thead className="border-b border-ink-100 bg-ink-50/60 text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                <tr><th className="w-6" /><th className="px-3 py-2">When</th><th className="px-3 py-2">Device</th><th className="px-3 py-2">Event</th><th className="px-3 py-2">By</th></tr>
              </thead>
              <tbody>
                {data.items.map((e) => {
                  const b = e.body;
                  const expanded = open === e.id;
                  return (
                    <Fragment key={e.id}>
                      <tr className="border-b border-ink-100 align-top last:border-0">
                        <td className="py-2 pl-2">
                          <button aria-label={expanded ? "Hide details" : "Show details"} aria-expanded={expanded} className="rounded p-0.5 text-ink-400 hover:bg-ink-100 hover:text-ink-700" onClick={() => setOpen(expanded ? null : e.id)}>
                            {expanded ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
                          </button>
                        </td>
                        <td className="px-3 py-2"><When ts={e.created_at} /></td>
                        <td className="px-3 py-2">{e.device_id ? <DeviceLink id={e.device_id} clientId={e.client_id} name={e.device_name ?? null} tab="admin-access" /> : <span className="text-ink-500">Server</span>}</td>
                        <td className="px-3 py-2">
                          <PlainText value={eventText(e.kind, b)} />
                          {e.request_id && <Link className="ml-1.5 text-[12px] text-brand-700 hover:underline" to={scope.to(`/jit/requests/${e.request_id}`)}>request #{e.request_id}</Link>}
                          {/* An intact chain needs no mark on every row; a broken one does. */}
                          {e.chain_ok === false && <span className="ml-2 inline-flex"><ChainStatus ok={false} /></span>}
                        </td>
                        <td className="px-3 py-2 whitespace-nowrap text-ink-700">
                          {b?.actor_name ? <PlainText value={b.actor_name} /> : <span className="text-ink-500">{ACTORS[b?.actor_type ?? ""] ?? sentence(b?.actor_type ?? "")}</span>}
                        </td>
                      </tr>
                      {expanded && (
                        <tr className="border-b border-ink-100 bg-ink-50/50">
                          <td />
                          <td colSpan={4} className="px-3 py-2">
                            <p className="mb-1 flex flex-wrap items-center gap-x-3 text-[12.5px] text-ink-600">
                              <span className="inline-flex items-center gap-1">Event {e.seq} in this device's chain<HelpTip>The event's number in its device's chain.</HelpTip></span>
                              <ChainStatus ok={e.chain_ok} />
                            </p>
                            {/* The raw record below keeps the field's name; this line says what it is (contract item 92). */}
                            {reportedProcessName(b?.data) && (
                              <p className="mb-1 text-[12.5px] text-ink-700">
                                {REPORTED_PROCESS_NAME_LABEL}: <PlainText value={reportedProcessName(b?.data)!} mono />
                              </p>
                            )}
                            <pre className="max-h-72 overflow-auto rounded bg-white px-2 py-1.5 font-mono text-[11.5px] whitespace-pre-wrap text-ink-800">{JSON.stringify(b, null, 2)}</pre>
                            {e.hash && <p className="mt-1 font-mono text-[11px] break-all text-ink-500">hash {e.hash}{e.prev_hash ? ` · previous ${e.prev_hash}` : ""}</p>}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {(data?.total ?? 0) > PAGE && (
          <div className="flex items-center justify-between border-t border-ink-100 px-3 py-2 text-[13px] text-ink-500">
            <span>Page {page + 1} of {Math.ceil(data!.total / PAGE)}</span>
            <span className="flex gap-1">
              <Button size="sm" variant="ghost" disabled={page === 0} onClick={() => setPage(page - 1)}>Previous</Button>
              <Button size="sm" variant="ghost" disabled={(page + 1) * PAGE >= data!.total} onClick={() => setPage(page + 1)}>Next</Button>
            </span>
          </div>
        )}
      </div>
    </>
  );
}
