// Device support (capabilities, D26): which methods (routes) each device reports as supported, and why not where it
// does not. The fleet page lists devices by method state, filtered by method, state, and reason, with the rules that do
// nothing on some devices. The device tab shows one device's report: methods, where users ask, and the facts behind.
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, Gauge } from "lucide-react";
import { Link } from "react-router";
import { Badge, Card, EmptyState, ErrorNote, Loading, PageHeader, Select, Tooltip } from "@/components/ui";
import { ScopeNote } from "@/layout/AppShell";
import { ApiError } from "@/lib/api";
import { useScope } from "@/lib/scope";
import { useParam } from "@/pages/rmm/lists";
import { DeviceLink } from "@/pages/rmm/parts";
import { jitApi, jitKey, type CapabilityRow, type DeviceJit } from "./api";
import { ROUTES, type Capabilities as Caps, type Route } from "./contract";
import { JitNav } from "./JitNav";
import { automaticReason, NATIVE_AUTOMATIC, notAcceptanceTested, NotAcceptanceTestedBadge, ROUTE_LABELS, ROUTE_REASONS, ROUTE_STATES, routeLabel, routeReason, RouteStateBadge, surfaceLabel } from "./native";
import { MODULE_UPDATE_EFFECT, MODULE_UPDATE_TEXT, PlainText, sentence, When } from "./shared";

function RouteCell({ row, route }: { row: CapabilityRow; route: Route }) {
  const r = row.routes[route];
  if (!r) return <span className="text-[12.5px] text-ink-400">Not reported</span>;
  return (
    <span className="inline-flex flex-col items-start gap-0.5">
      <RouteStateBadge state={r.state} />
      {notAcceptanceTested(route, r) && <NotAcceptanceTestedBadge />}
      {r.state !== "certified" && r.reason && <span className="text-[12px] text-ink-600">{routeReason(r.reason)}</span>}
      {r.state === "certified" && route === "native_uac" && <span className="text-[12px] text-ink-600">Technician approval only</span>}
      {r.state === "certified" && r.automatic && typeof r.automatic === "object" && route !== "technician_login" && route !== "native_uac" && (
        r.automatic.available
          ? <span className="text-[12px] text-ink-600">Automatic rules can approve</span>
          : <span className="text-[12px] text-ink-600">Technician approval only{r.automatic.reason ? `: ${automaticReason(r.automatic.reason).toLowerCase()}` : ""}</span>
      )}
    </span>
  );
}

export default function CapabilitiesPage() {
  const scope = useScope();
  // "all" is its own value: useParam drops an empty value and would fall back to the default route.
  const [routeParam, setRoute] = useParam("route", "native_uac");
  const route = routeParam === "all" ? "" : (ROUTES as readonly string[]).includes(routeParam) ? routeParam : "native_uac";
  const [state, setState] = useParam("state", "");
  const [reason, setReason] = useParam("reason", "");
  const query = { ...scope.query, route: route || undefined, state: state || undefined, reason: reason || undefined, limit: 500 };
  const q = useQuery({ queryKey: jitKey("capabilities", query), queryFn: () => jitApi.capabilities(query), retry: (n, e) => !(e instanceof ApiError && e.status === 501) && n < 2 });
  const notYet = q.error instanceof ApiError && q.error.status === 501;
  const shownRoutes = route ? [route as Route] : [...ROUTES];
  const items = q.data?.items ?? [];
  const inactive = q.data?.inactive_rules ?? [];
  return (
    <>
      <PageHeader icon={Gauge} title="Admin access device support" subtitle={<><ScopeNote /><span>The server sends no work to a device for a method it does not support.</span></>} />
      <JitNav />
      {/* Automatic rules never apply to the native route (rerun ruling of 2026-12-08), whatever a device reports. */}
      {(route === "native_uac" || !route) && (
        <p className="mb-3 flex items-start gap-1.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-[13px] text-amber-950">
          <AlertTriangle className="mt-0.5 size-4 shrink-0" aria-hidden />
          <span><strong className="font-semibold">UAC prompts: a technician approves each one.</strong> {NATIVE_AUTOMATIC.reason}</span>
        </p>
      )}
      {q.isLoading ? <Loading /> : notYet ? (
        <EmptyState icon={Gauge} title="Not available yet">The server does not report device support yet. Each device's Admin access tab shows what Admin Access on it reported.</EmptyState>
      ) : q.error ? <ErrorNote error={q.error} /> : (
        <div className="space-y-4">
          {inactive.length > 0 && (
            <Card title="Rules that do not apply everywhere" pad={false} help="Published rules for a method that some devices in scope do not support. On those devices the rule does nothing.">
              <ul className="divide-y divide-ink-100">
                {inactive.map((r) => (
                  <li key={`${r.rule_id}-${r.route}`} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-4 py-2.5 text-[13px]">
                    <Link className="font-medium text-brand-700 hover:underline" to={scope.to(`/jit/rules/${r.rule_id}`)}><PlainText value={r.name} /></Link>
                    <Badge>{routeLabel(r.route)}</Badge>
                    <span className="text-ink-600">does nothing on {r.devices} device{r.devices === 1 ? "" : "s"}</span>
                    {r.reasons.length > 0 && <span className="text-ink-500">{r.reasons.map(routeReason).join("; ")}</span>}
                  </li>
                ))}
              </ul>
            </Card>
          )}
          <Card pad={false}>
            <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
              <Select aria-label="Method" className="w-64 max-w-full" value={route || "all"} onChange={(e) => setRoute(e.target.value)}>
                <option value="all">Every method</option>
                {ROUTES.map((r) => <option key={r} value={r}>{routeLabel(r)}</option>)}
              </Select>
              <Select aria-label="State" className="w-48" value={state} onChange={(e) => setState(e.target.value)}>
                <option value="">Any state</option>
                {Object.entries(ROUTE_STATES).map(([k, v]) => <option key={k} value={k}>{v.label}</option>)}
              </Select>
              <Select aria-label="Reason" className="w-80 max-w-full" value={reason} onChange={(e) => setReason(e.target.value)}>
                <option value="">Any reason</option>
                {Object.entries(ROUTE_REASONS).map(([k, v]) => <option key={k} value={k}>{v}</option>)}
              </Select>
            </div>
            {items.length === 0 ? (
              <p className="px-4 py-6 text-center text-[13px] text-ink-500">No device matches.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-[13px]">
                  <thead className="border-b border-ink-100 bg-ink-50/60 text-left text-[11px] font-semibold tracking-wider text-ink-500 uppercase">
                    <tr>
                      <th className="px-4 py-2">Device</th>
                      {shownRoutes.map((r) => <th key={r} className="px-3 py-2">{routeLabel(r)}</th>)}
                      <th className="px-3 py-2">Reported</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-ink-100">
                    {items.map((row) => (
                      <tr key={row.device_id} className="align-top">
                        <td className="px-4 py-2">
                          <DeviceLink id={row.device_id} clientId={row.client_id} name={row.device_name} tab="admin-access" />
                          {!scope.clientId && row.client_name && <div className="text-[12px] text-ink-500"><PlainText value={row.client_name} /></div>}
                          {row.module_update_required && (
                            <Tooltip content={`${MODULE_UPDATE_TEXT} ${MODULE_UPDATE_EFFECT}`}>
                              <span tabIndex={0}><Badge tone="red" className="mt-0.5">Needs an update</Badge></span>
                            </Tooltip>
                          )}
                        </td>
                        {shownRoutes.map((r) => <td key={r} className="px-3 py-2"><RouteCell row={row} route={r} /></td>)}
                        <td className="px-3 py-2 text-ink-600"><When ts={row.updated_at} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          {q.data && q.data.total > items.length && <p className="text-[12.5px] text-ink-500">Showing {items.length} of {q.data.total} devices. Narrow the filters to see the rest.</p>}
        </div>
      )}
    </>
  );
}

const yes = (v: boolean | null | undefined, on = "Yes", off = "No") => (v === null || v === undefined ? <span className="text-ink-500">Unknown</span> : v ? on : off);

/** Text from a report that may leave a field out: a partial report shows "Not reported" instead of breaking the tab. */
const txt = (v: string | null | undefined, f: (x: string) => string = sentence) => (typeof v === "string" && v ? f(v) : <span className="text-ink-500">Not reported</span>);

/**
 * One device's capability report: routes with reasons, the surfaces table, and the facts behind them. The device
 * sent it, so every part is read as possibly missing: this tab is where the device gets fixed and must always render.
 * `effective` is each route as the server acts on it (route_overrides applied, automatic availability derived); where
 * it is given it wins over the report, and the report's own state is shown beside it when they differ.
 */
export function DeviceCapabilitiesCard({ caps, effective, rev }: { caps: Caps; effective?: DeviceJit["routes"]; rev?: number | null }) {
  const s: Partial<Caps["security"]> = (caps.security && typeof caps.security === "object" ? caps.security : {});
  const os: Partial<Caps["os"]> = (caps.os && typeof caps.os === "object" ? caps.os : {});
  const surfaces = (Array.isArray(caps.surfaces) ? caps.surfaces : []).filter((x) => x && typeof x === "object");
  return (
    <Card title="Supported methods" help="What Admin Access reported when it registered, and how the server acts on it. A method that is not supported gets no work from the server.">
      <dl className="divide-y divide-ink-100 text-[13px]">
        {ROUTES.map((r) => {
          const rep = caps.routes?.[r];
          const eff = effective?.[r] && typeof effective[r] === "object" ? effective[r] : null;
          const state = eff?.state ?? (rep && typeof rep === "object" ? rep.state : undefined);
          const reason = eff?.state ? eff.reason : rep && typeof rep === "object" ? rep.reason : null;
          const auto = eff?.automatic && typeof eff.automatic === "object" ? eff.automatic : null;
          return (
            <div key={r} className="grid gap-1 py-2 sm:grid-cols-[13rem_1fr]">
              <dt className="text-ink-600">{routeLabel(r)}</dt>
              <dd className="min-w-0">
                {state ? (
                  <>
                    <RouteStateBadge state={state} />
                    {notAcceptanceTested(r, { state, acceptance_tested: eff?.acceptance_tested ?? (rep && typeof rep === "object" ? rep.acceptance_tested : undefined) }) && <span className="ml-2"><NotAcceptanceTestedBadge /></span>}
                    {state !== "certified" && typeof reason === "string" && reason && <span className="ml-2 text-ink-700">{routeReason(reason)}</span>}
                    {eff?.state && rep && typeof rep === "object" && rep.state && rep.state !== eff.state && (
                      <div className="mt-0.5 text-[12.5px] text-ink-600">The device reports: {ROUTE_STATES[rep.state]?.label ?? sentence(String(rep.state))}.</div>
                    )}
                    {r === "native_uac" && state === "certified" && rep && typeof rep === "object" && (
                      <div className="mt-0.5 text-[12.5px] text-ink-600">
                        Reads from the prompt: {rep.observation === "path" ? "the program's location" : rep.observation === "name_publisher" ? "name and publisher only" : "nothing"}.
                        {" "}After approval it starts {rep.continuation === "auto" ? "without a second Yes, where the client allows it" : "when the user chooses Yes again"}.
                      </div>
                    )}
                    {/* The native route: automatic rules never apply (rerun ruling), whatever the device reports. */}
                    {state === "certified" && r === "native_uac" && (
                      <div className="text-[12.5px] text-amber-900">Automatic rules: do not apply to UAC prompts. Each prompt goes to a technician.</div>
                    )}
                    {state === "certified" && r !== "technician_login" && r !== "native_uac" && auto && (
                      auto.available
                        ? <div className="text-[12.5px] text-ink-600">Automatic rules: can approve here.</div>
                        : <div className="text-[12.5px] text-amber-900">Automatic rules: not here{auto.reason ? ` (${automaticReason(auto.reason).toLowerCase()})` : ""}. A technician approves each request.</div>
                    )}
                  </>
                ) : <span className="text-ink-500">Not reported</span>}
              </dd>
            </div>
          );
        })}
      </dl>
      {surfaces.length > 0 && (
        <div className="mt-3 overflow-x-auto">
          <p className="mb-1 text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Ways of asking for administrator rights</p>
          <table className="w-full text-[12.5px]">
            <thead className="text-left text-ink-500">
              <tr><th className="py-1 pr-3 font-medium">Where the user asks</th><th className="py-1 pr-3 font-medium">Method</th><th className="py-1 pr-3 font-medium">What is checked</th><th className="py-1 pr-3 font-medium">End confirmed</th><th className="py-1 font-medium">Otherwise</th></tr>
            </thead>
            <tbody className="divide-y divide-ink-100">
              {surfaces.map((x, i) => (
                <tr key={`${x.surface}-${i}`}>
                  <td className="py-1 pr-3"><PlainText value={typeof x.surface === "string" ? surfaceLabel(x.surface) : "Unnamed"} /></td>
                  <td className="py-1 pr-3">{x.route ? routeLabel(x.route) : <span className="text-ink-500">Not handled</span>}</td>
                  <td className="py-1 pr-3">
                    {x.evidence === "file" ? "File checked" : x.evidence === "observed" ? "What the prompt showed" : "None"}
                    {x.route === "native_uac" && (
                      <Tooltip content="With a UAC prompt Windows starts the program: Admin Access cannot tie the approval to an exact file or prevent another program from running.">
                        <span tabIndex={0}><Badge tone="yellow" className="ml-1">Not enforced</Badge></span>
                      </Tooltip>
                    )}
                  </td>
                  <td className="py-1 pr-3">{x.closure_verified ? "Yes" : "No"}</td>
                  <td className="py-1">{!x.alternative ? "—" : x.alternative === "technician" ? "A technician session" : x.alternative in ROUTE_LABELS ? routeLabel(x.alternative) : <PlainText value={x.alternative} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <dl className="mt-3 grid gap-x-6 gap-y-1 border-t border-ink-100 pt-3 text-[12.5px] sm:grid-cols-2">
        <div><dt className="inline text-ink-500">Windows: </dt><dd className="inline">{!os.product_type && !os.build ? txt(null) : <>{txt(os.product_type)} build {txt(os.build, String)}{typeof os.feature_release === "string" && os.feature_release ? ` (${os.feature_release})` : ""}</>}</dd></div>
        <div><dt className="inline text-ink-500">Joined to: </dt><dd className="inline">{txt(s.join)}</dd></div>
        <div><dt className="inline text-ink-500">UAC: </dt><dd className="inline">{!s.uac || typeof s.uac !== "object" ? txt(null) : s.uac.enabled ? <>on, {txt(s.uac.user_prompt, (v) => sentence(v).toLowerCase())}, {s.uac.secure_desktop ? "secure desktop" : "not on the secure desktop"}</> : "off"}</dd></div>
        <div><dt className="inline text-ink-500">Administrator protection: </dt><dd className="inline">{yes(s.admin_protection, "On", "Off")}</dd></div>
        <div><dt className="inline text-ink-500">Other programs' sign-in add-ons: </dt><dd className="inline">{s.credential_providers && typeof s.credential_providers === "object" ? `${s.credential_providers.third_party ?? "?"}${s.credential_providers.unverified ? ` (${s.credential_providers.unverified} not validly signed, or users can change it)` : ""}, ${s.credential_providers.filters ?? "?"} filters` : txt(null)}</dd></div>
        <div><dt className="inline text-ink-500">Temporary account sign-in: </dt><dd className="inline">{s.logon_rights && typeof s.logon_rights === "object" ? <>{txt(s.logon_rights.temp_account_interactive)}{s.logon_rights.smartcard_required ? ", smart card required" : ""}</> : txt(null)}</dd></div>
        <div><dt className="inline text-ink-500">Support table version: </dt><dd className="inline font-mono">{txt(caps.matrix_rev, String)}</dd></div>
        {typeof rev === "number" && <div><dt className="inline text-ink-500">Report version: </dt><dd className="inline tabular-nums">{rev}</dd></div>}
        <div><dt className="inline text-ink-500">Virtual machine: </dt><dd className="inline">{yes(caps.is_vm)}</dd></div>
      </dl>
    </Card>
  );
}
