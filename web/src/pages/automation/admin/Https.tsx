// Administration > HTTPS: the server's own certificate (from Let's Encrypt or another ACME CA, or uploaded), its
// automatic renewal, and moving the server address (browsers and agents) to https. See docs/https.md. Administrators only.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, CheckCircle2, ChevronDown, ChevronRight, Download, ExternalLink, FlaskConical, Info, Lock, ShieldCheck, Stamp, Trash2, Upload, XCircle } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link } from "react-router";
import { Badge, Button, Card, Checkbox, cx, DL, ErrorNote, Field, IconButton, Input, Loading, Meter, Modal, PageHeader, Select, Switch, Tabs, Textarea, useFeedback, type Tone } from "@/components/ui";
import { api, ApiError, errorMessage } from "@/lib/api";
import { daysUntil, fmtDate, fmtDateTime, httpUrl, plural, timeAgo } from "@/lib/format";
import { useScope } from "@/lib/scope";
import { AdminOnly, CopyButton } from "../shared";

type Challenge = "http-01" | "tls-alpn-01" | "dns-01";
type HttpsConfig = {
  names: string[]; challenge: Challenge; dns_provider: string; ca: "letsencrypt" | "custom"; directory: string; eab_key_id: string;
  email: string; profile: string; tos_agreed: boolean; auto_renew: boolean; redirect: boolean; switched_at?: string | null;
  https_only: boolean; hsts: boolean;
};
type Cert = {
  id: number; source: "acme" | "upload" | "self_signed"; names: string[]; issuer: string; ca?: string; serial: string; not_before: string; not_after: string;
  active: boolean; created_at: string; retired_at: string | null; renew_at?: string; ari_start?: string; ari_end?: string;
  ari_explanation?: string; fingerprint?: string;
};
type LogStep = { at: string; level: "info" | "success" | "warning" | "error" | "detail"; text: string };
type Order = {
  id: number; kind: "order" | "renew" | "test"; status: "running" | "succeeded" | "failed" | "canceled"; names: string[]; challenge: Challenge;
  ca: string; error: string; certificate_id: number | null; started_by: string; created_at: string; finished_at: string | null; log?: LogStep[];
};
type Problem = { severity: "warning" | "error"; message: string };
/**
 * How ITKJ Remote's rendezvous server last fetched the key that checks session tokens. Over plain http it is told the
 * https address and moves there on its own ("moving"), unless the move failed ("stuck") or it is too old ("old").
 */
type RemoteKey = {
  state: "" | "https" | "moving" | "stuck" | "old"; at: string | null; from: string; client: string;
  refused: boolean; recent: boolean; no_key: boolean;
};
type Check = { id: string; status: "ok" | "warning" | "fail" | "info"; text: string };
export type HttpsStatus = {
  config: HttpsConfig; has_cloudflare_token: boolean; has_eab_hmac: boolean;
  address: { current: string; environment: string; overridden: boolean; https: boolean; host: string };
  listener: { tls_listen: string; published_http_port: number; published_https_port: number };
  request: { https: boolean; direct_tls: boolean; host: string };
  certificate: Cert | null; certificates: Cert[]; orders: Order[]; running_order: number | null;
  agents: { total: number; current: number; other: number; other_offline: number; old: number };
  remote?: RemoteKey;
  problem: Problem | null; integrations: { name: string; detail: string; path: string }[];
  ca: { name: string; directory: string; test_directory: string; terms_url: string };
  ready: string;
};

const KEY = ["system-https"];
export const PROBLEM_KEY = ["system-https-problem"];

const CHALLENGES: { id: Challenge; label: string; text: ReactNode }[] = [
  { id: "http-01", label: "Web check on port 80", text: <>The CA loads a file from http://<em>name</em>/. Port 80 must reach this server from the internet.</> },
  { id: "tls-alpn-01", label: "TLS check on port 443", text: "The CA connects to port 443 instead. For when port 80 is closed." },
  { id: "dns-01", label: "DNS check (Cloudflare)", text: "IT-Kajigger adds a TXT record in Cloudflare. Works when the server is not reachable from the internet, and for *.example.com names." },
];

const KIND: Record<Order["kind"], string> = { order: "Certificate order", renew: "Renewal", test: "Test run" };
const STATUS: Record<Order["status"], [string, Tone]> = {
  running: ["Running", "blue"], succeeded: ["Succeeded", "green"], failed: ["Failed", "red"], canceled: ["Canceled", "gray"],
};
const LOG_COLOR: Record<LogStep["level"], string> = {
  info: "text-ink-100", success: "text-emerald-300", warning: "text-amber-300", error: "text-red-300", detail: "text-ink-400",
};

export function useHttpsStatus() {
  return useQuery({
    queryKey: KEY,
    queryFn: () => api.get<HttpsStatus>("/system/https"),
    refetchInterval: (q) => (q.state.data?.running_order ? 3000 : 60_000),
  });
}

/**
 * The ":port" browsers need for the HTTPS listener: the published port when Docker Compose says it, else the listener's
 * own port when it is not the container default (a server run outside Docker), else none (443).
 */
function httpsPortSuffix(l: HttpsStatus["listener"]): string {
  let port = l.published_https_port;
  if (!port) {
    const own = Number(l.tls_listen.split(":").pop());
    if (own && own !== 8443) port = own;
  }
  return port && port !== 443 ? `:${port}` : "";
}

/** Whether a certificate for these names is valid for host (an exact name, or a wildcard one label deep). */
function covers(names: string[], host: string): boolean {
  const parent = host.split(".").slice(1).join(".");
  return names.some((n) => n === host || (n.startsWith("*.") && parent.includes(".") && n.slice(2) === parent));
}

export default function Https() {
  return <AdminOnly><HttpsPage /></AdminOnly>;
}

function HttpsPage() {
  const { data, error, isLoading } = useHttpsStatus();
  const qc = useQueryClient();
  const [shown, setShown] = useState<number | null>(null);
  const running = data?.running_order ?? null;
  useEffect(() => {
    if (running) setShown(running);
  }, [running]);
  if (isLoading) return <Loading />;
  if (!data) return <ErrorNote error={error} />;

  const update = (st: HttpsStatus) => {
    qc.setQueryData(KEY, st);
    void qc.invalidateQueries({ queryKey: PROBLEM_KEY });
  };
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: KEY });
    void qc.invalidateQueries({ queryKey: PROBLEM_KEY });
  };
  const switched = data.address.overridden && data.address.https;
  const name = data.config.names[0] ?? "";
  const readyToSwitch = !switched && !!data.certificate && !!name && covers(data.certificate.names, name);

  return (
    <div className="space-y-4">
      <PageHeader
        icon={Lock}
        title="HTTPS"
      />
      <StatusCard data={data} />
      {shown && <OrderCard key={shown} id={shown} onClose={() => setShown(null)} onFinished={refresh} />}
      <div className={cx("grid items-start gap-4", (switched || data.orders.length > 0) && "xl:grid-cols-[minmax(0,1fr)_380px]")}>
        <div className="min-w-0 space-y-4">
          {readyToSwitch && <SwitchCard data={data} onChanged={update} />}
          <SetupCard data={data} onSaved={update} onStarted={(id) => { setShown(id); refresh(); }} />
          <CertificatesCard data={data} onChanged={update} />
          {switched && <SwitchCard data={data} onChanged={update} />}
        </div>
        <div className="min-w-0 space-y-4">
          {switched && <AgentsCard data={data} onChanged={update} />}
          <OrdersCard orders={data.orders} shown={shown} onShow={setShown} />
        </div>
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- status

function StatusCard({ data }: { data: HttpsStatus }) {
  const c = data.certificate;
  const p = data.problem;
  const switched = data.address.overridden && data.address.https;
  const proxied = data.address.https && !data.address.overridden;
  let icon = <Info className="size-5 shrink-0 text-ink-400" />;
  let headline: ReactNode = <>This server is reached over plain http{data.address.current ? <> at <strong>{data.address.current}</strong></> : null}. Get a certificate below, then switch to https.</>;
  if (switched) {
    icon = <ShieldCheck className="size-5 shrink-0 text-emerald-600" />;
    headline = <>Browsers and agents connect over https at <strong>{data.address.current}</strong>.</>;
  } else if (proxied) {
    headline = <>The address in .env is already https ({data.address.environment}), so a proxy in front of IT-Kajigger presumably handles HTTPS. You need this page only if IT-Kajigger should handle it itself.</>;
  } else if (c && data.config.names[0] && covers(c.names, data.config.names[0])) {
    icon = <CheckCircle2 className="size-5 shrink-0 text-brand-600" />;
    headline = <>A certificate for <strong>{data.config.names[0]}</strong> is ready. Switch the server's address to https to use it.</>;
  }
  const left = c ? daysUntil(c.not_after) : null;
  return (
    <Card>
      <div className="space-y-3">
        {p && (
          <div className={cx("flex items-start gap-2.5 rounded-md px-3 py-2.5 text-sm", p.severity === "error" ? "bg-red-50 text-red-900" : "bg-amber-50 text-amber-900")}>
            {p.severity === "error" ? <XCircle className="mt-0.5 size-4 shrink-0" /> : <AlertTriangle className="mt-0.5 size-4 shrink-0" />}
            <span>{p.message}</span>
          </div>
        )}
        <div className="flex items-start gap-3 text-sm text-ink-800">
          {icon}
          <span className="pt-0.5">{headline}</span>
        </div>
        {!data.listener.tls_listen && (
          <p className="rounded-md bg-ink-50 px-3 py-2 text-[13px] text-ink-700">
            The HTTPS listener is off (KAJIGGER_TLS_LISTEN=off), so a certificate set up here is not used.
          </p>
        )}
        {c && (
          <DL cols={2} items={[
            ["Certificate for", c.names.join(", ")],
            ["Issued by", c.source === "self_signed" ? "Self-signed" : c.source === "upload" ? `${c.issuer} (uploaded)` : c.issuer],
            ["Valid until", <span key="v">{fmtDate(c.not_after)}{left !== null && left >= 0 && <span className="text-ink-500"> · {plural(left, "day")} left</span>}</span>],
            ["Renewal", <Renewal key="r" cert={c} autoRenew={data.config.auto_renew} />],
          ]} />
        )}
      </div>
    </Card>
  );
}

function Renewal({ cert, autoRenew }: { cert: Cert; autoRenew: boolean }) {
  if (cert.source === "upload") return <>Not automatic: upload the next certificate before this one expires.</>;
  if (cert.source === "self_signed") return <>Not automatic: create a new one before this one expires, and install it on the devices again.</>;
  if (!autoRenew) return <>Automatic renewal is off.</>;
  if (!cert.renew_at) return <>Automatic</>;
  const due = new Date(cert.renew_at).getTime() <= Date.now();
  const note = httpUrl(cert.ari_explanation);
  return (
    <>
      {due ? "Due now; it runs within half an hour" : <>Automatic, around {fmtDate(cert.renew_at)}</>}
      {cert.ari_start && !due && <span className="text-ink-500"> (chosen by the CA)</span>}
      {note && <> · <a href={note} target="_blank" rel="noreferrer" className="font-medium text-brand-700 hover:underline">CA notice</a></>}
    </>
  );
}

// ---------------------------------------------------------------- order progress

function OrderCard({ id, onClose, onFinished }: { id: number; onClose: () => void; onFinished: () => void }) {
  const { toast, confirm } = useFeedback();
  const { data: o, error } = useQuery({
    queryKey: ["system-https-order", id],
    queryFn: () => api.get<Order>(`/system/https/orders/${id}`),
    refetchInterval: (q) => (q.state.data && q.state.data.status !== "running" ? false : 1000),
  });
  const status = o?.status;
  const prev = useRef(status);
  useEffect(() => {
    if (prev.current === "running" && status && status !== "running") onFinished();
    prev.current = status;
  }, [status]); // eslint-disable-line react-hooks/exhaustive-deps
  const logRef = useRef<HTMLDivElement>(null);
  useEffect(() => {
    logRef.current?.scrollTo({ top: logRef.current.scrollHeight });
  }, [o?.log?.length]);
  const [canceling, setCanceling] = useState(false);
  if (!o) return error ? <ErrorNote error={error} /> : null;
  const running = o.status === "running";
  const [label, tone] = STATUS[o.status];
  const cancel = async () => {
    if (!(await confirm({ title: `Cancel this ${KIND[o.kind].toLowerCase()}?`, message: "Nothing has been saved yet.", confirmLabel: "Cancel it", danger: true }))) return;
    setCanceling(true);
    try {
      await api.post(`/system/https/orders/${o.id}/cancel`);
      onFinished();
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setCanceling(false);
    }
  };
  return (
    <Card
      title={<span className="flex items-center gap-2">{KIND[o.kind]} for {o.names.join(", ")} <Badge tone={tone} dot>{o.kind === "test" && o.status === "succeeded" ? "Passed" : label}</Badge></span>}
      actions={running
        ? <Button size="sm" loading={canceling} onClick={() => void cancel()}>Cancel</Button>
        : <Button size="sm" variant="ghost" onClick={onClose}>Close</Button>}
    >
      <div className="space-y-2">
        {o.status === "succeeded" && (
          <p className="rounded-md bg-emerald-50 px-3 py-2 text-[13px] text-emerald-900">
            {o.kind === "test"
              ? "The test passed: the CA could check the names. Nothing was kept; get the certificate when you are ready."
              : "The new certificate is in use. Browsers and agents get it with their next connection."}
          </p>
        )}
        {o.status === "failed" && o.error && <p className="rounded-md bg-red-50 px-3 py-2 text-[13px] text-red-800">{o.error}</p>}
        <div ref={logRef} className="max-h-72 overflow-y-auto rounded-md bg-ink-900 p-2.5 font-mono text-[12px] leading-relaxed">
          {(o.log ?? []).length === 0
            ? <span className="text-ink-400">Starting…</span>
            : o.log!.map((l, i) => (
              <div key={i} className={LOG_COLOR[l.level] ?? "text-ink-100"}><span className="text-ink-500">{new Date(l.at).toLocaleTimeString()}</span> {l.text}</div>
            ))}
        </div>
        <p className="text-[12px] text-ink-500">
          {o.started_by ? `Started by ${o.started_by}` : "Started automatically"} {timeAgo(o.created_at)} · {o.ca}
          {" · "}{CHALLENGES.find((c) => c.id === o.challenge)?.label ?? o.challenge}
          {o.finished_at && <> · finished {fmtDateTime(o.finished_at)}</>}
        </p>
      </div>
    </Card>
  );
}

function OrdersCard({ orders, shown, onShow }: { orders: Order[]; shown: number | null; onShow: (id: number) => void }) {
  if (orders.length === 0) return null;
  return (
    <Card title="Recent orders" pad={false}>
      <ul className="divide-y divide-ink-100">
        {orders.map((o) => {
          const [label, tone] = STATUS[o.status];
          return (
            <li key={o.id}>
              <button type="button" onClick={() => onShow(o.id)}
                className={cx("block w-full px-4 py-2.5 text-left hover:bg-ink-50", shown === o.id && "bg-brand-50/60")}>
                <span className="flex items-center gap-2 text-sm text-ink-900">
                  <span className="min-w-0 flex-1 truncate font-medium">{KIND[o.kind]}</span>
                  <Badge tone={tone}>{o.kind === "test" && o.status === "succeeded" ? "Passed" : label}</Badge>
                </span>
                <span className="block truncate text-[12px] text-ink-500" title={o.error || undefined}>
                  {timeAgo(o.created_at)} · {o.names.join(", ")}{o.status === "failed" && o.error ? ` · ${o.error}` : ""}
                </span>
              </button>
            </li>
          );
        })}
      </ul>
    </Card>
  );
}

// ---------------------------------------------------------------- setup

type Form = {
  name: string; more: string; challenge: Challenge; ca: "letsencrypt" | "custom"; directory: string; eab_key_id: string;
  email: string; profile: string; tos_agreed: boolean; auto_renew: boolean;
};

function formFrom(c: HttpsConfig): Form {
  return {
    name: c.names[0] ?? "", more: c.names.slice(1).join(", "), challenge: c.challenge, ca: c.ca, directory: c.directory,
    eab_key_id: c.eab_key_id, email: c.email, profile: c.profile, tos_agreed: c.tos_agreed, auto_renew: c.auto_renew,
  };
}

function SetupCard({ data, onSaved, onStarted }: { data: HttpsStatus; onSaved: (st: HttpsStatus) => void; onStarted: (id: number) => void }) {
  const { confirm, toast } = useFeedback();
  const cfg = data.config;
  const serverForm = JSON.stringify(formFrom(cfg));
  const [f, setF] = useState<Form>(() => formFrom(cfg));
  // Follow a change saved elsewhere (or this form's own save, normalized by the server).
  useEffect(() => setF(JSON.parse(serverForm) as Form), [serverForm]);
  const [token, setToken] = useState("");
  const [mac, setMac] = useState("");
  const [advanced, setAdvanced] = useState(cfg.ca === "custom" || !!cfg.profile || !cfg.auto_renew);
  const [checks, setChecks] = useState<Check[] | null>(null);
  const [busy, setBusy] = useState<"" | "save" | "check" | "test" | "order">("");
  const [err, setErr] = useState<unknown>(null);
  const dirty = JSON.stringify(f) !== serverForm || token.trim() !== "" || mac.trim() !== "";
  const set = <K extends keyof Form>(k: K, v: Form[K]) => { setF((p) => ({ ...p, [k]: v })); setChecks(null); };
  const switched = data.address.overridden && data.address.https;
  const running = !!data.running_order;

  const save = async (): Promise<HttpsStatus> => {
    const names = [f.name, ...f.more.split(/[\s,;]+/)].map((n) => n.trim()).filter(Boolean);
    const body: Record<string, unknown> = {
      names, challenge: f.challenge, ca: f.ca, directory: f.directory, eab_key_id: f.eab_key_id, email: f.email,
      profile: f.profile, tos_agreed: f.tos_agreed, auto_renew: f.auto_renew,
    };
    if (token.trim()) body.cloudflare_token = token.trim();
    if (mac.trim()) body.eab_hmac = mac.trim();
    const st = await api.put<HttpsStatus>("/system/https/config", body);
    onSaved(st);
    setToken("");
    setMac("");
    return st;
  };
  const act = async (kind: typeof busy, fn: () => Promise<void>) => {
    setBusy(kind);
    setErr(null);
    try {
      await fn();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy("");
    }
  };
  const onSubmit = (e: FormEvent) => {
    e.preventDefault();
    void act("save", async () => { await save(); toast("HTTPS settings saved"); });
  };
  const check = () => act("check", async () => {
    if (dirty) await save();
    const r = await api.post<{ checks: Check[] }>("/system/https/preflight");
    setChecks(r.checks);
  });
  const order = async (test: boolean) => {
    const c = data.certificate;
    if (!test && c && c.source === "acme" && cfg.auto_renew && daysUntil(c.not_after)! > 7 && !dirty) {
      const ok = await confirm({
        title: "Get a new certificate now?",
        confirmLabel: "Get a new one",
        message: `The certificate in use is valid until ${fmtDate(c.not_after)} and renews by itself. A new one is only needed when the names change.`,
      });
      if (!ok) return;
    }
    await act(test ? "test" : "order", async () => {
      if (dirty) await save();
      const r = await api.post<{ id: number }>("/system/https/orders", { test });
      setChecks(null);
      onStarted(r.id);
    });
  };
  const removeToken = () => act("save", async () => {
    if (!(await confirm({ title: "Remove the Cloudflare token?", message: "Renewals with the DNS check fail until you enter another one.", confirmLabel: "Remove", danger: true }))) return;
    onSaved(await api.put<HttpsStatus>("/system/https/config", { cloudflare_token: "" }));
  });

  const terms = httpUrl(data.ca.terms_url);
  return (
    <Card title="Certificate from a CA" help="IT-Kajigger asks an ACME certificate authority (Let's Encrypt unless you choose another) for a certificate, proves that the names point here, installs it, and renews it before it expires.">
      <form onSubmit={onSubmit} className="space-y-4">
        <div className="grid gap-3 sm:grid-cols-2">
          <Field label="Server host name" required hint={switched ? "The server's address: switch back to http to use another name." : "The name browsers and agents will use, such as rmm.example.com."}>
            <Input value={f.name} onChange={(e) => set("name", e.target.value.trim().toLowerCase())} placeholder="rmm.example.com" disabled={switched} spellCheck={false} />
          </Field>
          <Field label="Other names" hint="Optional, separated by commas. *.example.com needs the DNS check.">
            <Input value={f.more} onChange={(e) => set("more", e.target.value.toLowerCase())} spellCheck={false} />
          </Field>
        </div>

        <fieldset>
          <legend className="mb-1.5 text-[13px] font-medium text-ink-700">How the CA checks the names</legend>
          <div className="grid gap-2 md:grid-cols-3">
            {CHALLENGES.map((c) => (
              <label key={c.id} className={cx("cursor-pointer rounded-lg border px-3 py-2.5 text-[13px]",
                f.challenge === c.id ? "border-brand-500 bg-brand-50/60 ring-1 ring-brand-500" : "border-ink-200 hover:border-ink-300")}>
                <span className="flex items-center gap-2 font-medium text-ink-900">
                  <input type="radio" name="challenge" className="accent-brand-600" checked={f.challenge === c.id} onChange={() => set("challenge", c.id)} />
                  {c.label}
                </span>
                <span className="mt-1 block leading-snug text-ink-600">{c.text}</span>
              </label>
            ))}
          </div>
        </fieldset>

        {f.challenge === "dns-01" && (
          <Field label="Cloudflare API token"
            hint={data.has_cloudflare_token
              ? "A token is saved. Enter a new one only to replace it."
              : "Create a token from the \"Edit zone DNS\" template, limited to the zone that holds the names. It is stored encrypted."}>
            <div className="flex gap-2">
              <Input type="password" autoComplete="off" value={token} onChange={(e) => setToken(e.target.value)} placeholder={data.has_cloudflare_token ? "••••••••  (saved)" : ""} />
              {data.has_cloudflare_token && <Button variant="ghost" onClick={() => void removeToken()}>Remove</Button>}
            </div>
          </Field>
        )}

        <Field label="Contact email" hint="Optional. The CA may write here about problems with your account.">
          <Input type="email" value={f.email} onChange={(e) => set("email", e.target.value)} placeholder="it@example.com" />
        </Field>

        <Checkbox checked={f.tos_agreed} onChange={(v) => set("tos_agreed", v)}
          label={<>I agree to {f.ca === "custom" ? "the CA's" : `${data.ca.name}'s`} {terms && f.ca !== "custom"
            ? <a href={terms} target="_blank" rel="noreferrer" className="font-medium text-brand-700 hover:underline">terms of service</a>
            : "terms of service"}</>} />

        <div>
          <button type="button" onClick={() => setAdvanced(!advanced)} className="inline-flex items-center gap-1 text-[13px] font-medium text-ink-600 hover:text-ink-900">
            {advanced ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />} Advanced
          </button>
          {advanced && (
            <div className="mt-2 space-y-3 rounded-lg border border-ink-100 bg-ink-50/50 p-3">
              <div className="grid gap-3 sm:grid-cols-2">
                <Field label="Certificate authority">
                  <Select value={f.ca} onChange={(e) => set("ca", e.target.value as Form["ca"])}>
                    <option value="letsencrypt">Let's Encrypt</option>
                    <option value="custom">Another ACME CA</option>
                  </Select>
                </Field>
                <Field label="Profile" hint={f.ca === "custom" ? "Leave empty for the CA's default." : "Empty for the default (90 days). shortlived: about 6 days."}>
                  <Input value={f.profile} onChange={(e) => set("profile", e.target.value.trim())} placeholder="CA default" spellCheck={false} />
                </Field>
              </div>
              {f.ca === "custom" && (
                <>
                  <Field label="ACME directory URL" required hint="From the CA's documentation, such as https://acme.example.com/directory.">
                    <Input value={f.directory} onChange={(e) => set("directory", e.target.value.trim())} spellCheck={false} />
                  </Field>
                  <div className="grid gap-3 sm:grid-cols-2">
                    <Field label="EAB key ID" hint="Only if the CA requires External Account Binding.">
                      <Input value={f.eab_key_id} onChange={(e) => set("eab_key_id", e.target.value.trim())} spellCheck={false} />
                    </Field>
                    <Field label="EAB MAC key" hint={data.has_eab_hmac ? "A key is saved. Enter a new one only to replace it." : "Stored encrypted."}>
                      <Input type="password" autoComplete="off" value={mac} onChange={(e) => setMac(e.target.value)} placeholder={data.has_eab_hmac ? "••••••••  (saved)" : ""} />
                    </Field>
                  </div>
                </>
              )}
              <Switch checked={f.auto_renew} onChange={(v) => set("auto_renew", v)} label="Renew automatically"
                help="Renews when the CA suggests, or after two thirds of the certificate's lifetime." />
            </div>
          )}
        </div>

        <ErrorNote error={err} />
        {data.ready && !dirty && <p className="text-[13px] text-ink-500">{data.ready}</p>}
        <div className="flex flex-wrap items-center justify-end gap-2">
          {dirty && <Button type="submit" loading={busy === "save"}>Save</Button>}
          <Button loading={busy === "check"} disabled={!!busy} onClick={() => void check()}>Check setup</Button>
          <Button icon={FlaskConical} loading={busy === "test"} disabled={!!busy || running} onClick={() => void order(true)}
            title={f.ca === "custom" ? "Goes through the whole check with the CA and keeps nothing." : "Goes through the whole check with Let's Encrypt's staging service and keeps nothing."}>
            Test run
          </Button>
          <Button variant="primary" icon={Lock} loading={busy === "order"} disabled={!!busy || running} onClick={() => void order(false)}>
            {data.certificate?.source === "acme" ? "Get a new certificate" : "Get certificate"}
          </Button>
        </div>
        {checks && <CheckList checks={checks} />}
      </form>
    </Card>
  );
}

function CheckList({ checks }: { checks: Check[] }) {
  const icon = (s: Check["status"]) => {
    if (s === "ok") return <CheckCircle2 className="size-4 text-emerald-600" />;
    if (s === "warning") return <AlertTriangle className="size-4 text-amber-500" />;
    if (s === "fail") return <XCircle className="size-4 text-red-600" />;
    return <Info className="size-4 text-ink-400" />;
  };
  return (
    <ul className="space-y-1.5 rounded-md border border-ink-100 px-3 py-2.5">
      {checks.map((c, i) => (
        <li key={`${c.id}-${i}`} className="flex items-start gap-2 text-[13px] text-ink-800">
          <span className="mt-0.5 shrink-0">{icon(c.status)}</span>
          <span>{c.text}</span>
        </li>
      ))}
    </ul>
  );
}

// ---------------------------------------------------------------- switching the address

function SwitchCard({ data, onChanged }: { data: HttpsStatus; onChanged: (st: HttpsStatus) => void }) {
  const { confirm, toast } = useFeedback();
  const scope = useScope();
  const [busy, setBusy] = useState(false);
  const name = data.config.names[0] ?? "";
  const switched = data.address.overridden && data.address.https;
  const target = `https://${name}${httpsPortSuffix(data.listener)}`;
  const here = data.request.https && data.request.host === name;
  const a = data.agents;
  const remote = data.remote?.state;

  const go = async (to: "https" | "http") => {
    const ok = await confirm(to === "https"
      ? {
        title: `Switch to ${target}?`, confirmLabel: "Switch to https",
        message: (
          <div className="space-y-2">
            <p>
              Browsers that open the plain http address are sent here. Agents check that they can connect to the new address, then move to it on their own.
              {remote === "moving" && " So does ITKJ Remote's rendezvous server."}
            </p>
            <p>Plain http keeps serving agents that have not moved yet, until you turn on HTTPS only.</p>
            <p>Everyone else signed in, technicians and portal users, signs in again: their sign-ins began over plain http, where they could be read on the way. You stay signed in.</p>
          </div>
        ),
      }
      : {
        title: "Switch back to plain http?", confirmLabel: "Switch back", danger: true,
        message: `The server's address goes back to ${data.address.environment} from .env, and browsers are no longer sent to https. Agents that moved keep using https, which works as long as a certificate is in use.`,
      });
    if (!ok) return;
    setBusy(true);
    try {
      onChanged(await api.post<HttpsStatus>("/system/https/switch", { to }));
      toast(to === "https" ? "The server's address is now https" : "The server's address is back to http");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(false);
    }
  };

  const integrations = data.integrations.length > 0 && (
    <div className="space-y-1.5">
      <p className="text-[13px] font-medium text-ink-700">{switched ? "Give these the new address, if you have not yet:" : "After switching, give these the new address:"}</p>
      <ul className="space-y-1">
        {data.integrations.map((i) => (
          <li key={i.name} className="text-[13px] text-ink-700">
            <Link to={scope.to(i.path)} className="font-medium text-brand-700 hover:underline">{i.name}</Link>: {i.detail}
          </li>
        ))}
      </ul>
    </div>
  );

  if (switched) {
    return (
      <Card title="Server address">
        <div className="space-y-3 text-sm text-ink-700">
          <p>
            The server's address is <strong>{data.address.current}</strong>{data.config.switched_at && <> since {fmtDate(data.config.switched_at)}</>}.
            Browsers that open {data.address.environment} are sent there{data.config.https_only ? "." : "; plain http still serves agents that have not moved."}
          </p>
          {integrations}
          <div className="space-y-1.5 rounded-md bg-ink-50 px-3 py-2.5 text-[13px]">
            <p>If the server cannot be reached over https, run this on the Docker host to go back to http:</p>
            <div className="flex items-center gap-2">
              <code className="min-w-0 flex-1 truncate rounded bg-white px-2 py-1 font-mono text-[12px] text-ink-800">docker compose exec kajigger /app/kajigger https off</code>
              <CopyButton text="docker compose exec kajigger /app/kajigger https off" />
            </div>
          </div>
          <div className="flex justify-end"><Button loading={busy} onClick={() => void go("http")}>Switch back to http</Button></div>
        </div>
      </Card>
    );
  }
  return (
    <Card title="Switch to https" className="border-brand-200">
      <div className="space-y-3 text-sm text-ink-700">
        <p>
          Move the server's address from {data.address.current} to <strong>{target}</strong>.
          {a.total > 0 && <> {a.total === 1 ? "The agent moves" : `The ${a.total} agents move`} on their own after checking that they can connect.</>}
          {a.old > 0 && <> {plural(a.old, "agent is", "agents are")} older than 0.1.26 and stay on plain http until updated.</>}
          {remote === "moving" && <> ITKJ Remote's rendezvous server moves too.</>}
          {remote === "old" && <> ITKJ Remote's rendezvous server cannot move on its own and stays on plain http until it is rebuilt with the current patches.</>}
        </p>
        {integrations}
        {here ? (
          <div className="flex justify-end"><Button variant="primary" icon={Lock} loading={busy} onClick={() => void go("https")}>Switch to https</Button></div>
        ) : (
          <div className="flex flex-wrap items-center justify-between gap-3 rounded-md bg-brand-50 px-3 py-2.5 text-[13px] text-brand-900">
            <span className="min-w-0 flex-1">Switch from the https page itself: that shows your browser reaches this server over https.</span>
            <a href={`${target}/admin/https`} className="inline-flex shrink-0 items-center gap-1 rounded-md bg-brand-600 px-3 py-1.5 font-semibold text-white hover:bg-brand-700">
              Open {target} <ExternalLink className="size-3.5" />
            </a>
          </div>
        )}
      </div>
    </Card>
  );
}

function AgentsCard({ data, onChanged }: { data: HttpsStatus; onChanged: (st: HttpsStatus) => void }) {
  const { confirm, toast } = useFeedback();
  const scope = useScope();
  const [busy, setBusy] = useState<"" | "https_only" | "hsts">("");
  const a = data.agents;
  const cfg = data.config;
  const r = data.remote;
  // One that is "moving" moves at its next fetch even once HTTPS only refuses it: the refusal names the address too.
  const remoteBehind = !!r && r.recent && (r.state === "stuck" || r.state === "old");
  const toggle = async (k: "https_only" | "hsts", v: boolean) => {
    if (k === "https_only" && v && (a.other + a.old > 0 || remoteBehind)) {
      const parts: string[] = [];
      if (a.other + a.old > 0) {
        parts.push(`${plural(a.other + a.old, "agent still uses", "agents still use")} the plain http address. They lose contact with the server until they are updated or reinstalled.`);
      }
      if (remoteBehind) {
        parts.push("ITKJ Remote's rendezvous server still fetches its session key over plain http. It keeps the key it has, but after its next restart every remote session fails until it uses https.");
      }
      const ok = await confirm({ title: "Refuse plain http?", confirmLabel: "Turn on HTTPS only", danger: true, message: parts.join(" ") });
      if (!ok) return;
    }
    if (k === "hsts" && v) {
      const ok = await confirm({
        title: "Tell browsers to use only https?", confirmLabel: "Turn on HSTS",
        message: "Browsers remember this for a year. Switching back to plain http later then fails in every browser that has visited, until the year is over.",
      });
      if (!ok) return;
    }
    setBusy(k);
    try {
      onChanged(await api.put<HttpsStatus>("/system/https/config", { [k]: v }));
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy("");
    }
  };
  return (
    <Card title="Agents and browsers">
      <div className="space-y-2 text-[13px] text-ink-700">
        {a.total === 0 ? <p>No approved agents yet.</p> : (
          <>
            <div className="flex items-center justify-between gap-2">
              <span>{a.current} of {a.total} agents use https</span>
              <span className="text-ink-500">{Math.round((a.current / a.total) * 100)}%</span>
            </div>
            <Meter value={(a.current / a.total) * 100} tone={a.current === a.total ? "green" : "brand"} />
            {a.other > 0 && <p>{plural(a.other, "agent still uses", "agents still use")} another address{a.other_offline > 0 && <>; {a.other_offline} of them {a.other_offline === 1 ? "is" : "are"} offline and move when back</>}.</p>}
            {a.old > 0 && (
              <p>{plural(a.old, "agent is", "agents are")} older than 0.1.26 and cannot move on their own: <Link to={scope.to("/admin/agent-updates")} className="font-medium text-brand-700 hover:underline">update them</Link>.</p>
            )}
          </>
        )}
        <RemoteKeyLine remote={r} address={data.address.current} />
      </div>
      <div className="mt-2 divide-y divide-ink-100 border-t border-ink-100">
        {([
          ["https_only", "HTTPS only", "Refuse plain http for agents, the API, and remote sessions too, not only browsers."],
          ["hsts", "HSTS", "Browsers remember for a year to use only https for this name. Turn it on once https works well."],
        ] as const).map(([k, label, text]) => (
          <div key={k} className="py-3">
            <Switch checked={cfg[k]} disabled={!!busy} onChange={(v) => void toggle(k, v)} label={<span className="font-medium text-ink-900">{label}</span>} />
            <p className="mt-0.5 ml-[46px] text-[12.5px] leading-snug text-ink-500">{text}</p>
          </div>
        ))}
      </div>
    </Card>
  );
}

/** How ITKJ Remote's rendezvous server fetches the key that checks session tokens; nothing when none fetched it lately. */
function RemoteKeyLine({ remote: r, address }: { remote?: RemoteKey; address: string }) {
  if (!r?.state) return null;
  const code = (t: string) => <code className="rounded bg-ink-100 px-1 font-mono text-[12px]">{t}</code>;
  const text: Record<Exclude<RemoteKey["state"], "">, ReactNode> = {
    https: "ITKJ Remote's rendezvous server fetches its session key over https.",
    moving: "ITKJ Remote's rendezvous server still fetches its session key over plain http and moves to https at its next fetch, within 5 minutes.",
    stuck: <>ITKJ Remote's rendezvous server could not move to https and still fetches its session key over plain http. Its log says why: {code("docker compose logs hbbs")} in its folder.</>,
    old: <>ITKJ Remote's rendezvous server fetches its session key over plain http and cannot move on its own. Rebuild it with the current patches, or set {code("ITKJ_SERVER_URL")} to {address} in its {code(".env")}.</>,
  };
  const refused = r.refused && r.recent && (r.no_key
    ? " HTTPS only refuses it and it has no key, so every remote session fails."
    : " HTTPS only refuses it: it keeps the key it has, but after a restart every remote session fails.");
  const tone = r.refused && r.no_key ? "text-red-700" : r.state === "stuck" || r.state === "old" ? "text-amber-800" : "";
  return (
    <p className={tone}>
      {text[r.state]}{refused}
      {r.at && <span className="text-ink-500"> Last fetch {timeAgo(r.at)}{r.from && <> from {r.from}</>}.</span>}
    </p>
  );
}

// ---------------------------------------------------------------- certificates

type Confirm = ReturnType<typeof useFeedback>["confirm"];

// Runs a certificate change. When the server answers that the certificate does not lead to a trusted root, asks
// once and runs it again with allow_untrusted. Returns null when the administrator says no.
async function withTrustConfirm<T>(confirm: Confirm, call: (allowUntrusted: boolean) => Promise<T>): Promise<T | null> {
  try {
    return await call(false);
  } catch (e) {
    if (!(e instanceof ApiError) || e.code !== "untrusted_certificate") throw e;
    const ok = await confirm({
      title: "Use a certificate browsers may not trust?", confirmLabel: "Use it anyway", danger: true,
      message: `${e.message} Use it only when that root certificate is installed on every computer and agent that connects.`,
    });
    return ok ? call(true) : null;
  }
}

function CertificatesCard({ data, onChanged }: { data: HttpsStatus; onChanged: (st: HttpsStatus) => void }) {
  const { confirm, toast } = useFeedback();
  const [upload, setUpload] = useState(false);
  const [busy, setBusy] = useState<number | null>(null);
  const run = async (id: number, fn: () => Promise<HttpsStatus | null>, done: string) => {
    setBusy(id);
    try {
      const st = await fn();
      if (!st) return;
      onChanged(st);
      toast(done);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const activate = async (c: Cert) => {
    if (!(await confirm({ title: "Use this certificate?", confirmLabel: "Use it", message: `It replaces the certificate in use for ${c.names.join(", ")} within a few seconds.` }))) return;
    await run(c.id, () => withTrustConfirm(confirm, (allow) =>
      api.post<HttpsStatus>(`/system/https/certificates/${c.id}/activate`, { allow_untrusted: allow })), "Certificate in use");
  };
  const remove = async (c: Cert) => {
    if (!(await confirm({ title: "Delete this certificate?", confirmLabel: "Delete", danger: true, message: "It is not in use. Deleting it cannot be undone." }))) return;
    await run(c.id, () => api.del<HttpsStatus>(`/system/https/certificates/${c.id}`), "Certificate deleted");
  };
  const names = data.config.names;
  const selfSignedBlocked = names.length === 0 ? "Enter the server's host name under Certificate from a CA and save it first."
    : data.config.hsts ? "HSTS is on, so browsers would refuse a self-signed certificate." : "";
  const createSelfSigned = async () => {
    if (!(await confirm({
      title: "Create a self-signed certificate?", confirmLabel: "Create and use",
      message: `It covers ${names.join(", ")}, is valid for 825 days, and replaces the certificate in use right away. Browsers warn about it, and agents move to https only on computers that trust it. Download it from the list and install it as a trusted root certificate on each computer that connects.`,
    }))) return;
    await run(-1, () => api.post<HttpsStatus>("/system/https/self-signed", { allow_untrusted: true }), "Self-signed certificate created and in use");
  };
  return (
    <Card title="Certificates" pad={false} actions={
      <div className="flex items-center gap-2">
        <Button size="sm" icon={Stamp} loading={busy === -1} disabled={!!selfSignedBlocked} title={selfSignedBlocked || undefined}
          onClick={() => void createSelfSigned()}>Create self-signed</Button>
        <Button size="sm" icon={Upload} onClick={() => setUpload(true)}>Upload certificate</Button>
      </div>
    }>
      {data.certificates.length === 0 ? (
        <p className="px-4 py-3 text-sm text-ink-500">No certificate yet. Get one from the CA above, upload one you already have, or create a self-signed one for a lab or internal network.</p>
      ) : (
        <ul className="divide-y divide-ink-100">
          {data.certificates.map((c) => {
            const expired = new Date(c.not_after).getTime() < Date.now();
            return (
              <li key={c.id} className="flex flex-wrap items-center gap-3 px-4 py-2.5">
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink-900">
                    <span className="truncate">{c.names.join(", ")}</span>
                    {c.active && <Badge tone="green" dot>In use</Badge>}
                    {expired && <Badge tone="red">Expired</Badge>}
                  </div>
                  <div className="text-[12.5px] text-ink-500">
                    {c.source === "self_signed" ? "Self-signed" : <>{c.source === "upload" ? "Uploaded" : c.ca || "ACME"} · {c.issuer}</>} · {fmtDate(c.not_before)} to {fmtDate(c.not_after)}
                  </div>
                </div>
                {c.source === "self_signed" && (
                  <a href={`/api/v1/system/https/certificates/${c.id}/download`} download title="The certificate to install as a trusted root (no private key)"
                    className="inline-flex h-7 shrink-0 items-center justify-center gap-1.5 rounded-md border border-ink-200 bg-white px-2.5 text-[13px] font-medium whitespace-nowrap text-ink-800 shadow-sm transition-colors hover:bg-ink-50">
                    <Download className="size-3.5" />Download .crt
                  </a>
                )}
                {!c.active && !expired && <Button size="sm" loading={busy === c.id} onClick={() => void activate(c)}>Use this one</Button>}
                {!c.active && <IconButton size="sm" variant="ghost" icon={Trash2} label="Delete" disabled={busy === c.id} onClick={() => void remove(c)} />}
              </li>
            );
          })}
        </ul>
      )}
      <UploadDialog open={upload} onClose={() => setUpload(false)} onDone={(st) => { setUpload(false); onChanged(st); toast("Certificate uploaded and in use"); }} />
    </Card>
  );
}

async function fileBase64(f: File): Promise<string> {
  const bytes = new Uint8Array(await f.arrayBuffer());
  let s = "";
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
}

function UploadDialog({ open, onClose, onDone }: { open: boolean; onClose: () => void; onDone: (st: HttpsStatus) => void }) {
  const { confirm } = useFeedback();
  const [mode, setMode] = useState("pem");
  const [cert, setCert] = useState("");
  const [key, setKey] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  useEffect(() => {
    if (open) {
      setCert(""); setKey(""); setFile(null); setPassword(""); setErr(null);
    }
  }, [open]);
  const loadText = async (f: File | undefined, into: (s: string) => void) => {
    if (!f) return;
    if (f.size > 256 * 1024) return setErr(new Error("That file is too large for a PEM certificate."));
    into(await f.text());
  };
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    try {
      let body: Record<string, string | boolean>;
      if (mode === "pfx") {
        if (!file) throw new Error("Choose the PFX file.");
        if (file.size > 1024 * 1024) throw new Error("That file is too large for a PFX certificate.");
        body = { pfx: await fileBase64(file), password };
      } else {
        body = { certificate: cert, private_key: key };
      }
      const st = await withTrustConfirm(confirm, (allow) => api.post<HttpsStatus>("/system/https/upload", { ...body, allow_untrusted: allow }));
      if (st) onDone(st);
    } catch (e2) {
      setErr(e2);
    } finally {
      setBusy(false);
    }
  };
  const canSubmit = mode === "pfx" ? !!file : cert.trim() !== "" && (key.trim() !== "" || cert.includes("PRIVATE KEY"));
  return (
    <Modal open={open} onClose={onClose} size="lg" title="Upload a certificate"
      description="It is used right away, in place of the current one. Uploaded certificates are not renewed automatically."
      footer={<>
        <Button onClick={onClose}>Cancel</Button>
        <Button variant="primary" type="submit" form="https-upload" icon={Upload} loading={busy} disabled={!canSubmit}>Upload and use</Button>
      </>}>
      <form id="https-upload" onSubmit={submit} className="space-y-3">
        <Tabs value={mode} onChange={setMode} tabs={[{ id: "pem", label: "PEM text or files" }, { id: "pfx", label: "PFX or P12 file" }]} />
        {mode === "pem" ? (
          <>
            <Field label="Certificate chain" hint="The server certificate first, then the intermediate certificates.">
              <Textarea rows={7} value={cert} onChange={(e) => setCert(e.target.value)} spellCheck={false} className="font-mono text-[12px]"
                placeholder="-----BEGIN CERTIFICATE-----" />
            </Field>
            <FileText label="Or open a .crt or .pem file" onFile={(f) => void loadText(f, setCert)} />
            <Field label="Private key" hint="Not protected by a password. It is stored encrypted and never shown again.">
              <Textarea rows={5} value={key} onChange={(e) => setKey(e.target.value)} spellCheck={false} className="font-mono text-[12px]"
                placeholder="-----BEGIN PRIVATE KEY-----" />
            </Field>
            <FileText label="Or open a .key file" onFile={(f) => void loadText(f, setKey)} />
          </>
        ) : (
          <div className="grid gap-3 sm:grid-cols-[minmax(0,1.4fr)_minmax(0,1fr)]">
            <Field label="Certificate file" hint="Holds the certificate, its chain, and the private key.">
              <input type="file" accept=".pfx,.p12" onChange={(e) => setFile(e.target.files?.[0] ?? null)}
                className="block w-full rounded-md border border-ink-200 bg-white text-sm text-ink-700 shadow-sm file:mr-3 file:border-0 file:border-r file:border-ink-200 file:bg-ink-50 file:px-3 file:py-2 file:text-sm file:font-medium file:text-ink-800" />
            </Field>
            <Field label="Password" hint="Used once to open the file; not stored.">
              <Input type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
            </Field>
          </div>
        )}
        <ErrorNote error={err} />
      </form>
    </Modal>
  );
}

function FileText({ label, onFile }: { label: string; onFile: (f: File | undefined) => void }) {
  return (
    <label className="-mt-1 inline-flex cursor-pointer items-center gap-1 text-[12.5px] font-medium text-brand-700 hover:underline">
      {label}
      <input type="file" accept=".pem,.crt,.cer,.key,.txt" className="hidden" onChange={(e) => { onFile(e.target.files?.[0]); e.target.value = ""; }} />
    </label>
  );
}
