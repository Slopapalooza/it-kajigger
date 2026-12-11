// Client portal: the pages a client's contacts see. Its own sign-in (an emailed link or a password) and layout; it
// talks only to /api/v1/portal.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { BookOpen, CreditCard, FileText, Inbox, LogOut, Paperclip, Plus, Receipt, Send, UserRound } from "lucide-react";
import { useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Link, Navigate, NavLink, Route, useNavigate, useParams, useSearchParams } from "react-router";
import { BrandLogo } from "@/components/BrandLogo";
import { Markdown } from "@/components/markdown";
import { Badge, Button, Card, cx, ErrorNote, Field, HelpTip, Input, Loading, Select, Textarea, type Tone } from "@/components/ui";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, timeAgo } from "@/lib/format";
import PaymentMethodPage, { FeeNotice } from "./PaymentMethod";

type Status = {
  enabled: boolean; title: string; welcome: string; logo_url: string;
  user: { contact_id: number; name: string; email: string; client_name: string; role: "user" | "manager"; has_password: boolean } | null;
  features?: { new_tickets: boolean; invoices: boolean; quotes: boolean; articles: boolean; billing: boolean };
};
type TicketRow = { id: number; number: number; subject: string; status: string; priority: string; created_at: string; updated_at: string; requester: string | null; assigned_name: string | null; last_reply_at: string | null };
type TicketDetail = TicketRow & { details: string; replies: { id: number; author_name: string; from_client: boolean; body: string; created_at: string }[]; attachments: { id: number; name: string; size: number }[] };

const statusTone: Record<string, Tone> = { new: "brand", open: "blue", on_hold: "yellow", resolved: "green", closed: "gray" };
const statusText: Record<string, string> = { new: "Received", open: "In progress", on_hold: "Waiting for you", resolved: "Resolved", closed: "Closed" };

function usePortal() {
  return useQuery({ queryKey: ["portal-status"], queryFn: () => api.get<Status>("/portal/status"), retry: false, staleTime: 30_000 });
}

function PortalFrame({ children, status }: { children: ReactNode; status: Status }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const f = status.features;
  const link = ({ isActive }: { isActive: boolean }) => cx("inline-flex items-center gap-1.5 rounded-md px-2.5 py-1.5 text-[13.5px] font-medium", isActive ? "bg-ink-100 text-ink-900" : "text-ink-600 hover:text-ink-900");
  const signOut = async () => {
    await api.post("/portal/auth/logout");
    // Forget this contact's tickets, invoices, and status so the next contact on this browser never sees them.
    qc.removeQueries({ queryKey: ["portal-status"] });
    qc.removeQueries({ queryKey: ["portal"] });
    navigate("/portal/login");
  };
  return (
    <div className="min-h-screen bg-ink-50">
      <header className="border-b border-ink-200 bg-white">
        {/* Two rows at every width: the brand and account on top, the menu below, so a longer menu never pushes the
            account controls onto a line of their own. */}
        <div className="mx-auto max-w-5xl px-4 pt-3 pb-2">
          <div className="flex items-center gap-3">
            <Link to="/portal" className="flex min-w-0 items-center gap-2.5 text-[15px] font-semibold text-ink-900">
              {status.logo_url && <BrandLogo src={status.logo_url} compact className="max-h-8 max-w-[160px] shrink-0" />}
              {/* On phones the logo stands for the title. */}
              <span className={cx("truncate", status.logo_url && "max-sm:sr-only")}>{status.title}</span>
            </Link>
            <div className="ml-auto flex shrink-0 items-center gap-1 text-[13px] text-ink-600">
              <NavLink to="/portal/account" className={link} aria-label="Your account"><UserRound className="size-4" /><span className="max-sm:hidden">{status.user?.name}</span></NavLink>
              <Button size="sm" variant="ghost" icon={LogOut} aria-label="Sign out" onClick={() => void signOut()}><span className="max-sm:hidden">Sign out</span></Button>
            </div>
          </div>
          <nav className="-ml-2.5 mt-2 flex flex-wrap gap-1">
            <NavLink to="/portal" end className={link}><Inbox className="size-4" />Requests</NavLink>
            {f?.invoices && <NavLink to="/portal/invoices" className={link}><Receipt className="size-4" />Invoices</NavLink>}
            {f?.quotes && <NavLink to="/portal/quotes" className={link}><FileText className="size-4" />Quotes</NavLink>}
            {f?.billing && <NavLink to="/portal/billing" className={link}><CreditCard className="size-4" />Payment method</NavLink>}
            {f?.articles && <NavLink to="/portal/articles" className={link}><BookOpen className="size-4" />Articles</NavLink>}
          </nav>
        </div>
      </header>
      <main className="mx-auto max-w-5xl px-4 py-6">{children}</main>
    </div>
  );
}

/** A centered card, as on the sign-in page, for the portal's closed and error states. */
function PortalNotice({ status, children }: { status?: Status; children: ReactNode }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-ink-50 p-6">
      <div className="w-full max-w-sm rounded-xl border border-ink-200 bg-white p-6 shadow-card">
        {status?.logo_url && <div className="mb-4"><BrandLogo src={status.logo_url} className="max-h-12 max-w-[200px]" /></div>}
        <h1 className="mb-3 text-xl font-semibold text-ink-900">{status?.title || "Support portal"}</h1>
        {children}
      </div>
    </div>
  );
}

function RequirePortal({ children }: { children: (s: Status) => ReactNode }) {
  const { data, isLoading, error } = usePortal();
  if (isLoading) return <div className="pt-24"><Loading /></div>;
  if (error) return <PortalNotice><ErrorNote error={error} /></PortalNotice>;
  if (!data?.enabled) return <PortalNotice status={data}><p className="text-[14px] text-ink-700">The support portal is not open.</p></PortalNotice>;
  if (!data.user) return <Navigate to="/portal/login" replace />;
  return <PortalFrame status={data}>{children(data)}</PortalFrame>;
}

export function PortalLogin() {
  const { data } = usePortal();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [usePassword, setUsePassword] = useState(false);
  const [sent, setSent] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const token = params.get("token");
  const used = useRef(false);
  useEffect(() => {
    if (!token || used.current) return;
    used.current = true;
    api.post("/portal/auth/token", { token })
      .then(async () => { qc.removeQueries({ queryKey: ["portal"] }); await qc.invalidateQueries({ queryKey: ["portal-status"] }); navigate("/portal", { replace: true }); })
      .catch((e) => setError(e));
  }, [token]); // eslint-disable-line react-hooks/exhaustive-deps
  if (data?.user) return <Navigate to="/portal" replace />;
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      if (usePassword) {
        await api.post("/portal/auth/password", { email, password });
        qc.removeQueries({ queryKey: ["portal"] });
        await qc.invalidateQueries({ queryKey: ["portal-status"] });
        navigate("/portal");
      } else {
        await api.post("/portal/auth/request", { email });
        setSent(true);
      }
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="flex min-h-screen items-center justify-center bg-ink-50 p-6">
      <div className="w-full max-w-sm rounded-xl border border-ink-200 bg-white p-6 shadow-card">
        {data?.logo_url && <div className="mb-4"><BrandLogo src={data.logo_url} className="max-h-12 max-w-[200px]" /></div>}
        <h1 className="text-xl font-semibold text-ink-900">{data?.title ?? "Support portal"}</h1>
        <p className="mt-1 mb-5 text-[13.5px] text-ink-500">{data?.welcome || "Open and follow your support requests."}</p>
        {data && !data.enabled ? (
          <p className="text-[14px] text-ink-700">The support portal is not open.</p>
        ) : token && !error ? <Loading label="Signing you in" /> : sent ? (
          <p className="text-[14px] text-ink-700">If <span className="font-medium">{email}</span> has access, a sign-in link is on its way. It works once, for 30 minutes.</p>
        ) : (
          <form onSubmit={submit} className="space-y-4">
            <Field label="Email"><Input type="email" required autoFocus value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="username" /></Field>
            {usePassword && <Field label="Password"><Input type="password" required value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" /></Field>}
            <ErrorNote error={error} />
            <Button type="submit" variant="primary" className="w-full" loading={busy}>{usePassword ? "Sign in" : "Email me a sign-in link"}</Button>
            <button type="button" className="w-full text-center text-[13px] text-brand-700 hover:underline" onClick={() => setUsePassword(!usePassword)}>
              {usePassword ? "Email me a link instead" : "Sign in with a password"}
            </button>
          </form>
        )}
      </div>
    </div>
  );
}

function Requests({ status }: { status: Status }) {
  const [which, setWhich] = useState("open");
  const { data, error, isLoading } = useQuery({ queryKey: ["portal", "tickets", which], queryFn: () => api.get<List<TicketRow>>("/portal/tickets", { status: which }) });
  return (
    <>
      <div className="mb-4 flex flex-wrap items-center gap-3">
        <h1 className="text-xl font-semibold text-ink-900">{status.user?.role === "manager" ? `${status.user.client_name} requests` : "Your requests"}</h1>
        <Select value={which} onChange={(e) => setWhich(e.target.value)} className="w-40"><option value="open">Open</option><option value="closed">Resolved</option><option value="">All</option></Select>
        {status.features?.new_tickets && <Link to="/portal/new" className="ml-auto"><Button variant="primary" icon={Plus}>New request</Button></Link>}
      </div>
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (data?.items.length ?? 0) === 0 ? (
        <Card><p className="py-6 text-center text-[13.5px] text-ink-500">No {which === "open" ? "open " : ""}requests.</p></Card>
      ) : (
        <Card pad={false}>
          <ul className="divide-y divide-ink-100">
            {data!.items.map((t) => (
              <li key={t.id}>
                <Link to={`/portal/tickets/${t.id}`} className="flex items-center gap-3 px-4 py-3 hover:bg-ink-50">
                  <span className="w-14 shrink-0 text-[13px] text-ink-500 tabular-nums">#{t.number}</span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium text-ink-900">{t.subject}</span>
                    <span className="text-[12.5px] text-ink-500">{status.user?.role === "manager" && t.requester ? `${t.requester} · ` : ""}updated {timeAgo(t.updated_at)}</span>
                  </span>
                  <Badge tone={statusTone[t.status] ?? "gray"}>{statusText[t.status] ?? t.status}</Badge>
                </Link>
              </li>
            ))}
          </ul>
        </Card>
      )}
    </>
  );
}

function NewRequest() {
  const navigate = useNavigate();
  const [form, setForm] = useState({ subject: "", details: "", priority: "medium" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const res = await api.post<{ id: number }>("/portal/tickets", form);
      navigate(`/portal/tickets/${res.id}`);
    } catch (err) {
      setError(err);
      setBusy(false);
    }
  };
  return (
    <Card title="New request">
      <form onSubmit={submit} className="space-y-4">
        <Field label="What do you need help with?" required><Input required value={form.subject} onChange={(e) => setForm({ ...form, subject: e.target.value })} autoFocus /></Field>
        <Field label="Details"><Textarea rows={6} value={form.details} onChange={(e) => setForm({ ...form, details: e.target.value })} placeholder="What happened, who is affected, and since when" /></Field>
        <Field label="How urgent is it?">
          <Select value={form.priority} onChange={(e) => setForm({ ...form, priority: e.target.value })} className="w-64">
            <option value="low">Low: whenever you can</option><option value="medium">Normal</option><option value="high">High: work is affected</option><option value="critical">Critical: work has stopped</option>
          </Select>
        </Field>
        <ErrorNote error={error} />
        <div className="flex gap-2"><Button type="submit" variant="primary" loading={busy}>Send request</Button><Link to="/portal"><Button>Cancel</Button></Link></div>
      </form>
    </Card>
  );
}

function TicketView() {
  const { id } = useParams();
  const { data: t, error, isLoading, refetch } = useQuery({ queryKey: ["portal", "ticket", id], queryFn: () => api.get<TicketDetail>(`/portal/tickets/${id}`) });
  const [body, setBody] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<unknown>(null);
  const file = useRef<HTMLInputElement>(null);
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !t) return <Loading />;
  const closed = t.status === "closed";
  const reply = async () => {
    setBusy(true);
    setErr(null);
    try {
      await api.post(`/portal/tickets/${t.id}/replies`, { body });
      setBody("");
      await refetch();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const upload = async (files: FileList | null) => {
    if (!files?.length) return;
    setBusy(true);
    setErr(null);
    try {
      for (const f of Array.from(files)) {
        const form = new FormData();
        form.append("file", f);
        await api.upload(`/portal/tickets/${t.id}/files`, form);
      }
      await refetch();
    } catch (e) {
      setErr(e);
    } finally {
      setBusy(false);
    }
  };
  const done = async () => {
    setErr(null);
    try {
      await api.post(`/portal/tickets/${t.id}/close`);
      await refetch();
    } catch (e) {
      setErr(e);
    }
  };
  return (
    <div className="space-y-4">
      <div>
        <Link to="/portal" className="text-[13px] text-ink-500 hover:text-ink-800">← Requests</Link>
        <h1 className="mt-1 flex flex-wrap items-center gap-2 text-xl font-semibold text-ink-900">{t.subject}<Badge tone={statusTone[t.status] ?? "gray"}>{statusText[t.status] ?? t.status}</Badge></h1>
        <p className="text-[13px] text-ink-500">#{t.number} · opened {timeAgo(t.created_at)}{t.assigned_name ? ` · handled by ${t.assigned_name}` : ""}</p>
      </div>
      {t.details && <Card><Markdown>{t.details}</Markdown></Card>}
      {t.replies.map((r) => (
        <div key={r.id} className={cx("rounded-xl border p-4 shadow-card", r.from_client ? "ml-8 border-sky-200 bg-sky-50/60" : "mr-8 border-ink-200 bg-white")}>
          <p className="mb-1.5 text-[12.5px] text-ink-500"><span className="font-medium text-ink-800">{r.author_name}</span> · {timeAgo(r.created_at)}</p>
          <Markdown>{r.body}</Markdown>
        </div>
      ))}
      {t.attachments.length > 0 && (
        <Card title="Files">
          <ul className="space-y-1 text-[13.5px]">
            {t.attachments.map((f) => <li key={f.id}><a href={`/api/v1/portal/files/${f.id}`} target="_blank" rel="noreferrer" className="text-brand-700 hover:underline">{f.name}</a> <span className="text-ink-400">{fmtBytes(f.size)}</span></li>)}
          </ul>
        </Card>
      )}
      {!closed && (
        <Card>
          <Textarea rows={4} value={body} onChange={(e) => setBody(e.target.value)} placeholder="Write a reply" />
          <ErrorNote error={err} />
          <div className="mt-3 flex flex-wrap items-center gap-2">
            <Button variant="primary" icon={Send} loading={busy} disabled={!body.trim()} onClick={() => void reply()}>Send reply</Button>
            <input ref={file} type="file" multiple className="hidden" onChange={(e) => { void upload(e.target.files); e.target.value = ""; }} />
            <Button icon={Paperclip} disabled={busy} onClick={() => file.current?.click()}>Attach files</Button>
            {t.status !== "resolved" && <Button variant="ghost" className="ml-auto" onClick={() => void done()}>This is resolved</Button>}
          </div>
        </Card>
      )}
      {closed && <p className="text-[13px] text-ink-500">This request is closed. Open a new one if you need more help.</p>}
    </div>
  );
}

function LinkList({ path, title, empty, render }: { path: string; title: string; empty: string; render: (row: any) => ReactNode }) {
  const { data, error, isLoading } = useQuery({ queryKey: ["portal", path], queryFn: () => api.get<List<any> & { fee_note?: string }>(path) });
  return (
    <>
      <h1 className="mb-4 text-xl font-semibold text-ink-900">{title}</h1>
      {data?.fee_note && <div className="mb-3"><FeeNotice note={data.fee_note} /></div>}
      {error ? <ErrorNote error={error} /> : isLoading ? <Loading /> : (data?.items.length ?? 0) === 0 ? <Card><p className="py-6 text-center text-[13.5px] text-ink-500">{empty}</p></Card> : (
        <Card pad={false}><ul className="divide-y divide-ink-100">{data!.items.map((row, i) => <li key={i}>{render(row)}</li>)}</ul></Card>
      )}
    </>
  );
}

const money = (n: number, c: string) => new Intl.NumberFormat(undefined, { style: "currency", currency: (c || "usd").toUpperCase() }).format(n);
const day = (v: string) => new Date(v).toLocaleDateString(undefined, { year: "numeric", month: "short", day: "numeric", timeZone: "UTC" });

// Rows show the amount in its own column on wide screens and on the second line on phones.
function Invoices() {
  return <LinkList path="/portal/invoices" title="Invoices" empty="No invoices yet." render={(i) => (
    <a href={i.url} className="flex items-center gap-3 px-4 py-3 hover:bg-ink-50">
      <span className="min-w-0 flex-1 sm:flex sm:items-center sm:gap-3">
        <span className="block font-medium text-ink-800 sm:w-28">{i.number}</span>
        <span className="block text-[13px] text-ink-500">{day(i.issue_date)} · due {day(i.due_date)}<span className="sm:hidden"> · {money(i.total, i.currency)}</span></span>
      </span>
      {Number(i.balance) > 0 ? <Badge tone={i.overdue ? "red" : "blue"}>{i.overdue ? "Overdue" : "Open"}: {money(i.balance, i.currency)}</Badge> : <Badge tone="green">Paid</Badge>}
      <span className="w-28 text-right tabular-nums max-sm:hidden">{money(i.total, i.currency)}</span>
    </a>
  )} />;
}

const quoteStatus: Record<string, [string, Tone]> = {
  sent: ["Waiting for your answer", "blue"], accepted: ["Accepted", "green"], invoiced: ["Accepted", "green"], declined: ["Declined", "gray"], expired: ["Expired", "gray"],
};

function Quotes() {
  return <LinkList path="/portal/quotes" title="Quotes" empty="No quotes yet." render={(q) => {
    const [label, tone] = quoteStatus[q.status] ?? [String(q.status).replace(/^./, (c) => c.toUpperCase()), "blue" as Tone];
    return (
      <a href={q.url} className="flex items-center gap-3 px-4 py-3 hover:bg-ink-50">
        <span className="min-w-0 flex-1 sm:flex sm:items-center sm:gap-3">
          <span className="block font-medium text-ink-800 sm:w-24 sm:shrink-0">{q.number}</span>
          <span className="block truncate text-[13px] text-ink-600 sm:text-[14px] sm:text-ink-900">{q.title}<span className="sm:hidden"> · {money(q.total, q.currency)}</span></span>
        </span>
        <Badge tone={tone}>{label}</Badge>
        <span className="w-28 text-right tabular-nums max-sm:hidden">{money(q.total, q.currency)}</span>
      </a>
    );
  }} />;
}

function Articles() {
  return <LinkList path="/portal/articles" title="Articles" empty="No articles are shared yet." render={(d) => (
    <Link to={`/portal/articles/${d.id}`} className="flex items-center gap-3 px-4 py-3 hover:bg-ink-50"><BookOpen className="size-4 text-ink-400" /><span className="flex-1 font-medium text-ink-900">{d.title}</span></Link>
  )} />;
}

function Article() {
  const { id } = useParams();
  const { data, error, isLoading } = useQuery({ queryKey: ["portal", "article", id], queryFn: () => api.get<{ title: string; content: string }>(`/portal/articles/${id}`) });
  if (error) return <ErrorNote error={error} />;
  if (isLoading || !data) return <Loading />;
  return <><Link to="/portal/articles" className="text-[13px] text-ink-500 hover:text-ink-800">← Articles</Link><h1 className="mt-1 mb-4 text-xl font-semibold text-ink-900">{data.title}</h1><Card><Markdown>{data.content}</Markdown></Card></>;
}

function Account({ status }: { status: Status }) {
  const qc = useQueryClient();
  const [pw, setPw] = useState("");
  const [msg, setMsg] = useState("");
  const [err, setErr] = useState<unknown>(null);
  const save = async (e: FormEvent) => {
    e.preventDefault();
    setErr(null);
    try {
      await api.post("/portal/me/password", { password: pw });
      setPw("");
      setMsg("Password saved. You can sign in with it next time.");
      void qc.invalidateQueries({ queryKey: ["portal-status"] });
    } catch (x) {
      setErr(new Error(errorMessage(x)));
    }
  };
  return (
    <Card title="Your account">
      <p className="text-[14px] text-ink-800">{status.user?.name} · {status.user?.email}</p>
      <p className="mb-4 text-[13px] text-ink-500">{status.user?.client_name}
        {status.user?.role === "manager" && <> · portal manager<HelpTip className="ml-1">You see every request from {status.user.client_name}, not only your own.</HelpTip></>}
      </p>
      <form onSubmit={save} className="max-w-sm space-y-3">
        <Field label={status.user?.has_password ? "Change your password" : "Set a password"} hint="Optional: you can always sign in with an emailed link. At least 12 characters.">
          <Input type="password" minLength={12} value={pw} onChange={(e) => setPw(e.target.value)} autoComplete="new-password" />
        </Field>
        <ErrorNote error={err} />
        {msg && <p className="text-[13px] text-emerald-700">{msg}</p>}
        <Button type="submit" disabled={pw.length < 12}>Save password</Button>
      </form>
    </Card>
  );
}

/** A plain "page not found" for customers. */
function PortalNotFound() {
  return (
    <Card>
      <div className="flex flex-col items-center py-12 text-center">
        <p className="text-4xl font-semibold tracking-tight text-ink-300">404</p>
        <h1 className="mt-2 text-lg font-semibold text-ink-900">Page not found</h1>
        <p className="mt-1 max-w-sm text-[13.5px] text-ink-500">The page you are looking for does not exist or has moved.</p>
        <Link to="/portal" className="mt-5"><Button>Back to your requests</Button></Link>
      </div>
    </Card>
  );
}

export function portalRoutes() {
  const wrap = (el: (s: Status) => ReactNode) => <RequirePortal>{el}</RequirePortal>;
  return (
    <>
      <Route path="/portal/login" element={<PortalLogin />} />
      <Route path="/portal" element={wrap((s) => <Requests status={s} />)} />
      <Route path="/portal/new" element={wrap(() => <NewRequest />)} />
      <Route path="/portal/tickets/:id" element={wrap(() => <TicketView />)} />
      <Route path="/portal/invoices" element={wrap(() => <Invoices />)} />
      <Route path="/portal/quotes" element={wrap(() => <Quotes />)} />
      <Route path="/portal/billing" element={wrap(() => <PaymentMethodPage />)} />
      <Route path="/portal/articles" element={wrap(() => <Articles />)} />
      <Route path="/portal/articles/:id" element={wrap(() => <Article />)} />
      <Route path="/portal/account" element={wrap((s) => <Account status={s} />)} />
      <Route path="/portal/*" element={wrap(() => <PortalNotFound />)} />
    </>
  );
}
