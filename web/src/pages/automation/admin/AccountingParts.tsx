// Accounting setup pieces: the mapping screen (chart of accounts, items, tax codes) and customer/vendor matching.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Check, CheckCheck, Link2, Plus, RefreshCcw, Search, SkipForward, Undo2 } from "lucide-react";
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Link } from "react-router";
import { SearchInput } from "@/components/table";
import { Badge, Button, Card, cx, ErrorNote, Input, Loading, Modal, Select, useDebounced, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { Segmented } from "../shared";

export type Provider = "" | "qbo" | "xero" | "qbd";
export const SYSTEM_NAMES: Record<string, string> = { qbo: "QuickBooks Online", xero: "Xero", qbd: "QuickBooks Desktop" };

export type Ref = { id: string; name: string; code?: string };
export type Entry = {
  kind: string; id: string; name: string; code?: string; type?: string; detail?: string; email?: string;
  account_id?: string; expense_account_id?: string; parent?: string; group?: string;
};
export type MapRow = {
  key: string; section: string; label: string; hint?: string; target: "item" | "account" | "tax_code" | "vendor";
  groups?: string[]; required: boolean; fallback?: string; stale?: boolean;
};
export type CheckItem = { key: string; label: string; detail?: string; done: boolean; required: boolean; tab: string };
export type Checklist = { items: CheckItem[]; ready: boolean };
export type ReviewCounts = { undecided: number; likely: number; linked: number; create: number; skipped: number };
export type CatalogSummary = { fetched_at: string | null; counts: Record<string, number>; refresh_requested: boolean };

const GROUP_LABELS: Record<string, string> = {
  income: "Income", expense: "Expenses", cogs: "Cost of goods sold", asset: "Assets", bank: "Bank accounts", card: "Credit cards",
  ar: "Accounts receivable", ap: "Accounts payable", liability: "Liabilities", equity: "Equity", other: "Other",
};

/** The accounting system's accounts, items, and tax codes, for the mapping selects. */
export function useCatalogLists(enabled: boolean) {
  const q = (kind: string) => ({
    queryKey: ["accounting", "catalog", kind], enabled, staleTime: 60_000,
    queryFn: () => api.get<{ items: Entry[] }>("/accounting/catalog", { kind }).then((r) => r.items),
  });
  const accounts = useQuery(q("account"));
  const items = useQuery(q("item"));
  const taxCodes = useQuery(q("tax_code"));
  return { accounts: accounts.data ?? [], items: items.data ?? [], taxCodes: taxCodes.data ?? [], loading: accounts.isLoading || items.isLoading || taxCodes.isLoading };
}
type Lists = ReturnType<typeof useCatalogLists>;

/** Scrolls the element with this id into view once it is on the page ("Fix it" on a waiting record). */
function useScrollTo(id: string, ready: boolean) {
  useEffect(() => {
    if (!id || !ready) return;
    const t = window.setTimeout(() => document.getElementById(id)?.scrollIntoView({ block: "center", behavior: "smooth" }), 50);
    return () => window.clearTimeout(t);
  }, [id, ready]);
}

function label(e: Entry) {
  return e.code ? `${e.code} · ${e.name}` : e.name;
}

/** "OtherCurrentAsset" (QuickBooks Desktop) reads "Other Current Asset". */
function typeLabel(t: string) {
  return t.replace(/([a-z])([A-Z])/g, "$1 $2");
}

/** Numbered charts of accounts read in number order; the rest by name. */
function byNumber(a: Entry, b: Entry) {
  if (a.code && b.code) return a.code.localeCompare(b.code, undefined, { numeric: true });
  if (a.code || b.code) return a.code ? -1 : 1;
  return a.name.localeCompare(b.name);
}

/** A select of catalog entries; accounts are grouped with the row's suggested groups first. */
function EntrySelect({ options, value, onChange, groups, placeholder }: {
  options: Entry[]; value: Ref | undefined; onChange: (r: Ref) => void; groups?: string[]; placeholder: string;
}) {
  const current = value?.id ?? "";
  const known = options.some((o) => o.id === current);
  const pick = (id: string) => {
    const e = options.find((o) => o.id === id);
    onChange(e ? { id: e.id, name: e.name, code: e.code } : { id: "", name: "" });
  };
  let body: ReactNode;
  if (groups && options.some((o) => o.group)) {
    const sorted = [...options].sort(byNumber);
    const suggested = groups.map((g) => ({ g, list: sorted.filter((o) => o.group === g) })).filter((x) => x.list.length > 0);
    const rest = sorted.filter((o) => !groups.includes(o.group ?? ""));
    body = (
      <>
        {suggested.map(({ g, list }) => (
          <optgroup key={g} label={GROUP_LABELS[g] ?? g}>{list.map((o) => <option key={o.id} value={o.id}>{label(o)}</option>)}</optgroup>
        ))}
        {rest.length > 0 && <optgroup label="Other accounts">{rest.map((o) => <option key={o.id} value={o.id}>{label(o)}{o.type ? ` (${typeLabel(o.type)})` : ""}</option>)}</optgroup>}
      </>
    );
  } else {
    body = options.map((o) => <option key={o.id} value={o.id}>{label(o)}</option>);
  }
  return (
    <Select value={current} onChange={(e) => pick(e.target.value)}>
      <option value="">{placeholder}</option>
      {current && !known && <option value={current}>{value?.name || current} (not in the latest lists)</option>}
      {body}
    </Select>
  );
}

const SECTIONS: { id: string; title: string; note: (p: Provider) => ReactNode; collapsible?: boolean }[] = [
  {
    id: "income", title: "Invoice lines",
    note: (p) => p === "xero"
      ? "Each invoice line posts to a revenue account. A line takes the most specific mapping that is set: its product, its product category, discounts, its kind of work, where the invoice came from, then the default."
      : "QuickBooks invoice lines must name an item, and the item's income account is where the line posts (shown under each choice). A line takes the most specific mapping that is set: its product, its product category, discounts, its kind of work, where the invoice came from, then the default.",
  },
  { id: "products", title: "Products", collapsible: true, note: () => "Optional. A product mapped here overrides everything above for its lines." },
  {
    id: "tax", title: "Tax rates",
    note: (p) => (
      <>
        {p === "xero" ? "Each line gets the Xero tax rate mapped to its IT-Kajigger tax rate." : p === "qbd" ? "The sales tax item applied to invoices with taxable lines." : "The tax code for each IT-Kajigger tax rate."}{" "}
        <Link to="/admin/billing/receivables#tax-rates" className="font-medium text-brand-700 hover:underline">Manage tax rates</Link>
      </>
    ),
  },
  { id: "receivables", title: "Accounts receivable", note: () => "Leave empty to use the company's default A/R account." },
  {
    id: "payments", title: "Payment deposits",
    note: (p) => p === "xero"
      ? "Where each kind of payment lands. Stripe payments usually go to a Stripe bank account in Xero, which payouts empty into the real bank account."
      : "Where each kind of payment lands. Empty means QuickBooks' Undeposited Funds. Stripe payments usually go to a \"Stripe clearing\" account, which payouts empty into the bank.",
  },
  { id: "stripe", title: "Stripe payouts", note: () => "Each payout moves the gross of its payments out of the clearing accounts above, Stripe's fees to an expense, and the net to the bank." },
  { id: "payables", title: "Purchases", note: () => "Purchases go as bills. A line takes its product category's account, then stocked parts, then part orders and purchases for a client, then the default." },
  { id: "paid_from", title: "How purchases are paid", note: () => "When a purchase is marked paid, a bill payment follows from the account its payment method pays from. Methods on terms use \"Bills paid later\"." },
];

/** The mapping screen. */
export function MappingPanel({ provider, rows, value, onChange, catalog, connected, busy, onRefresh, syncPurchases, syncPayouts, focus = "" }: {
  provider: Provider; rows: MapRow[]; value: Record<string, Ref>; onChange: (v: Record<string, Ref>) => void; catalog: CatalogSummary;
  connected: boolean; busy: boolean; onRefresh: () => void; syncPurchases: boolean; syncPayouts: boolean;
  /** A mapping key to scroll to and highlight. */
  focus?: string;
}) {
  const lists = useCatalogLists(true);
  useScrollTo(focus && rows.some((r) => r.key === focus) ? `map-${focus}` : "", !lists.loading);
  const system = SYSTEM_NAMES[provider];
  const accountName = useMemo(() => new Map(lists.accounts.map((a) => [a.id, label(a)])), [lists.accounts]);
  const set = (key: string, ref: Ref) => {
    const next = { ...value };
    if (ref.id) next[key] = ref; else delete next[key];
    onChange(next);
  };
  const fetched = catalog.fetched_at;
  const counts = catalog.counts ?? {};
  return (
    <div className="space-y-4">
      <Card title={`${system} lists`} actions={
        <Button size="sm" icon={RefreshCcw} disabled={!connected} loading={busy} onClick={onRefresh}>{provider === "qbd" ? "Read on the next run" : "Refresh"}</Button>
      }>
        <p className="text-[13px] text-ink-600">
          {fetched ? <>Read {fmtDateTime(fetched)}: {counts.account ?? 0} accounts, {counts.item ?? 0} items, {counts.tax_code ?? 0} tax codes, {counts.customer ?? 0} customers, {counts.vendor ?? 0} vendors.</>
            : provider === "qbd" ? "The lists arrive with the next QuickBooks Web Connector run." : "Not read yet. Connect, then Refresh."}
          {catalog.refresh_requested && <span className="text-amber-700"> A new read is waiting for the next Web Connector run.</span>}
        </p>
        <p className="mt-1 text-[12.5px] text-ink-500">Refresh after adding accounts, items, customers, or vendors in {system}. Mappings to something {system} no longer has are flagged and block syncing.</p>
      </Card>
      {lists.loading ? <Loading /> : SECTIONS.map((sec) => {
        const secRows = rows.filter((r) => r.section === sec.id);
        if (secRows.length === 0) return null;
        if (sec.id === "stripe" && !syncPayouts) return null;
        if ((sec.id === "payables" || sec.id === "paid_from") && !syncPurchases) return null;
        const left = secRows.filter((r) => r.required && !value[r.key]?.id).length;
        const content = (
          <div className="divide-y divide-ink-100 rounded-lg border border-ink-200">
            {secRows.map((r) => (
              <MapRowView key={r.key} row={r} value={value[r.key]} lists={lists} provider={provider} accountName={accountName} focused={r.key === focus} onChange={(ref) => set(r.key, ref)} />
            ))}
          </div>
        );
        return (
          <Card key={sec.id} title={<span className="flex items-center gap-2">{sec.title}{left > 0 && <Badge tone="yellow">{left} required</Badge>}</span>}>
            <p className="mb-3 text-[12.5px] text-ink-500">{sec.note(provider)}</p>
            {sec.collapsible && secRows.length > 6 ? (
              <details open={secRows.some((r) => r.key === focus) || undefined}>
                <summary className="cursor-pointer text-[13px] font-medium text-brand-700">{secRows.length} products, {secRows.filter((r) => value[r.key]?.id).length} mapped</summary>
                <div className="mt-2">{content}</div>
              </details>
            ) : content}
          </Card>
        );
      })}
    </div>
  );
}

function MapRowView({ row, value, lists, provider, accountName, focused, onChange }: {
  row: MapRow; value: Ref | undefined; lists: Lists; provider: Provider; accountName: Map<string, string>; focused: boolean; onChange: (r: Ref) => void;
}) {
  const system = SYSTEM_NAMES[provider];
  const options = row.target === "item" ? lists.items : row.target === "tax_code" ? lists.taxCodes : row.target === "account" ? lists.accounts : [];
  const mapped = !!value?.id;
  const stale = mapped && row.target !== "vendor" && options.length > 0 && !options.some((o) => o.id === value!.id);
  const item = row.target === "item" && mapped ? lists.items.find((i) => i.id === value!.id) : undefined;
  return (
    <div id={`map-${row.key}`} className={cx("grid scroll-mt-24 items-start gap-2 px-3 py-2.5 sm:grid-cols-[minmax(0,1fr)_minmax(0,1.15fr)]", focused && "bg-amber-50 ring-1 ring-inset ring-amber-300")}>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5 text-[13px] text-ink-800">
          {row.label}
          {row.required && !mapped && <Badge tone="yellow">Required</Badge>}
        </div>
        {row.hint && <p className="text-[12px] text-ink-500">{row.hint}</p>}
      </div>
      <div className="min-w-0">
        {row.target === "vendor" ? (
          <PartyField kind="vendor" value={value} onChange={onChange} system={system} />
        ) : (
          <EntrySelect options={options} value={value} onChange={onChange} groups={row.groups} placeholder={row.fallback ? `Not set (uses ${row.fallback})` : "Not set"} />
        )}
        {item && (provider === "qbo" || provider === "qbd") && (
          <p className="mt-0.5 text-[12px] text-ink-500">
            {item.account_id ? <>Posts to {accountName.get(item.account_id) ?? "an account not in the lists"}</> : <span className="text-amber-700">This item has no income account in {system}.</span>}
          </p>
        )}
        {(stale || (row.stale && mapped && options.length === 0)) && (
          <p className="mt-0.5 flex items-center gap-1 text-[12px] text-red-700"><AlertTriangle className="size-3.5" />Not in {system} anymore (or inactive). Choose again.</p>
        )}
      </div>
    </div>
  );
}

/** A customer or vendor chosen from the accounting system, with a search dialog. */
function PartyField({ kind, value, onChange, system }: { kind: "customer" | "vendor"; value: Ref | undefined; onChange: (r: Ref) => void; system: string }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="flex items-center gap-2">
      <span className={cx("min-w-0 flex-1 truncate text-[13px]", value?.id ? "text-ink-900" : "text-ink-400")}>{value?.id ? value.name : "Not set"}</span>
      <Button size="sm" icon={Search} onClick={() => setOpen(true)}>Choose</Button>
      {value?.id && <Button size="sm" variant="ghost" onClick={() => onChange({ id: "", name: "" })}>Clear</Button>}
      <PickPartyModal open={open} kind={kind} system={system} title={`Choose a ${system} ${kind}`} onClose={() => setOpen(false)}
        onPick={(e) => { onChange({ id: e.id, name: e.name }); setOpen(false); }} />
    </div>
  );
}

/** Searches the accounting system's customers or vendors. */
export function PickPartyModal({ open, kind, system, title, initial = "", onClose, onPick }: {
  open: boolean; kind: "customer" | "vendor"; system: string; title: ReactNode; initial?: string; onClose: () => void; onPick: (e: Entry) => void;
}) {
  const [q, setQ] = useState(initial);
  const dq = useDebounced(q, 250);
  const res = useQuery({
    queryKey: ["accounting", "catalog", kind, dq], enabled: open,
    queryFn: () => api.get<{ items: Entry[] }>("/accounting/catalog", { kind, q: dq, limit: 50 }).then((r) => r.items),
  });
  return (
    <Modal open={open} onClose={onClose} title={title} description={`From the ${system} lists IT-Kajigger last read.`}>
      <Input autoFocus value={q} placeholder={`Search ${kind}s by name, email, or code`} onFocus={(e) => e.target.select()} onChange={(e) => setQ(e.target.value)} />
      <div className="mt-3 max-h-[50vh] overflow-y-auto rounded-lg border border-ink-200">
        {res.isLoading ? <Loading /> : (res.data?.length ?? 0) === 0 ? (
          <p className="px-3 py-6 text-center text-[13px] text-ink-500">Nothing found. Refresh the lists if it was added recently.</p>
        ) : (
          <ul className="divide-y divide-ink-100">
            {res.data!.map((e) => (
              <li key={e.id}>
                <button type="button" onClick={() => onPick(e)} className="w-full px-3 py-2 text-left hover:bg-brand-50/60">
                  <div className="text-[13px] font-medium text-ink-900">{e.name}</div>
                  <div className="text-[12px] text-ink-500">{[e.email, e.code && `Account ${e.code}`, e.parent && `Under ${e.parent}`].filter(Boolean).join(" · ") || " "}</div>
                </button>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Modal>
  );
}

// ---------------------------------------------------------------- matching

type Candidate = { id: string; name: string; email?: string; score: number; reason: string; linked_to?: string };
type MatchRow = {
  local_id: number; name: string; email?: string; tax_id?: string; state: "linked" | "create" | "skipped" | "undecided";
  external_id?: string; external_name?: string; matched_by?: string; error?: string; suggestions: Candidate[];
};
type MatchList = { items: MatchRow[]; total: number; counts: ReviewCounts; rule: "create" | "wait" };

const BY: Record<string, string> = { auto: "exact match", accepted: "exact match", manual: "linked by hand", created: "created by IT-Kajigger" };

/** Links clients to customers (kind client) or vendors to vendors (kind vendor). */
export function MatchPanel({ kind, provider, onOpenSetup, focus = "" }: {
  kind: "client" | "vendor"; provider: Provider; onOpenSetup: () => void;
  /** A client or vendor id to scroll to and highlight; the list starts on "No decision", where a record waiting for its link is. */
  focus?: string;
}) {
  const qc = useQueryClient();
  const { toast, confirm } = useFeedback();
  const system = SYSTEM_NAMES[provider];
  const theirs = kind === "client" ? "customer" : "vendor";
  const ours = kind === "client" ? "client" : "vendor";
  const [state, setState] = useState<"review" | "undecided" | "linked" | "create" | "skipped" | "all">(focus ? "undecided" : "review");
  const [q, setQ] = useState("");
  const dq = useDebounced(q, 250);
  const [busy, setBusy] = useState<string | null>(null);
  const [picking, setPicking] = useState<MatchRow | null>(null);
  const list = useQuery({
    queryKey: ["accounting", "matches", kind, state, dq],
    queryFn: () => api.get<MatchList>("/accounting/matches", { kind, state, q: dq }),
  });
  useScrollTo(focus ? `match-${focus}` : "", !!list.data);
  const decide = async (key: string, items: { local_id: number; action: string; external_id?: string }[], done: string) => {
    setBusy(key);
    try {
      await api.post("/accounting/matches", { kind, items });
      toast(done);
      void qc.invalidateQueries({ queryKey: ["accounting"] });
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const acceptAll = async () => {
    if (!(await confirm({ title: `Link exact matches?`, message: `Every ${ours} with no decision whose best suggestion is the same tax ID, email, or name (apart from punctuation and Inc./LLC), and that no other ${ours} shares, is linked to it.`, confirmLabel: "Link them" }))) return;
    setBusy("accept");
    try {
      const res = await api.post<{ linked: number }>("/accounting/matches/accept", { kind });
      toast(`Linked ${res.linked} ${ours}${res.linked === 1 ? "" : "s"}`);
      void qc.invalidateQueries({ queryKey: ["accounting"] });
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  const c = list.data?.counts;
  const rule = list.data?.rule;
  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="max-w-2xl text-[13px] text-ink-600">
            <p>Link each {ours} to its existing {system} {theirs} so nothing is created twice. Suggestions come from the same tax ID, email, or a similar name. <span className="font-medium text-ink-800">Create new</span> makes a new {theirs} on the next sync; <span className="font-medium text-ink-800">Skip</span> keeps the {ours} and its records out of {system}.</p>
            {rule && (
              <p className="mt-1.5">
                {ours === "client" ? "Clients" : "Vendors"} with no decision: {rule === "create"
                  ? <>an exact match is linked by itself, a likely match waits for you, and anything else is created.</>
                  : <>nothing is sent for them until you decide.</>}{" "}
                <button type="button" className="font-medium text-brand-700 hover:underline" onClick={onOpenSetup}>Change</button>
              </p>
            )}
          </div>
          <Button icon={CheckCheck} loading={busy === "accept"} onClick={() => void acceptAll()}>Link exact matches</Button>
        </div>
        {c && (
          <div className="mt-3 flex flex-wrap gap-1.5 text-[12px]">
            <Badge tone={c.likely ? "yellow" : "gray"}>{c.likely} to review</Badge>
            <Badge>{c.undecided - c.likely} with no match</Badge>
            <Badge tone="green">{c.linked} linked</Badge>
            {c.create > 0 && <Badge tone="blue">{c.create} to create</Badge>}
            {c.skipped > 0 && <Badge>{c.skipped} skipped</Badge>}
          </div>
        )}
      </Card>
      <div className="flex flex-wrap items-center gap-2">
        <Segmented value={state} onChange={setState} label="Show" options={[
          { value: "review", label: "To review" }, { value: "undecided", label: "No decision" }, { value: "linked", label: "Linked" },
          { value: "create", label: "Create new" }, { value: "skipped", label: "Skipped" }, { value: "all", label: "All" },
        ]} />
        <SearchInput value={q} onChange={setQ} placeholder={`Search ${ours}s`} className="w-64" />
      </div>
      {list.error ? <ErrorNote error={list.error} /> : list.isLoading ? <Loading /> : (list.data?.items.length ?? 0) === 0 ? (
        <Card><p className="py-4 text-center text-[13px] text-ink-500">{state === "review" ? `Nothing to review. Every ${ours} with a likely match is decided.` : "None."}</p></Card>
      ) : (
        <Card pad={false}>
          <ul className="divide-y divide-ink-100">
            {list.data!.items.map((r) => (
              <li key={r.local_id} id={`match-${r.local_id}`} className={cx("grid scroll-mt-24 gap-3 px-4 py-3 lg:grid-cols-[minmax(0,0.9fr)_minmax(0,1.4fr)]", String(r.local_id) === focus && "bg-amber-50")}>
                <div className="min-w-0">
                  <div className="truncate text-[13.5px] font-medium text-ink-900">{r.name}</div>
                  <div className="truncate text-[12px] text-ink-500">{[r.email, r.tax_id && `Tax ID ${r.tax_id}`].filter(Boolean).join(" · ") || " "}</div>
                </div>
                <div className="min-w-0 space-y-1.5">
                  {r.state === "linked" && (
                    <Decided icon={<Check className="size-4 text-emerald-600" />} text={<>Linked to <span className="font-medium text-ink-900">{r.external_name || r.external_id}</span>{r.matched_by && <span className="text-ink-500"> · {BY[r.matched_by] ?? r.matched_by}</span>}</>}
                      action={<Button size="sm" variant="ghost" icon={Undo2} loading={busy === `clear${r.local_id}`} onClick={() => void (async () => {
                        if (!(await confirm({ title: "Unlink?", message: `Records already sent stay with ${r.external_name}. The next record for ${r.name} follows the rule for ${ours}s with no decision.`, confirmLabel: "Unlink" }))) return;
                        await decide(`clear${r.local_id}`, [{ local_id: r.local_id, action: "clear" }], "Unlinked");
                      })()}>Unlink</Button>} />
                  )}
                  {(r.state === "skipped" || r.state === "create") && (
                    <Decided icon={r.state === "skipped" ? <SkipForward className="size-4 text-ink-400" /> : <Plus className="size-4 text-blue-600" />}
                      text={r.state === "skipped" ? `Skipped: never sent to ${system}` : `A new ${system} ${theirs} is created on the next sync`}
                      action={<Button size="sm" variant="ghost" icon={Undo2} loading={busy === `clear${r.local_id}`} onClick={() => void decide(`clear${r.local_id}`, [{ local_id: r.local_id, action: "clear" }], "Decision cleared")}>Undo</Button>} />
                  )}
                  {r.error && <p className="text-[12.5px] text-red-700">{r.error}</p>}
                  {(r.state === "undecided" || r.state === "create") && r.suggestions.map((s, i) => (
                    <div key={s.id} className={cx("flex items-center justify-between gap-2 rounded-md border px-2.5 py-1.5", i === 0 && s.score >= 80 ? "border-amber-300 bg-amber-50/60" : "border-ink-200")}>
                      <div className="min-w-0 text-[13px]">
                        <span className="font-medium text-ink-900">{s.name}</span>
                        <span className="text-ink-500"> · {s.reason}{s.email ? ` · ${s.email}` : ""}</span>
                        {s.linked_to && <span className="text-amber-700"> · already linked to {s.linked_to}</span>}
                      </div>
                      <Button size="sm" icon={Link2} loading={busy === `link${r.local_id}${s.id}`}
                        onClick={() => void decide(`link${r.local_id}${s.id}`, [{ local_id: r.local_id, action: "link", external_id: s.id }], `Linked ${r.name} to ${s.name}`)}>Link</Button>
                    </div>
                  ))}
                  {r.state === "undecided" && (
                    <div className="flex flex-wrap gap-1.5">
                      {r.suggestions.length === 0 && <span className="self-center text-[12.5px] text-ink-500">No likely match in {system}.</span>}
                      <Button size="sm" icon={Search} onClick={() => setPicking(r)}>Choose…</Button>
                      <Button size="sm" icon={Plus} loading={busy === `create${r.local_id}`} onClick={() => void decide(`create${r.local_id}`, [{ local_id: r.local_id, action: "create" }], `${r.name} will be created in ${system}`)}>Create new</Button>
                      <Button size="sm" variant="ghost" icon={SkipForward} loading={busy === `skip${r.local_id}`} onClick={() => void decide(`skip${r.local_id}`, [{ local_id: r.local_id, action: "skip" }], `${r.name} is skipped`)}>Skip</Button>
                    </div>
                  )}
                </div>
              </li>
            ))}
          </ul>
          {list.data!.total > list.data!.items.length && <p className="border-t border-ink-100 px-4 py-2 text-[12px] text-ink-500">Showing {list.data!.items.length} of {list.data!.total}. Search to narrow it.</p>}
        </Card>
      )}
      <PickPartyModal open={!!picking} kind={theirs} system={system} initial={picking?.name ?? ""} key={picking?.local_id ?? 0}
        title={picking ? `Link ${picking.name} to a ${system} ${theirs}` : ""} onClose={() => setPicking(null)}
        onPick={(e) => { const r = picking!; setPicking(null); void decide(`link${r.local_id}${e.id}`, [{ local_id: r.local_id, action: "link", external_id: e.id }], `Linked ${r.name} to ${e.name}`); }} />
    </div>
  );
}

function Decided({ icon, text, action }: { icon: ReactNode; text: ReactNode; action: ReactNode }) {
  return (
    <div className="flex items-center justify-between gap-2">
      <span className="flex min-w-0 items-center gap-1.5 text-[13px] text-ink-700">{icon}<span className="min-w-0">{text}</span></span>
      {action}
    </div>
  );
}
