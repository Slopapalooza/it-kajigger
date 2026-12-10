// Public quote page. No sign-in: the key in the URL is the credential, as with the emailed link. The client reads the
// quote and accepts it (typing their name) or declines it.
import { useQuery } from "@tanstack/react-query";
import { CheckCircle2, Printer, XCircle } from "lucide-react";
import { useState } from "react";
import { useParams } from "react-router";
import { BrandLogo } from "@/components/BrandLogo";
import { Button, Input, Loading, Textarea } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";

type Item = { description: string; quantity: number; unit_price: number; amount: number; tax_amount: number; unit: string | null };
type PublicQuote = {
  quote: {
    display_number: string; title: string; status: string; issue_date: string; expires_on: string | null; currency: string; client_name: string; contact_name: string | null;
    intro: string | null; terms: string | null; subtotal: number; tax_total: number; total: number; accepted_at: string | null; accepted_by: string | null;
    declined_at: string | null; expired: boolean; items: Item[];
  };
  company: { name?: string; phone?: string; email?: string; website?: string; address?: string; logo_url?: string } | null;
};

const day = (v: string) => new Date(v).toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });

export default function QuoteView() {
  const { key } = useParams();
  const { data, error, isLoading, refetch } = useQuery({ queryKey: ["public-quote", key], queryFn: () => api.get<PublicQuote>(`/public/quotes/${key}`), retry: false });
  const [mode, setMode] = useState<"" | "accept" | "decline">("");
  const [name, setName] = useState("");
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  if (isLoading) return <div className="pt-24"><Loading /></div>;
  if (error || !data) return <div className="mx-auto max-w-lg p-10 text-center text-ink-600">This quote link is not valid. Ask your IT provider to send it again.</div>;
  const q = data.quote;
  const money = (n: number) => new Intl.NumberFormat(undefined, { style: "currency", currency: (q.currency || "usd").toUpperCase() }).format(n);
  const open = q.status === "sent" && !q.expired;
  const answer = async () => {
    setBusy(true);
    setErr("");
    try {
      await api.post(`/public/quotes/${key}/${mode}`, mode === "accept" ? { name } : { reason });
      setMode("");
      await refetch();
    } catch (e) {
      setErr(errorMessage(e));
    } finally {
      setBusy(false);
    }
  };
  return (
    <div className="min-h-screen bg-ink-50 px-4 py-8 print:bg-white print:p-0">
      <div className="mx-auto max-w-3xl rounded-xl border border-ink-200 bg-white p-6 shadow-card sm:p-10 print:border-0 print:shadow-none">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            {data.company?.logo_url && <div className="mb-3"><BrandLogo src={data.company.logo_url} alt={data.company.name ?? ""} className="max-h-14 max-w-[220px]" /></div>}
            <p className="text-lg font-semibold text-ink-900">{data.company?.name ?? "Quote"}</p>
            {data.company?.address && <p className="text-[13px] whitespace-pre-line text-ink-500">{data.company.address}</p>}
            {(data.company?.phone || data.company?.email) && <p className="text-[13px] text-ink-500">{[data.company?.phone, data.company?.email].filter(Boolean).join(" · ")}</p>}
          </div>
          {/* Right-aligned beside the company on wide screens; under it, left-aligned, on phones. */}
          <div className="sm:text-right">
            <p className="text-2xl font-semibold tracking-tight text-ink-900">Quote {q.display_number}</p>
            <p className="text-[13px] text-ink-500">{day(q.issue_date)}{q.expires_on ? ` · valid until ${day(q.expires_on)}` : ""}</p>
          </div>
        </div>
        <div className="mt-6">
          <p className="text-[12px] font-semibold tracking-wide text-ink-500 uppercase">Prepared for</p>
          <p className="text-ink-900">{q.contact_name ? `${q.contact_name}, ` : ""}{q.client_name}</p>
        </div>
        <h1 className="mt-6 text-xl font-semibold text-ink-900">{q.title}</h1>
        {q.intro && <p className="mt-2 text-[14px] whitespace-pre-line text-ink-700">{q.intro}</p>}
        <table className="mt-5 w-full text-[14px]">
          <thead><tr className="border-b border-ink-200 text-left text-[11px] font-semibold tracking-wider text-ink-500 uppercase"><th className="py-2 pr-2">Description</th><th className="px-2 py-2 text-right sm:px-3">Qty</th><th className="px-2 py-2 text-right sm:px-3">Price</th><th className="py-2 pl-2 text-right sm:pl-3">Amount</th></tr></thead>
          <tbody>
            {q.items.map((it, i) => (
              <tr key={i} className="border-b border-ink-100">
                <td className="py-2 pr-2 whitespace-pre-line">{it.description}</td>
                <td className="px-2 py-2 text-right tabular-nums sm:px-3">{Number(it.quantity)}{it.unit ? ` ${it.unit}` : ""}</td>
                <td className="px-2 py-2 text-right whitespace-nowrap tabular-nums sm:px-3">{money(it.unit_price)}</td>
                <td className="py-2 pl-2 text-right whitespace-nowrap tabular-nums sm:pl-3">{money(it.amount)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        <div className="mt-3 ml-auto w-64 space-y-1 text-[14px]">
          <div className="flex justify-between"><span className="text-ink-600">Subtotal</span><span className="tabular-nums">{money(q.subtotal)}</span></div>
          {Number(q.tax_total) > 0 && <div className="flex justify-between"><span className="text-ink-600">Tax</span><span className="tabular-nums">{money(q.tax_total)}</span></div>}
          <div className="flex justify-between border-t border-ink-200 pt-1 text-base font-semibold"><span>Total</span><span className="tabular-nums">{money(q.total)}</span></div>
        </div>
        {q.terms && <p className="mt-6 text-[13px] whitespace-pre-line text-ink-600">{q.terms}</p>}

        <div className="mt-8 border-t border-ink-200 pt-6 print:hidden">
          {q.accepted_at ? (
            <p className="flex items-start gap-2 text-emerald-700"><CheckCircle2 className="mt-0.5 size-5 shrink-0" />Accepted by {q.accepted_by} on {day(q.accepted_at)}. Thank you.</p>
          ) : q.declined_at ? (
            <p className="flex items-start gap-2 text-ink-600"><XCircle className="mt-0.5 size-5 shrink-0" />Declined on {day(q.declined_at)}.</p>
          ) : q.expired ? (
            <p className="text-ink-600">This quote has expired. Ask your IT provider for a new one.</p>
          ) : open && mode === "accept" ? (
            <div className="max-w-md space-y-3">
              <p className="text-[14px] text-ink-700">Type your name to accept this quote for {money(q.total)}.</p>
              <Input value={name} onChange={(e) => setName(e.target.value)} placeholder="Your full name" autoFocus />
              {err && <p className="text-[13px] text-red-700">{err}</p>}
              <div className="flex gap-2"><Button variant="primary" loading={busy} disabled={name.trim().length < 2} onClick={() => void answer()}>Accept quote</Button><Button onClick={() => setMode("")}>Cancel</Button></div>
            </div>
          ) : open && mode === "decline" ? (
            <div className="max-w-md space-y-3">
              <Textarea rows={3} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Anything we should know (optional)" />
              {err && <p className="text-[13px] text-red-700">{err}</p>}
              <div className="flex gap-2"><Button loading={busy} onClick={() => void answer()}>Decline quote</Button><Button variant="ghost" onClick={() => setMode("")}>Cancel</Button></div>
            </div>
          ) : open ? (
            <div className="flex flex-wrap gap-2">
              <Button variant="primary" icon={CheckCircle2} onClick={() => setMode("accept")}>Accept</Button>
              <Button icon={XCircle} onClick={() => setMode("decline")}>Decline</Button>
              <Button variant="ghost" icon={Printer} onClick={() => window.print()}>Print</Button>
            </div>
          ) : null}
        </div>
      </div>
    </div>
  );
}
