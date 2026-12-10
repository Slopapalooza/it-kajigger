// Small billing markers shown on the ticket page: which replies have been billed, and how much time has not.
import { Link } from "react-router";
import { Badge } from "@/components/ui";
import { fmtMinutes } from "@/lib/format";
import { useScope } from "@/lib/scope";

/** "Billed" tag on a reply whose time is on an invoice. Links to that invoice. */
export function BilledTag({ invoiceId }: { invoiceId: number }) {
  const scope = useScope();
  return (
    <Link to={scope.to(`/invoices/${invoiceId}`)} title="This time is on an invoice. Open the invoice." className="inline-flex">
      <Badge tone="green">Billed</Badge>
    </Link>
  );
}

/** Unbilled part of a ticket's time, shown under the total when some of it has already been invoiced. */
export function UnbilledTime({ ticket }: { ticket: { minutes_total: number; minutes_unbilled?: number; billable?: boolean } }) {
  const unbilled = ticket.minutes_unbilled;
  if (unbilled === undefined || unbilled === null || !ticket.minutes_total || unbilled === ticket.minutes_total) return null;
  return (
    <p className="mt-1 text-[12.5px] text-ink-500">
      {unbilled > 0
        ? <><span className="font-medium text-ink-700 tabular-nums">{fmtMinutes(unbilled)}</span> not billed yet; {fmtMinutes(ticket.minutes_total - unbilled)} already invoiced.</>
        : "All of this time has been invoiced."}
    </p>
  );
}
