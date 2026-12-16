// Inline fix actions for one alert: acknowledge, resolve, and create (or open) its ticket.
import { Check, CheckCheck, Ticket } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Button, useFeedback } from "@/components/ui";
import { useCan, useInvalidate, useScope } from "@/lib/scope";
import { alertAck, alertResolve, alertTicket, errorMessage } from "./actions";
import type { Alert } from "./types";

function useAlertRun() {
  const invalidate = useInvalidate();
  const { toast } = useFeedback();
  const [busy, setBusy] = useState<string | null>(null);
  const run = async (name: string, fn: () => Promise<unknown>, done: string) => {
    setBusy(name);
    try {
      await fn();
      toast(done);
      invalidate("list", "rmm-", "nav-counts", "dashboard");
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
    }
  };
  return { busy, run };
}

export function TicketLink({ alert }: { alert: Alert }) {
  const scope = useScope();
  if (!alert.ticket_id) return null;
  return (
    <Link to={scope.forClient(alert.client_id, `/tickets/${alert.ticket_id}`)} className="inline-flex items-center gap-1 font-medium whitespace-nowrap text-brand-700 tabular-nums hover:underline">
      <Ticket className="size-3.5" />#{alert.ticket_number ?? alert.ticket_id}
    </Link>
  );
}

/** The alert's ticket: a link when one exists, otherwise a button that creates it. `full` keeps the whole label at
 * every width (outside a table). */
export function AlertTicket({ alert, full }: { alert: Alert; full?: boolean }) {
  // POST /rmm/alerts/{id}/ticket needs tickets.edit, not devices.manage like acknowledge and resolve.
  const canWrite = useCan("tickets.edit");
  const { busy, run } = useAlertRun();
  if (alert.ticket_id) return <TicketLink alert={alert} />;
  if (!canWrite) return <span className="text-ink-300">—</span>;
  return (
    <Button size="sm" icon={Ticket} loading={busy === "ticket"} onClick={() => void run("ticket", () => alertTicket(alert.id), "Ticket created")}>
      {full ? "Create ticket" : <><span className="max-[1399px]:hidden">Create ticket</span><span className="min-[1400px]:hidden">Ticket</span></>}
    </Button>
  );
}

/** Acknowledge and resolve buttons. `wrap` lets them flow with their neighbors in a card; table cells keep them on one line. */
export function AlertActions({ alert, wrap }: { alert: Alert; wrap?: boolean }) {
  const canWrite = useCan("devices.manage");
  const { busy, run } = useAlertRun();
  if (!canWrite) return null;
  return (
    <div className={wrap ? "contents" : "flex items-center justify-end gap-1.5"}>
      {alert.status === "open" && (
        <Button size="sm" icon={Check} title="Acknowledge" aria-label="Acknowledge" loading={busy === "ack"} disabled={!!busy} onClick={() => void run("ack", () => alertAck(alert.id), "Alert acknowledged")}>
          {/* In a table the label is dropped below 1400px so every action stays visible at 1280px. */}
          <span className={wrap ? undefined : "max-[1399px]:hidden"}>Acknowledge</span>
        </Button>
      )}
      {alert.status !== "resolved" && (
        <Button size="sm" icon={CheckCheck} title="Resolve" aria-label="Resolve" loading={busy === "resolve"} disabled={!!busy} onClick={() => void run("resolve", () => alertResolve(alert.id), "Alert resolved")}>
          {/* Below 1280px it is an icon too, so it stays in view at 1024px. */}
          <span className={wrap ? undefined : "max-xl:hidden"}>Resolve</span>
        </Button>
      )}
    </div>
  );
}
