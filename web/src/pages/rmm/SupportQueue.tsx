// "Waiting for support" on Remote sessions: people who entered a support code, with Connect; and the codes nobody has
// entered yet (docs/remote-access.md "Remote support").
import { ChevronDown, ChevronRight, Headset } from "lucide-react";
import { useState } from "react";
import { Link } from "react-router";
import { Button, Card, useFeedback } from "@/components/ui";
import { errorMessage } from "@/lib/api";
import { fmtDateTime, timeAgo } from "@/lib/format";
import { useInvalidate, useScope } from "@/lib/scope";
import { SupportConnectButton, SupportWhoDetails } from "./SupportCodeDialog";
import { cancelSupport, isSupportEntered, supportWho, useSupportRequests, type SupportRequest } from "./support";

export function SupportQueue() {
  const scope = useScope();
  const entered = useSupportRequests({ state: "entered", limit: 50, ...scope.query });
  const codes = useSupportRequests({ state: "code", limit: 100, ...scope.query });
  const [showCodes, setShowCodes] = useState(false);
  const waiting = entered.data?.items ?? [];
  const open = (codes.data?.items ?? []).filter((c) => !c.code_expired);
  if (!waiting.length && !open.length) return null;
  return (
    <Card
      className="mb-4"
      title={<span className="flex items-center gap-2"><Headset className="size-4 text-ink-500" />Waiting for support</span>}
      help="People who entered a support code in ITKJ Remote Support. Connect, and they accept on their screen. A request nobody connects to ends after the waiting time set under Remote access; the code then works again until it expires."
      pad={false}
    >
      {waiting.length === 0 ? (
        <p className="px-4 py-3 text-sm text-ink-500">Nobody is waiting.</p>
      ) : (
        <ul className="divide-y divide-ink-100">
          {waiting.map((r) => <WaitingRow key={r.id} request={r} />)}
        </ul>
      )}
      {open.length > 0 && (
        <div className="border-t border-ink-100">
          <button type="button" onClick={() => setShowCodes((v) => !v)} className="flex w-full items-center gap-1.5 px-4 py-2 text-left text-[13px] font-medium text-ink-600 hover:bg-ink-50">
            {showCodes ? <ChevronDown className="size-4" /> : <ChevronRight className="size-4" />}
            {open.length === 1 ? "1 code not entered yet" : `${open.length} codes not entered yet`}
          </button>
          {showCodes && (
            <ul className="divide-y divide-ink-100 border-t border-ink-100">
              {open.map((c) => <CodeRow key={c.id} request={c} />)}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

function WaitingRow({ request: r }: { request: SupportRequest }) {
  const scope = useScope();
  return (
    <li className="flex flex-wrap items-start justify-between gap-3 px-4 py-3">
      <div className="min-w-0">
        <SupportWhoDetails request={r} />
        <div className="mt-0.5 text-[12.5px] text-ink-500">
          Code by {r.created_by_name}
          {r.client_name && !scope.clientId ? ` for ${r.client_name}` : ""}
          {r.ticket_id ? <> on <Link to={scope.to(`/tickets/${r.ticket_id}`)} className="text-brand-700 hover:underline">ticket #{r.ticket_number}</Link></> : null}
          {r.note ? `: ${r.note}` : ""}
        </div>
      </div>
      <div className="flex items-center gap-2">
        <SupportConnectButton request={r} size="sm" />
        <EndButton request={r} />
      </div>
    </li>
  );
}

function CodeRow({ request: r }: { request: SupportRequest }) {
  return (
    <li className="flex flex-wrap items-center justify-between gap-3 px-4 py-2 text-sm">
      <div className="min-w-0">
        <span className="text-ink-900">{r.for_name || "Anyone"}</span>
        <span className="text-ink-500"> · {r.code_digits} digits, by {r.created_by_name} {timeAgo(r.created_at)}, works until {fmtDateTime(r.code_expires_at)}</span>
        {r.note && <span className="text-ink-500"> · {r.note}</span>}
      </div>
      <EndButton request={r} />
    </li>
  );
}

function EndButton({ request: r }: { request: SupportRequest }) {
  const { toast, confirm } = useFeedback();
  const invalidate = useInvalidate();
  const entered = isSupportEntered(r);
  const end = async () => {
    if (!(await confirm({
      title: entered ? `End remote support for ${supportWho(r)}?` : "Cancel this code?",
      message: entered ? "The session closes, and the code stops working. To help them again, make a new code." : "Nobody can use it any more.",
      confirmLabel: entered ? "End" : "Cancel code", danger: entered,
    }))) return;
    try {
      await cancelSupport(r.id);
      invalidate("rmm-support", "list");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return <Button size="sm" onClick={() => void end()}>{entered ? "End" : "Cancel"}</Button>;
}
