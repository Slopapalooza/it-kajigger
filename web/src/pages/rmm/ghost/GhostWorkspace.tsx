// The Ghost Shell workspace: /devices/:id/ghost. A dark band says which device, who is signed in there, and which
// account the work runs as; below it, IT-Kajigger's own panels and the terminal.
import { useQuery } from "@tanstack/react-query";
import {
  Activity, ChartPie, ChevronLeft, Clock, Cpu, FileStack, FolderTree, Ghost, Printer, ScrollText, ShieldCheck, SlidersHorizontal, SquareTerminal, Ticket, TriangleAlert, type LucideIcon,
} from "lucide-react";
import { Fragment, useState, type ReactNode } from "react";
import { Link, useParams, useSearchParams } from "react-router";
import { Button, cx, EmptyState, ErrorNote, Loading, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useInvalidate, useScope } from "@/lib/scope";
import { fmtLeft, PANEL_LABEL, useEligibility, type Panel, type Workspace } from "./api";
import ChangesPanel, { useOperations } from "./ChangesPanel";
import EventsPanel from "./EventsPanel";
import FilesPanel from "./FilesPanel";
import PrintersPanel from "./PrintersPanel";
import ProcessesPanel from "./ProcessesPanel";
import RegistryPanel from "./RegistryPanel";
import ServicesPanel from "./ServicesPanel";
import SpacePanel from "./SpacePanel";
import TerminalPanel from "./TerminalPanel";

const PANEL_ICON: Record<Panel, LucideIcon> = { events: ScrollText, services: SlidersHorizontal, printers: Printer, processes: Cpu, registry: FolderTree, files: FileStack };
/** Disk space is part of what the Files panel's permission allows, so it is a view of its own and no panel of a policy. */
type View = Panel | "space" | "terminal" | "changes";

export default function GhostWorkspace() {
  const { id: idParam } = useParams();
  const deviceId = Number(idParam);
  const scope = useScope();
  const eligibility = useEligibility(deviceId);
  const wsId = eligibility.data?.open?.id;
  const ws = useQuery({
    queryKey: ["ghost-workspace", wsId],
    queryFn: () => api.get<Workspace>(`/rmm/ghost/${wsId}`),
    enabled: !!wsId,
    refetchInterval: 10_000,
    initialData: eligibility.data?.open ?? undefined,
  });
  const [closedView, setClosedView] = useState<Workspace | null>(null);

  if (eligibility.isLoading) return <Loading label="Opening Ghost Shell" />;
  if (eligibility.error) return <ErrorNote error={eligibility.error} />;
  const current = ws.data ?? closedView;
  if (!current) {
    return (
      <EmptyState
        icon={Ghost}
        title="No Ghost Shell workspace is open on this device"
        action={<Link to={scope.to(`/devices/${deviceId}`)}><Button icon={ChevronLeft}>Back to the device</Button></Link>}
      >
        Open one from the device page with the Ghost Shell button.
      </EmptyState>
    );
  }
  return <WorkspaceView ws={current} onClosed={setClosedView} />;
}

function WorkspaceView({ ws, onClosed }: { ws: Workspace; onClosed: (w: Workspace) => void }) {
  const scope = useScope();
  const invalidate = useInvalidate();
  const { toast, confirm } = useFeedback();
  const [sp, setSp] = useSearchParams();
  const views: View[] = [...ws.read, ...(ws.read.includes("files") ? ["space" as const] : []), ...(ws.terminal ? ["terminal" as const] : []), "changes"];
  const view = (views as string[]).includes(sp.get("panel") ?? "") ? (sp.get("panel") as View) : views[0]!;
  const ops = useOperations(ws.id);
  const closed = !!ws.closed_at || ws.state === "closed" || ws.state === "failed";
  const user = ws.last_user ? ws.last_user.split("\\").pop() : null;

  const renew = async () => {
    try {
      await api.post(`/rmm/ghost/${ws.id}/renew`);
      invalidate("ghost-workspace", "ghost-eligibility");
      toast("Workspace renewed");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  const end = async () => {
    if (!(await confirm({ title: "End this Ghost Shell workspace?", message: "The grant on the device ends now, and any terminal stops. Changes already made stay made.", confirmLabel: "End workspace" }))) return;
    try {
      const after = await api.post<Workspace>(`/rmm/ghost/${ws.id}/close`);
      onClosed(after);
      invalidate("ghost-workspace", "ghost-eligibility", "ghost-workspaces");
      toast("Workspace ended");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };

  const panel: Record<View, ReactNode> = {
    events: <EventsPanel ws={ws} />, services: <ServicesPanel ws={ws} />, printers: <PrintersPanel ws={ws} />, processes: <ProcessesPanel ws={ws} />,
    registry: <RegistryPanel ws={ws} />,
    files: <FilesPanel ws={ws} />, space: <SpacePanel ws={ws} />,
    terminal: <TerminalPanel ws={ws} />, changes: <ChangesPanel ws={ws} />,
  };

  return (
    <div>
      <Link to={scope.to(`/devices/${ws.device_id}`)} className="mb-2 inline-flex items-center gap-1 text-[13px] font-medium text-ink-500 hover:text-ink-800">
        <ChevronLeft className="size-3.5" />{ws.device_name}
      </Link>
      <section aria-label="Ghost Shell workspace" className="mb-4 flex flex-wrap items-center gap-x-5 gap-y-3 rounded-xl bg-ink-900 px-5 py-3 text-ink-100">
        <span className="flex size-10 shrink-0 items-center justify-center rounded-[10px] bg-[#2e1f5e] text-violet-300"><Ghost className="size-[22px]" /></span>
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1 text-base font-semibold text-white">
            Ghost Shell · {ws.device_name}
            <StatePill ws={ws} />
          </div>
          <div className="mt-0.5 text-[12.5px] text-ink-300">
            {[ws.client_name, ws.os, user ? `${user} is signed in` : null].filter(Boolean).join(" · ")}
          </div>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          {!closed && <Pill icon={Clock}>{fmtLeft(ws.seconds_left)}</Pill>}
          {ws.ticket_number && <Pill icon={Ticket}>#{ws.ticket_number}</Pill>}
          <Pill icon={ShieldCheck}>Runs as SYSTEM</Pill>
          {!closed && ws.is_mine && (
            <>
              <Button size="sm" className="border-white/20 bg-transparent text-ink-100 shadow-none hover:bg-white/10 hover:text-white" onClick={() => void renew()}>Renew</Button>
              <Button size="sm" className="border-red-200 bg-red-50 text-red-800 shadow-none hover:bg-red-100" onClick={() => void end()}>End</Button>
            </>
          )}
        </div>
      </section>

      {closed ? (
        <div className="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-ink-200 bg-white px-4 py-3 text-[13px]">
          <TriangleAlert className="size-4 text-ink-500" />
          <span className="flex-1">This workspace is closed{ws.close_reason ? `: ${ws.close_reason}` : ""}. {ws.error ?? ""}</span>
          <Link to={scope.to(`/devices/${ws.device_id}`)}><Button size="sm">Back to the device</Button></Link>
        </div>
      ) : ws.state === "reconnecting" || !ws.online ? (
        <div className="mb-4 flex items-center gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-4 py-2.5 text-[13px] text-amber-900">
          <TriangleAlert className="size-4" />The device is offline or reconnecting. The workspace stays open; panels work again when the device is back.
        </div>
      ) : null}

      {!closed && (
        <div className="flex flex-wrap items-start gap-4">
          <nav aria-label="Ghost Shell panels" className="flex flex-[1_1_100%] flex-row overflow-x-auto rounded-xl border border-ink-200 bg-white py-1.5 shadow-card md:max-w-[228px] md:flex-[0_0_228px] md:flex-col">
            <NavHeading>Host tools</NavHeading>
            {/* Events has nothing to change, so it is never marked read only. */}
            {ws.read.map((p) => (
              <Fragment key={p}>
                <NavItem icon={PANEL_ICON[p]} active={view === p} onClick={() => setSp({ panel: p })} hint={p === "events" || ws.write.includes(p) ? undefined : "read only"}>{PANEL_LABEL[p]}</NavItem>
                {p === "files" && <NavItem icon={ChartPie} active={view === "space"} onClick={() => setSp({ panel: "space" })} hint={ws.write.includes("files") ? undefined : "read only"}>Disk space</NavItem>}
              </Fragment>
            ))}
            {ws.terminal && (
              <>
                <NavHeading>Shell</NavHeading>
                <NavItem icon={SquareTerminal} active={view === "terminal"} onClick={() => setSp({ panel: "terminal" })} hint="SYSTEM">Terminal</NavItem>
              </>
            )}
            <NavHeading>This workspace</NavHeading>
            <NavItem icon={Activity} active={view === "changes"} onClick={() => setSp({ panel: "changes" })} hint={ops.data?.total ? String(ops.data.total) : undefined}>Changes and results</NavItem>
          </nav>
          <div className="min-w-0 flex-[999_1_560px]">{ws.is_mine ? panel[view] : <EmptyState title={`${ws.technician} holds this workspace`}>Only the technician who opened a workspace works in it.</EmptyState>}</div>
        </div>
      )}
    </div>
  );
}

function StatePill({ ws }: { ws: Workspace }) {
  const ready = ws.state === "ready" && ws.online;
  const label = ws.closed_at ? "Closed" : ws.state === "failed" ? "Failed" : ready ? "Ready" : ws.state === "requested" ? "Starting" : "Reconnecting";
  return (
    <span className="inline-flex h-7 items-center gap-1.5 rounded-full bg-white/10 px-2.5 text-[12.5px] font-normal text-ink-100">
      <span className={cx("size-[7px] rounded-full", ready ? "bg-emerald-400" : ws.closed_at ? "bg-ink-400" : "bg-amber-400")} />{label}
    </span>
  );
}

function Pill({ icon: Icon, children }: { icon?: LucideIcon; children: ReactNode }) {
  return (
    <span className="inline-flex h-7 items-center gap-1.5 rounded-full bg-white/10 px-2.5 text-[12.5px] whitespace-nowrap text-ink-100">
      {Icon && <Icon className="size-3.5 text-violet-300" />}{children}
    </span>
  );
}

function NavHeading({ children }: { children: ReactNode }) {
  return <div className="hidden px-4 pt-3 pb-1 text-[10.5px] font-semibold tracking-[0.09em] text-brand-700 uppercase md:block">{children}</div>;
}

function NavItem({ icon: Icon, active, onClick, hint, children }: { icon: LucideIcon; active: boolean; onClick: () => void; hint?: string; children: ReactNode }) {
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? "page" : undefined}
      className={cx(
        "relative flex shrink-0 items-center gap-2.5 px-4 py-[7px] text-left text-[13.5px] whitespace-nowrap",
        active ? "bg-brand-50 font-semibold text-brand-800 before:absolute before:inset-y-1 before:left-0 before:w-[3px] before:rounded-r before:bg-brand-600" : "text-ink-700 hover:bg-ink-50",
      )}
    >
      <Icon className={cx("size-4", active ? "text-brand-600" : "text-ink-500")} />
      <span className="flex-1">{children}</span>
      {hint && <span className="text-[11px] font-medium text-ink-500">{hint}</span>}
    </button>
  );
}
