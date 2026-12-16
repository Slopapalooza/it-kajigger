// Printers panel: printers, queues, and the spooler, through the print spooler API. The computer's printers come from
// the agent; each signed-in user's own printers (connections they made, like \\printserver\printer) come from their
// tray helper, or from their profile in the registry when no tray answers (protocol section 7.1).
import { ChevronDown, CircleUserRound, Pause, Play, RefreshCcw, RotateCw, TriangleAlert, X } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading, Menu } from "@/components/ui";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { useGhostRead, type Workspace } from "./api";
import { ReadOnlyBadge } from "./parts";
import { ChangeDialog, type ChangeRequest } from "./ChangeDialog";

type Printer = {
  name: string; status: string[] | null; jobs: number | null; driver: string | null; port: string | null; shared: boolean;
  share_name: string | null; location: string | null; comment: string | null; default_for: string[];
  /** Set on a printer a signed-in user connected for themselves. */
  user?: string; user_sid?: string; server?: string | null; source?: "tray" | "registry";
};
type Reason = "tray_off" | "tray_outdated" | "no_tray" | "no_answer" | "tray_failed";
/** How each signed-in user's own printers were read. Missing from agents older than the tray link. */
type UserSource = { user: string; sid: string; source: "tray" | "registry"; reason: Reason | null; error: string | null };
type Spooler = { status: string; pid: number | null; start_type?: string | null };
type Job = {
  id: number; document: string; owner: string; pages: number; pages_printed: number; size: number; submitted: string | null;
  status: string[]; status_text: string | null; position: number;
};

const bad = new Set(["error", "paper_jam", "paper_out", "paper_problem", "no_toner", "door_open", "user_intervention", "out_of_memory", "not_available"]);
const words = (s: string) => s.replace(/_/g, " ");
const sentence = (list: string[]) => { const s = list.map(words).join(", "); return s.charAt(0).toUpperCase() + s.slice(1); };
const printerTone = (st: string[]) => (st.some((s) => bad.has(s)) ? "red" : st.includes("offline") || st.includes("paused") ? "gray" : st.includes("ready") ? "green" : "blue") as "red" | "gray" | "green" | "blue";
const jobTone = (st: string[]) => (st.includes("error") || st.includes("blocked") ? "red" : st.includes("printing") ? "blue" : "gray") as "red" | "blue" | "gray";
const user = (u: string | null | undefined) => (u ? u.split("\\").pop()! : null);
const keyOf = (p: Printer) => `${p.user_sid ?? ""}|${p.name}`;

/** Why a user's printers were read from their profile, and what brings their status and queues back. */
function whyRegistry(u: UserSource): string {
  switch (u.reason) {
    case "tray_off": return "The tray is turned off in this device's policy. Turn it on to see their status and queues and to manage their jobs.";
    case "tray_outdated": return "Their tray helper is from an older agent version. It answers once it is updated along with the agent.";
    case "no_answer": return "Their tray helper did not answer in time; a print server that does not respond can hold it up. Refresh to try again.";
    case "tray_failed": return `Their tray helper could not read them${u.error ? `: ${u.error}` : ""}.`;
    default: return "Their tray helper is not running in their session (it was closed, or it has not started yet). The agent starts it again within a minute while they are signed in.";
  }
}

export default function PrintersPanel({ ws }: { ws: Workspace }) {
  const canChange = ws.write.includes("printers");
  const list = useGhostRead<{ printers: Printer[]; spooler: Spooler; users?: UserSource[] }>(ws.id, "printers.list", undefined, { refetchInterval: 15_000 });
  const [selected, setSelected] = useState<string | null>(null);
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const printers = list.data?.printers ?? [];
  const users = list.data?.users;
  const current = printers.find((p) => keyOf(p) === selected) ?? printers.find((p) => (p.jobs ?? 0) > 0) ?? printers[0] ?? null;
  const spooler = list.data?.spooler;
  const signedIn = user(ws.last_user);
  const fromProfile = (users ?? []).filter((u) => u.source === "registry");

  const restartSpooler = () =>
    setChange({
      title: `Restart the print spooler on ${ws.device_name}?`,
      impact: (
        <>
          <b className="font-semibold">Affects everyone who prints from this computer{signedIn ? `, including ${signedIn}` : ""}.</b> Printing stops for about ten
          seconds. Waiting jobs are kept; a job that is printing now starts again from its first page.
        </>
      ),
      check: <>Print Spooler is {spooler?.status ?? "in an unknown state"}{spooler?.pid ? ` as process ${spooler.pid}` : ""}.</>,
      operation: "printers.restart_spooler",
      params: {},
      expect: { pid: spooler?.pid ?? null },
      confirmLabel: "Restart print spooler",
      done: "The print spooler was restarted",
    });

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <div>
          <h2 className="flex items-center gap-2 text-xl font-semibold">Printers{!canChange && <ReadOnlyBadge />}</h2>
          <p className="text-[13px] text-ink-500">
            {users ? "Installed for this computer, and each signed-in user's own printers." : "Printers a user connected only for themselves are not listed. Update the agent to see them."}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          {spooler && (
            <Badge tone={spooler.status === "running" ? "green" : "red"} dot>
              Print Spooler {words(spooler.status)}{spooler.pid ? ` · process ${spooler.pid}` : ""}
            </Badge>
          )}
          {canChange && <Button icon={RotateCw} disabled={!spooler} onClick={restartSpooler}>Restart spooler</Button>}
          <Button icon={RefreshCcw} loading={list.isFetching} onClick={() => void list.refetch()}>Refresh</Button>
        </div>
      </div>

      {list.isLoading ? <Loading label="Reading printers on the device" /> : list.error ? <ErrorNote error={list.error} /> : (
        <>
          {fromProfile.map((u) => (
            <div key={u.sid} className="mb-3 flex gap-2.5 rounded-lg border border-amber-200 bg-amber-50 px-3 py-2.5 text-[13px] text-amber-900">
              <TriangleAlert className="mt-0.5 size-4 shrink-0" />
              <p>
                <b className="font-semibold">{user(u.user)}'s own printers are read from their profile, without status or queues.</b> {whyRegistry(u)}
              </p>
            </div>
          ))}
          <Card pad={false} className="mb-3.5 overflow-x-auto">
            {printers.length === 0 ? <EmptyState title={users ? "No printers on this computer or for its signed-in users" : "No printers are installed for this computer"} /> : (
              <table className="w-full text-[13px]">
                <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
                  <tr><th className="px-3 py-2">Name</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Jobs</th><th className="px-3 py-2">Driver</th><th className="px-3 py-2">Port</th><th className="px-3 py-2">Shared</th></tr>
                </thead>
                <tbody>
                  {printers.map((p) => (
                    <tr key={keyOf(p)} className={`cursor-pointer border-t border-ink-100 ${current && keyOf(current) === keyOf(p) ? "bg-brand-50" : "hover:bg-ink-50"}`} onClick={() => setSelected(keyOf(p))}>
                      <td className="px-3 py-2">
                        <button type="button" className="text-left font-semibold text-ink-900" onClick={() => setSelected(keyOf(p))}>{p.name}</button>
                        {p.user && (
                          <div className="flex items-center gap-1 text-xs text-ink-600">
                            <CircleUserRound className="size-3.5" />{user(p.user)}'s printer{p.source === "registry" ? ", from their profile" : ""}
                          </div>
                        )}
                        {p.default_for.length > 0 && <div className="text-xs text-ink-500">Default printer for {p.default_for.map(user).join(", ")}</div>}
                      </td>
                      <td className="px-3 py-2">{p.status ? <Badge tone={printerTone(p.status)} dot>{sentence(p.status)}</Badge> : <span className="text-ink-500">Not known</span>}</td>
                      <td className="px-3 py-2 tabular-nums">{p.jobs ?? "–"}</td>
                      <td className="px-3 py-2 text-ink-700">{p.driver ?? "–"}</td>
                      <td className="px-3 py-2 font-mono text-xs">{p.port ?? "–"}</td>
                      <td className="px-3 py-2">{p.user ? "–" : p.shared ? p.share_name ?? "Yes" : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          {current && (current.source === "registry"
            ? <NoQueue printer={current} why={users?.find((u) => u.sid === current.user_sid)} />
            : <Jobs key={keyOf(current)} ws={ws} printer={current} canChange={canChange} onChange={setChange} />)}
        </>
      )}
      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} />
    </div>
  );
}

/** A user's printer read from their profile: there is no queue to show, and the note says why. */
function NoQueue({ printer, why }: { printer: Printer; why?: UserSource }) {
  return (
    <Card pad={false}>
      <div className="px-3 pt-3 pb-2.5"><h3 className="text-sm font-semibold">Jobs on {printer.name}</h3></div>
      <p className="border-t border-ink-100 px-3 py-4 text-[13px] text-ink-600">
        This is {user(printer.user)}'s own printer. Its queue is read through their tray helper, with their sign-in to the print server.{" "}
        {why ? whyRegistry(why) : ""}
      </p>
    </Card>
  );
}

function Jobs({ ws, printer, canChange, onChange }: { ws: Workspace; printer: Printer; canChange: boolean; onChange: (r: ChangeRequest) => void }) {
  const owner = printer.user_sid ? { user_sid: printer.user_sid } : {};
  const q = useGhostRead<{ jobs: Job[] }>(ws.id, "printers.jobs", { printer: printer.name, ...owner }, { refetchInterval: 10_000 });
  const jobs = q.data?.jobs ?? [];
  const whose = user(printer.user);
  const act = (j: Job, action: "cancel" | "pause" | "resume" | "restart") => {
    const verb = { cancel: "Cancel", pause: "Pause", resume: "Resume", restart: "Restart" }[action];
    const sentBy = user(j.owner);
    onChange({
      title: `${verb} job ${j.id} on ${printer.name}?`,
      impact: (
        <>
          {action === "cancel"
            ? <>Removes "{j.document}"{sentBy ? ` (sent by ${sentBy})` : ""} from the queue. It does not print, and {sentBy ?? "its owner"} has to send it again.</>
            : action === "restart"
              ? <>Prints "{j.document}" again from its first page.</>
              : <>{verb}s "{j.document}" in the queue. Other jobs keep their place.</>}
          {whose && <> Done through {whose}'s tray helper, with {whose}'s own rights on the print server.</>}
          {whose && sentBy && sentBy.toLowerCase() !== whose.toLowerCase() && (
            <> The print server may refuse: {whose} can change only their own jobs unless it lets them manage its documents.</>
          )}
        </>
      ),
      check: <>Job {j.id} is "{j.document}", sent {fmtDateTime(j.submitted)}.</>,
      operation: "printers.job_control",
      params: { printer: printer.name, job_id: j.id, action, ...owner, ...(printer.user ? { user: printer.user } : {}) },
      expect: { document: j.document, submitted: j.submitted },
      confirmLabel: `${verb} job`,
      danger: action === "cancel",
      done: `Job ${j.id}: ${action} sent`,
    });
  };
  return (
    <Card pad={false} className="overflow-x-auto">
      <div className="flex flex-wrap items-center gap-2 px-3 pt-3 pb-2.5">
        <h3 className="text-sm font-semibold">Jobs on {printer.name}</h3>
        {whose && <Badge>Through {whose}'s tray</Badge>}
      </div>
      {q.isLoading ? <Loading label="Reading the queue" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : jobs.length === 0 ? (
        <p className="border-t border-ink-100 px-3 py-4 text-[13px] text-ink-500">The queue is empty.</p>
      ) : (
        <table className="w-full text-[13px]">
          <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
            <tr><th className="hidden px-3 py-2 2xl:table-cell">ID</th><th className="px-3 py-2">Document</th><th className="px-3 py-2">Owner</th><th className="hidden px-3 py-2 2xl:table-cell">Pages</th><th className="px-3 py-2">Size</th><th className="px-3 py-2">Submitted</th><th className="px-3 py-2">Status</th><th /></tr>
          </thead>
          <tbody>
            {jobs.map((j) => {
              const paused = j.status.includes("paused");
              return (
                <tr key={j.id} className="border-t border-ink-100">
                  <td className="hidden px-3 py-2 font-mono text-xs 2xl:table-cell">{j.id}</td>
                  <td className="max-w-64 truncate px-3 py-2" title={j.document}>{j.document}</td>
                  <td className="px-3 py-2">{user(j.owner)}</td>
                  <td className="hidden px-3 py-2 tabular-nums 2xl:table-cell">{j.pages_printed ? `${j.pages_printed} of ${j.pages}` : j.pages}</td>
                  <td className="px-3 py-2 whitespace-nowrap tabular-nums">{fmtBytes(j.size)}</td>
                  <td className="px-3 py-2 whitespace-nowrap">{fmtDateTime(j.submitted)}</td>
                  <td className="px-3 py-2 whitespace-nowrap"><Badge tone={jobTone(j.status)}>{j.status_text ?? sentence(j.status)}</Badge></td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    {canChange && (
                      <span className="inline-flex gap-1.5">
                        <Button size="sm" icon={X} onClick={() => act(j, "cancel")}>Cancel</Button>
                        <Menu
                          trigger={<Button size="sm" variant="ghost" aria-label={`More for job ${j.id}`}><ChevronDown className="size-3.5 text-ink-400" /></Button>}
                          items={[
                            { label: paused ? "Resume" : "Pause", icon: paused ? Play : Pause, onSelect: () => act(j, paused ? "resume" : "pause") },
                            { label: "Print again from the first page", icon: RotateCw, onSelect: () => act(j, "restart") },
                          ]}
                        />
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}
    </Card>
  );
}
