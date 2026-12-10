// Printers panel: printers, queues, and the spooler, through the print spooler API.
import { RefreshCcw, RotateCw } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, EmptyState, ErrorNote, Loading } from "@/components/ui";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { useGhostRead, type Workspace } from "./api";
import { ChangeDialog, type ChangeRequest } from "./ChangeDialog";

type Printer = {
  name: string; status: string[]; jobs: number; driver: string; port: string; shared: boolean; share_name: string | null;
  location: string | null; comment: string | null; default_for: string[];
};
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
const user = (u: string | null) => (u ? u.split("\\").pop() : null);

export default function PrintersPanel({ ws }: { ws: Workspace }) {
  const canChange = ws.write.includes("printers");
  const list = useGhostRead<{ printers: Printer[]; spooler: Spooler }>(ws.id, "printers.list", undefined, { refetchInterval: 15_000 });
  const [selected, setSelected] = useState<string | null>(null);
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const printers = list.data?.printers ?? [];
  const current = printers.find((p) => p.name === selected) ?? printers.find((p) => p.jobs > 0) ?? printers[0] ?? null;
  const spooler = list.data?.spooler;
  const signedIn = user(ws.last_user);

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
          <h2 className="flex items-center gap-2 text-xl font-semibold">Printers{!canChange && <Badge>Read only</Badge>}</h2>
          <p className="text-[13px] text-ink-500">Printers a user connected only for themselves are not listed.</p>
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
          <Card pad={false} className="mb-3.5 overflow-x-auto">
            {printers.length === 0 ? <EmptyState title="No printers are installed for this computer" /> : (
              <table className="w-full text-[13px]">
                <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
                  <tr><th className="px-3 py-2">Name</th><th className="px-3 py-2">Status</th><th className="px-3 py-2">Jobs</th><th className="px-3 py-2">Driver</th><th className="px-3 py-2">Port</th><th className="px-3 py-2">Shared</th></tr>
                </thead>
                <tbody>
                  {printers.map((p) => (
                    <tr key={p.name} className={`cursor-pointer border-t border-ink-100 ${current?.name === p.name ? "bg-brand-50" : "hover:bg-ink-50"}`} onClick={() => setSelected(p.name)}>
                      <td className="px-3 py-2">
                        <button type="button" className="text-left font-semibold text-ink-900" onClick={() => setSelected(p.name)}>{p.name}</button>
                        {p.default_for.length > 0 && <div className="text-xs text-ink-500">Default printer for {p.default_for.map(user).join(", ")}</div>}
                      </td>
                      <td className="px-3 py-2"><Badge tone={printerTone(p.status)} dot>{sentence(p.status)}</Badge></td>
                      <td className="px-3 py-2 tabular-nums">{p.jobs}</td>
                      <td className="px-3 py-2 text-ink-700">{p.driver}</td>
                      <td className="px-3 py-2 font-mono text-xs">{p.port}</td>
                      <td className="px-3 py-2">{p.shared ? p.share_name ?? "Yes" : "No"}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>
          {current && <Jobs ws={ws} printer={current.name} canChange={canChange} onChange={setChange} />}
        </>
      )}
      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} />
    </div>
  );
}

function Jobs({ ws, printer, canChange, onChange }: { ws: Workspace; printer: string; canChange: boolean; onChange: (r: ChangeRequest) => void }) {
  const q = useGhostRead<{ jobs: Job[] }>(ws.id, "printers.jobs", { printer }, { refetchInterval: 10_000 });
  const jobs = q.data?.jobs ?? [];
  const act = (j: Job, action: "cancel" | "pause" | "resume" | "restart") => {
    const verb = { cancel: "Cancel", pause: "Pause", resume: "Resume", restart: "Restart" }[action];
    const owner = user(j.owner);
    onChange({
      title: `${verb} job ${j.id} on ${printer}?`,
      impact: action === "cancel"
        ? <>Removes "{j.document}"{owner ? ` (sent by ${owner})` : ""} from the queue. It does not print, and {owner ?? "its owner"} has to send it again.</>
        : action === "restart"
          ? <>Prints "{j.document}" again from its first page.</>
          : <>{verb}s "{j.document}" in the queue. Other jobs keep their place.</>,
      check: <>Job {j.id} is "{j.document}", sent {fmtDateTime(j.submitted)}.</>,
      operation: "printers.job_control",
      params: { printer, job_id: j.id, action },
      expect: { document: j.document, submitted: j.submitted },
      confirmLabel: `${verb} job`,
      danger: action === "cancel",
      done: `Job ${j.id}: ${action} sent`,
    });
  };
  return (
    <Card pad={false} className="overflow-x-auto">
      <div className="flex flex-wrap items-center gap-2 px-3 pt-3 pb-2.5">
        <h3 className="text-sm font-semibold">Jobs on {printer}</h3>
      </div>
      {q.isLoading ? <Loading label="Reading the queue" /> : q.error ? <ErrorNote error={q.error} className="m-3" /> : jobs.length === 0 ? (
        <p className="border-t border-ink-100 px-3 py-4 text-[13px] text-ink-500">The queue is empty.</p>
      ) : (
        <table className="w-full text-[13px]">
          <thead className="bg-ink-50 text-left text-xs font-semibold text-ink-600">
            <tr><th className="px-3 py-2">ID</th><th className="px-3 py-2">Document</th><th className="px-3 py-2">Owner</th><th className="px-3 py-2">Pages</th><th className="px-3 py-2">Size</th><th className="px-3 py-2">Submitted</th><th className="px-3 py-2">Status</th><th /></tr>
          </thead>
          <tbody>
            {jobs.map((j) => {
              const paused = j.status.includes("paused");
              return (
                <tr key={j.id} className="border-t border-ink-100">
                  <td className="px-3 py-2 font-mono text-xs">{j.id}</td>
                  <td className="max-w-72 truncate px-3 py-2">{j.document}</td>
                  <td className="px-3 py-2">{user(j.owner)}</td>
                  <td className="px-3 py-2 tabular-nums">{j.pages_printed ? `${j.pages_printed} of ${j.pages}` : j.pages}</td>
                  <td className="px-3 py-2 tabular-nums">{fmtBytes(j.size)}</td>
                  <td className="px-3 py-2 whitespace-nowrap">{fmtDateTime(j.submitted)}</td>
                  <td className="px-3 py-2"><Badge tone={jobTone(j.status)}>{j.status_text ?? sentence(j.status)}</Badge></td>
                  <td className="px-3 py-2 text-right whitespace-nowrap">
                    {canChange && (
                      <span className="inline-flex gap-1.5">
                        <Button size="sm" onClick={() => act(j, "cancel")}>Cancel</Button>
                        <Button size="sm" onClick={() => act(j, paused ? "resume" : "pause")}>{paused ? "Resume" : "Pause"}</Button>
                        <Button size="sm" onClick={() => act(j, "restart")}>Restart</Button>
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
