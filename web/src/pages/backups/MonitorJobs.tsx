// The jobs a backup monitor hears from, when it takes more than one: each job's own state, when its result is due, and
// removing one that was renamed or retired.
import { CalendarClock, Trash2 } from "lucide-react";
import { useEffect, useState } from "react";
import { Button, Card, Checkbox, ErrorNote, Field, Input, Modal, Select, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { useCan, useInvalidate } from "@/lib/scope";
import { RowMenu } from "@/pages/automation/shared";
import { Ago } from "@/pages/rmm/parts";
import { HealthBadge, jobText, namesOneJob, scheduleText, WEEKDAYS, type BackupMonitor, type MonitorJob, type Schedule } from "./shared";

/** What a job is called on the page; results that name no job share one entry. */
const jobName = (j: MonitorJob) => (j.job ? jobText(j.job, j.part) : `Results without a job name${j.part ? ` (${j.part})` : ""}`);

export function MonitorJobs({ m }: { m: BackupMonitor }) {
  const canWrite = useCan("devices.manage");
  const { confirm, toast } = useFeedback();
  const invalidate = useInvalidate();
  const [due, setDue] = useState<MonitorJob | null>(null);
  const jobs = m.jobs ?? [];
  // Several tasks or computers can report under the one name a monitor watches.
  if (jobs.length === 0 || (namesOneJob(m.job_match) && jobs.length < 2)) return null;
  const full = jobs.length >= (m.jobs_limit ?? Infinity);
  const onlyProblems = m.schedule.type === "failures";
  const remove = async (j: MonitorJob) => {
    if (!(await confirm({
      title: `Remove ${jobName(j)}?`,
      message: "For a job that was renamed, retired, or moved to another computer. It no longer counts for this monitor or its alert. Its results stay in the history, and a new result brings it back.",
      confirmLabel: "Remove", danger: true,
    }))) return;
    try {
      await api.del(`/rmm/backups/${m.id}/jobs/${j.id}`);
      toast("Job removed");
      invalidate("backups");
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return (
    <Card title={`Jobs (${jobs.length})`} pad={false}
      help="The monitor is as healthy as its worst job, and a failed job counts until that job succeeds. The monitor's schedule is met by a result of any job, so a single job that stops running is noticed only when it has a due time of its own.">
      {full && (
        <p className="border-b border-amber-200 bg-amber-50 px-4 py-2 text-[12.5px] text-amber-900">
          A monitor keeps {m.jobs_limit} jobs at most, and this one has that many. Each new job takes the place of the healthy one that has been quiet the longest;
          when every job has a problem or a due time of its own, a new job is not watched. Remove jobs that are gone, or split them over several monitors.
          A date or a number in the job's name makes a new job each time.
        </p>
      )}
      {jobs.some((j) => !j.job) && (
        <p className="border-b border-ink-100 bg-ink-50 px-4 py-2 text-[12.5px] text-ink-700">
          Results without a job name count as one backup, so a success of one job hides the failure of another. Use one monitor per job, or say on the Rules tab
          where the job's name is.
        </p>
      )}
      <ul className="divide-y divide-ink-100">
        {jobs.map((j) => (
          <li key={j.id} className="flex items-start gap-3 px-4 py-2.5">
            <div className="w-28 shrink-0 pt-px"><HealthBadge health={j.health} label={j.health === "pending" ? "No backup yet" : undefined} /></div>
            <div className="min-w-0 flex-1 text-[13px]">
              <div className="font-medium break-words text-ink-900">{jobName(j)}</div>
              {j.health !== "ok" && <div className="break-words text-ink-700">{j.health_reason}</div>}
              <div className="flex flex-wrap gap-x-3 text-[12px] text-ink-500">
                <span>Last result {j.last_result_at ? <Ago ts={j.last_result_at} /> : "never"}</span>
                {j.last_status !== "success" && <span>Last success {j.last_success_at ? <Ago ts={j.last_success_at} /> : "never"}</span>}
                {j.schedule && <span>{scheduleText(j.schedule, m.timezone)}</span>}
              </div>
            </div>
            {canWrite && (
              <RowMenu label={`Actions for ${jobName(j)}`} items={[
                ...(onlyProblems ? [] : [{ label: "Set when a result is due", icon: CalendarClock, onSelect: () => setDue(j) }]),
                { label: "Remove", icon: Trash2, danger: true, onSelect: () => void remove(j) },
              ]} />
            )}
          </li>
        ))}
      </ul>
      <JobDue m={m} job={due} onClose={() => setDue(null)} />
    </Card>
  );
}

function JobDue({ m, job, onClose }: { m: BackupMonitor; job: MonitorJob | null; onClose: () => void }) {
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const [schedule, setSchedule] = useState<Schedule | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [saving, setSaving] = useState(false);
  useEffect(() => {
    setSchedule(job?.schedule ?? null);
    setError(null);
  }, [job]);
  const save = async () => {
    setSaving(true);
    setError(null);
    try {
      await api.put(`/rmm/backups/${m.id}/jobs/${job!.id}`, { schedule });
      toast("Job saved");
      invalidate("backups");
      onClose();
    } catch (e) {
      setError(e);
    } finally {
      setSaving(false);
    }
  };
  return (
    <Modal open={!!job} onClose={onClose} title={job ? jobName(job) : ""} size="md"
      footer={<><Button variant="secondary" onClick={onClose}>Cancel</Button><Button variant="primary" loading={saving} onClick={() => void save()}>Save</Button></>}>
      <div className="space-y-3">
        {error ? <ErrorNote error={error} /> : null}
        <Field label="Expect results of this job" help="A due result that does not arrive counts as missed, whatever the monitor's other jobs report.">
          <Select value={schedule?.type ?? ""} onChange={(e) => {
            const type = e.target.value;
            setSchedule(type === "interval" ? { type, hours: 26 } : type === "days" ? { type, days: [1, 2, 3, 4, 5], due: "08:00" } : null);
          }}>
            <option value="">With the monitor's schedule, which any job meets</option>
            <option value="interval">At least every so many hours</option>
            <option value="days">By a time on chosen days</option>
          </Select>
        </Field>
        {schedule?.type === "interval" && (
          <Field label="A result at least every" hint="26 hours suits a daily job with some slack, 170 hours a weekly one.">
            <div className="flex items-center gap-2">
              <Input type="number" min={1} max={2160} className="w-28" value={schedule.hours ?? ""} onChange={(e) => setSchedule({ type: "interval", hours: Number(e.target.value) })} />
              <span className="text-[13px] text-ink-600">hours</span>
            </div>
          </Field>
        )}
        {schedule?.type === "days" && (
          <>
            <Field label="Due by" hint={`In the monitor's time zone (${m.timezone}).`}>
              <Input type="time" className="w-32" value={schedule.due ?? "08:00"} onChange={(e) => setSchedule({ ...schedule, due: e.target.value })} />
            </Field>
            <div className="flex flex-wrap gap-3">
              {WEEKDAYS.map((d, i) => (
                <Checkbox key={d} label={d} checked={!!schedule.days?.includes(i)}
                  onChange={(v) => setSchedule({ ...schedule, days: v ? [...(schedule.days ?? []), i].sort() : (schedule.days ?? []).filter((x) => x !== i) })} />
              ))}
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
