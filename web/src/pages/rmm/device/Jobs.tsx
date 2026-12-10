// Jobs tab: everything that has been sent to this device. Click a row for the output.
import type { Job } from "@/components/jobs";
import { useList } from "@/components/table";
import { JobsTable } from "../JobsTable";
import { Chips } from "../parts";
import { useParam } from "../lists";
import { useDevice } from "./context";

export default function JobsTab() {
  const { device, openJob } = useDevice();
  const [status, setStatus] = useParam("status");
  const list = useList<Job>("/rmm/jobs", { device_id: device.id, status }, { refetchInterval: device.jobs_active ? 3000 : 15_000 });
  return (
    <JobsTable
      list={list}
      onOpen={openJob}
      filtered={!!status}
      toolbar={
        <Chips
          value={status}
          onChange={setStatus}
          options={[{ id: "", label: "All" }, { id: "active", label: "Active", count: device.jobs_active || null }, { id: "success", label: "Succeeded" }, { id: "failed,timeout", label: "Failed" }]}
        />
      }
    />
  );
}
