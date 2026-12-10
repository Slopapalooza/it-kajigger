// Activity tab: the full event history for this device.
import { useState } from "react";
import { useList } from "@/components/table";
import { ActivityFilters, ActivityTable } from "../ActivityTable";
import type { Activity } from "../types";
import { useDevice } from "./context";

export default function ActivityTab() {
  const { device } = useDevice();
  const [severity, setSeverity] = useState("");
  const [kind, setKind] = useState("");
  const list = useList<Activity>("/activities", { device_id: device.id, severity, kind }, { pageSize: 50, refetchInterval: 30_000 });
  return (
    <ActivityTable
      list={list}
      filtered={!!severity || !!kind}
      toolbar={<ActivityFilters severity={severity} kind={kind} onSeverity={setSeverity} onKind={setKind} />}
    />
  );
}
