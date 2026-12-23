// Computers whose agent enrolled as this device without proving that it holds the device's key: what each says about
// itself beside what the server knows, and the decision.
import { Lock, MonitorCheck, MonitorX, SplitSquareHorizontal } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, cx, useFeedback } from "@/components/ui";
import { api, errorMessage } from "@/lib/api";
import { fmtDateTime } from "@/lib/format";
import { CLAIM_FIELD_LABEL, CLAIM_MATCH_LABEL, claimLockdown, claimLockdownEffect, claimPassword, claimReason, claimRows } from "./claimFacts";
import { Ago } from "./parts";
import { deviceName, type ClaimFact, type DeviceClaim, type DeviceDetail } from "./types";

type Decision = "accept" | "reject" | "separate";
const matchTone = { same: "green", different: "yellow", unknown: "gray" } as const;

export function DeviceClaims({ device, canManage, onDone }: { device: DeviceDetail; canManage: boolean; onDone: () => void }) {
  const claims = device.claims ?? [];
  if (claims.length === 0) return null;
  return (
    <Card
      className="mb-3 border-violet-200"
      title={claims.length === 1 ? "A computer wants to connect as this device" : `${claims.length} computers want to connect as this device`}
    >
      <p className="text-[13.5px] text-ink-700">
        {claims.length === 1 ? "Its agent" : "Each agent"} enrolled with this device's identity but did not prove that it holds this device's key. {claimReason(device, claims)} Until you
        decide, it gets no policy, jobs, files, or remote control, and this device stays as it is.
      </p>
      <div className="mt-3 divide-y divide-ink-100">
        {claims.map((c) => <Claim key={c.id} device={device} claim={c} canManage={canManage} onDone={onDone} />)}
      </div>
    </Card>
  );
}

function Claim({ device, claim: c, canManage, onDone }: { device: DeviceDetail; claim: DeviceClaim; canManage: boolean; onDone: () => void }) {
  const { toast, confirm } = useFeedback();
  const [busy, setBusy] = useState<Decision | null>(null);
  const name = deviceName(device);
  const lockdown = claimLockdown(device, c);
  const locked = claimLockdownEffect({ isolation_desired: device.isolation_desired, name }, c);
  const ask = {
    accept: {
      title: `Accept this computer as ${name}?`, confirmLabel: "Accept", danger: device.connected,
      message: `From now on this computer is ${name}: it gets the device's policy, jobs, and remote control${device.approval === "approved" ? "" : " once the device is approved"}. ${device.connected
        ? "The agent that is connected now is disconnected, open remote sessions end, and it can only return if you accept it again."
        : "The agent this device had before can no longer connect."}${locked.accept}${claimPassword(device.admin_password)}`,
    },
    reject: {
      title: `Reject ${c.hostname}?`, confirmLabel: "Reject", danger: true,
      message: `${name} stays as it is. The rejected agent is turned away; to try again, someone has to run the install command on that computer.${locked.reject}`,
    },
    separate: {
      title: `Add ${c.hostname} as a separate device?`, confirmLabel: "Add as a separate device", danger: false,
      message: `${name} stays as it is, and ${c.hostname} gets a device record of its own within a few minutes. Choose this for computers made from the same disk image or virtual machine.${locked.separate}`,
    },
  };
  const done = { accept: `Computer accepted as ${name}`, reject: `${c.hostname} rejected`, separate: `${c.hostname} becomes a separate device within a few minutes` };
  const decide = async (decision: Decision) => {
    if (!(await confirm(ask[decision]))) return;
    setBusy(decision);
    try {
      await api.post(`/rmm/devices/${device.id}/claims/${c.id}/${decision}`);
      toast(done[decision]);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
      onDone();
    }
  };
  return (
    <div className="py-3 first:pt-0 last:pb-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <div className="min-w-0 flex-1 basis-64">
          <p className="flex flex-wrap items-center gap-2 text-sm font-medium text-ink-900">
            <span className="min-w-0 break-words">{c.hostname}</span>
            <Badge tone={c.connected ? "green" : "gray"} dot>{c.connected ? "Waiting now" : "Not connected"}</Badge>
          </p>
          <p className="mt-0.5 text-[12.5px] text-ink-500">
            From {c.address || "an unknown address"} · enrolled {fmtDateTime(c.created_at)}
            {!c.connected && <> · last contact <Ago ts={c.last_seen_at} /></>}
            {c.agent_version && <> · agent {c.agent_version}</>}
            {c.held_key_until && <> · holds the key this device had until {fmtDateTime(c.held_key_until)}</>}
          </p>
        </div>
        {canManage && (
          <div className="flex flex-wrap items-center gap-1.5">
            <Button size="sm" variant={device.connected ? "secondary" : "primary"} icon={MonitorCheck} loading={busy === "accept"} disabled={busy !== null} onClick={() => void decide("accept")}>Accept as this device</Button>
            {c.can_separate && <Button size="sm" icon={SplitSquareHorizontal} loading={busy === "separate"} disabled={busy !== null} onClick={() => void decide("separate")}>Add as a separate device</Button>}
            <Button size="sm" icon={MonitorX} loading={busy === "reject"} disabled={busy !== null} onClick={() => void decide("reject")}>Reject</Button>
          </div>
        )}
      </div>
      {lockdown && <p className="mt-1.5 flex items-start gap-1.5 text-[13px] font-medium text-ink-900"><Lock size={14} className="mt-0.5 shrink-0 text-red-600" aria-hidden />{lockdown}</p>}
      <div className="mt-2 overflow-x-auto">
        <table className="w-full min-w-[34rem] text-left text-[13px]">
          <thead className="text-[12px] text-ink-500">
            <tr><th className="w-32 py-1 pr-3 font-medium">What it reports</th><th className="w-24 py-1 pr-3 font-medium">Compared</th><th className="py-1 pr-3 font-medium">This device</th><th className="py-1 font-medium">The waiting computer</th></tr>
          </thead>
          <tbody>
            {claimRows(c.facts).map((f) => <Fact key={f.field} fact={f} />)}
          </tbody>
        </table>
      </div>
      <p className="mt-1.5 text-[12.5px] text-ink-500">Only the internet address is seen by the server itself. Everything else is what the computer says, so ask its user if you are not sure.</p>
    </div>
  );
}

function Fact({ fact: f }: { fact: ClaimFact }) {
  return (
    <tr className="border-t border-ink-100 align-top">
      <td className="py-1 pr-3 text-ink-500">{CLAIM_FIELD_LABEL[f.field] ?? f.field}</td>
      <td className="py-1 pr-3"><Badge tone={matchTone[f.match] ?? "gray"}>{CLAIM_MATCH_LABEL[f.match] ?? f.match}</Badge></td>
      <td className="py-1 pr-3 break-words text-ink-700">{f.known || "—"}</td>
      <td className={cx("py-1 break-words", f.match === "different" ? "font-medium text-ink-900" : "text-ink-700")}>{f.claimed || "—"}</td>
    </tr>
  );
}
