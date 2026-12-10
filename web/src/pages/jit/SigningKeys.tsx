// Signing keys (administrators): the server's JIT policy and grant (approval) keys, with rotation ("Replace") and early retirement. Both
// actions need a sign-in with a second factor (docs/api/jit.md "Who may produce a grant").
import { useQuery } from "@tanstack/react-query";
import { KeyRound, RefreshCcw, Trash2 } from "lucide-react";
import { useState } from "react";
import { Badge, Button, Card, ErrorNote, HelpTip, Loading, useFeedback, type Tone } from "@/components/ui";
import { ApiError, errorMessage } from "@/lib/api";
import { jitApi, jitKey, type SigningKey } from "./api";
import { secondFactorProblem, When } from "./shared";

const PURPOSES: { id: SigningKey["purpose"]; label: string; hint: string }[] = [
  { id: "policy", label: "Policy key", hint: "Signs the settings and rules each device receives." },
  { id: "grant", label: "Approval key", hint: "Signs every approval a device carries out (the grant key)." },
];

const STATE: Record<SigningKey["state"], { label: string; tone: Tone }> = {
  active: { label: "Active", tone: "green" },
  retiring: { label: "Being replaced", tone: "yellow" },
  retired: { label: "Retired", tone: "gray" },
};

const pinned = (k: SigningKey) => k.devices_pinned ?? k.devices_pinning ?? 0;
const nameOf = (purpose: SigningKey["purpose"]) => (PURPOSES.find((p) => p.id === purpose)?.label ?? purpose).toLowerCase();
const devices = (n: number) => `${n} device${n === 1 ? "" : "s"}`;

export function SigningKeysCard() {
  const { confirm, toast } = useFeedback();
  const q = useQuery({ queryKey: jitKey("keys"), queryFn: jitApi.keys });
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<unknown>(null);

  const refusal = (e: unknown, what: string) =>
    secondFactorProblem(e, what) ?? (e instanceof ApiError && e.code === "rotation_in_progress" ? "An earlier replacement of this key is still in progress. Retire the old key first, or wait until no device trusts it." : errorMessage(e));

  const rotate = async (purpose: SigningKey["purpose"], current?: SigningKey) => {
    const ok = await confirm({
      title: `Replace the ${nameOf(purpose)}?`,
      message: (
        <div className="space-y-2">
          <p>A new key is created. Every device that trusts the current key is told, in a message signed with it, to trust the new one, and switches when it next registers. Until then the server keeps signing for it with the old key.</p>
          <p>The old key retires by itself once no device trusts it{current ? ` (${devices(pinned(current))} now)` : ""}. Offline devices switch when they reconnect.</p>
        </div>
      ),
      confirmLabel: "Replace",
    });
    if (!ok) return;
    setBusy(`rotate-${purpose}`);
    setError(null);
    try {
      const res = await jitApi.rotateKey(purpose);
      toast(`New ${nameOf(purpose)} ${res.new_key_id}; ${devices(res.sent)} told to switch.`);
      void q.refetch();
    } catch (e) {
      setError(new Error(refusal(e, "Replacing a signing key")));
    } finally {
      setBusy(null);
    }
  };

  const retire = async (k: SigningKey) => {
    const n = pinned(k);
    const ok = await confirm({
      title: `Retire the old ${nameOf(k.purpose)} now?`,
      message: (
        <div className="space-y-2">
          <p>
            {n
              ? `${n === 1 ? "1 device still trusts" : `${n} devices still trust`} this key. They can no longer check anything the server signs: their device keys are revoked, and each needs Admin Access reinstalled and its new device key accepted.`
              : "No device trusts this key any more, so retiring it affects nothing."}
          </p>
          <p>This cannot be undone.</p>
        </div>
      ),
      confirmLabel: "Retire now",
      danger: true,
    });
    if (!ok) return;
    setBusy(`retire-${k.key_id}`);
    setError(null);
    try {
      const res = await jitApi.retireKey(k.key_id);
      toast(`Key ${res.key_id} retired; ${res.devices_revoked} device key${res.devices_revoked === 1 ? "" : "s"} revoked.`);
      void q.refetch();
    } catch (e) {
      setError(new Error(refusal(e, "Retiring a signing key")));
    } finally {
      setBusy(null);
    }
  };

  return (
    <Card title="Signing keys" help="The server signs each device's policy and every approval with these keys. A device trusts only the keys it learned when it registered. They apply to every client.">
      <p className="mb-3 text-[13px] text-ink-600">Replacing or retiring a key needs a sign-in with a second factor.</p>
      <ErrorNote error={error} className="mb-3" />
      {q.isLoading ? <Loading /> : q.error ? <ErrorNote error={q.error} /> : (
        <div className="space-y-4">
          {PURPOSES.map((p) => {
            const keys = (q.data?.items ?? []).filter((k) => k.purpose === p.id);
            const active = keys.find((k) => k.state === "active");
            const retiring = keys.filter((k) => k.state === "retiring");
            return (
              <section key={p.id} aria-label={p.label}>
                <div className="mb-1.5 flex flex-wrap items-center justify-between gap-2">
                  <h4 className="flex items-center gap-1.5 text-[13px] font-semibold text-ink-800">{p.label}<HelpTip>{p.hint}</HelpTip></h4>
                  <Button size="sm" icon={RefreshCcw} loading={busy === `rotate-${p.id}`} disabled={retiring.length > 0}
                    title={retiring.length ? "Finish the earlier replacement first" : undefined} onClick={() => rotate(p.id, active)}>Replace</Button>
                </div>
                {retiring.length > 0 && <p className="mb-1.5 text-[12.5px] text-amber-800">Being replaced: the old key retires when no device trusts it, or retire it now.</p>}
                {keys.length === 0 ? <p className="text-[13px] text-ink-500">No key yet; the server creates it on first use.</p> : (
                  <ul className="divide-y divide-ink-100 rounded-lg border border-ink-200">
                    {keys.map((k) => (
                      <li key={k.key_id} className="flex flex-wrap items-center gap-x-3 gap-y-1 px-3 py-2 text-[13px]">
                        <KeyRound className="size-4 text-ink-400" aria-hidden />
                        <span className="font-mono text-[12.5px]">{k.key_id}</span>
                        <Badge tone={STATE[k.state]?.tone ?? "gray"}>{STATE[k.state]?.label ?? k.state}</Badge>
                        <span className="text-ink-500">created <When ts={k.created_at} />{k.retired_at ? <> · retired <When ts={k.retired_at} /></> : null}</span>
                        {k.state !== "retired" && <span className="text-ink-600">Trusted by {devices(pinned(k))}</span>}
                        {k.state === "retiring" && (
                          <Button size="sm" variant="danger" icon={Trash2} className="ml-auto" loading={busy === `retire-${k.key_id}`} onClick={() => retire(k)}>Retire now</Button>
                        )}
                      </li>
                    ))}
                  </ul>
                )}
              </section>
            );
          })}
        </div>
      )}
    </Card>
  );
}
