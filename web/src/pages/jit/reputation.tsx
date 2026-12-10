// VirusTotal hash reputation (contract section 10), shown on its own and never merged with the scan or signature.
// Zero detections is "no engines flagged it", never "safe" or "clean"; an unknown digest is "unknown to VirusTotal".
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle, ExternalLink, Loader2 } from "lucide-react";
import { Link } from "react-router";
import { fmtDateTime } from "@/lib/format";
import { useIsAdmin } from "@/lib/scope";
import { jitApi, jitKey, type Reputation } from "./api";
import { sentence } from "./shared";

const HEX64 = /^[0-9a-f]{64}$/;

/** The VirusTotal page for a digest, built only from a validated hex digest (never from a server-sent link). */
export function virusTotalUrl(sha256: string | null | undefined): string | null {
  const h = (sha256 ?? "").trim().toLowerCase();
  return HEX64.test(h) ? `https://www.virustotal.com/gui/file/${h}` : null;
}

const REASONS: Record<string, string> = {
  rate_limited: "the lookup quota is used up; it is retried automatically",
  invalid_key: "the API key was refused",
  timeout: "VirusTotal did not answer in time",
  error: "the lookup failed",
};

export const reputationSettingsPath = "/admin/settings?tab=virustotal";

const engines = (r: Reputation) => (r.malicious ?? 0) + (r.suspicious ?? 0) + (r.harmless ?? 0) + (r.undetected ?? 0);

/** One-line summary in words, or null when lookups are off. */
export function reputationSummary(r: Reputation | null | undefined): string | null {
  if (!r || r.state === "not_configured") return null;
  switch (r.state) {
    case "pending": return "Looking up…";
    case "not_found": return "Unknown to VirusTotal";
    case "unavailable": return `Unavailable${r.reason ? `: ${REASONS[r.reason] ?? sentence(r.reason).toLowerCase()}` : ""}`;
    case "found": {
      const flagged = (r.malicious ?? 0) + (r.suspicious ?? 0);
      if (!flagged) return `No engines flagged it (${engines(r)} engines)`;
      return `${flagged} of ${engines(r)} engines flagged it (${r.malicious ?? 0} malicious, ${r.suspicious ?? 0} suspicious)`;
    }
  }
}

/** Whether the result needs an approver's attention (shown as a problem). */
export function reputationProblem(r: Reputation | null | undefined): string | null {
  if (!r || r.state === "not_configured") return null;
  if (r.state === "found" && ((r.malicious ?? 0) > 0 || (r.suspicious ?? 0) > 0)) {
    return (r.malicious ?? 0) > 0 ? "Antivirus engines on VirusTotal flagged this file as malicious." : "Antivirus engines on VirusTotal flagged this file as suspicious.";
  }
  if (r.state === "pending") return "The reputation lookup has not answered yet.";
  if (r.state === "unavailable") return "No reputation result.";
  return null;
}

/** The full reputation value for an evidence row. */
export function ReputationValue({ r, sha256 }: { r: Reputation | null | undefined; sha256?: string | null }) {
  const isAdmin = useIsAdmin();
  const url = virusTotalUrl(sha256);
  if (!r || r.state === "not_configured") {
    return (
      <span className="text-ink-500">
        Hash lookups are off.
        {isAdmin && <> <Link className="text-brand-700 hover:underline" to={reputationSettingsPath}>Set up VirusTotal</Link></>}
      </span>
    );
  }
  const flagged = r.state === "found" && ((r.malicious ?? 0) > 0 || (r.suspicious ?? 0) > 0);
  return (
    <span className="block">
      <span className={flagged ? "font-semibold text-red-700" : "font-medium"}>
        {r.state === "pending" && <Loader2 className="mr-1 inline size-3.5 animate-spin" aria-hidden />}
        {flagged && <AlertTriangle className="mr-1 inline size-3.5" aria-hidden />}
        {reputationSummary(r)}
      </span>
      <span className="block text-[12.5px] text-ink-600">
        VirusTotal{r.last_analysis_at ? ` · analyzed ${fmtDateTime(r.last_analysis_at)}` : ""}{r.fetched_at ? ` · checked ${fmtDateTime(r.fetched_at)}` : ""}
      </span>
      {url && (r.state === "found" || r.state === "not_found") && (
        <a className="inline-flex items-center gap-1 text-[12.5px] text-brand-700 hover:underline" href={url} target="_blank" rel="noopener noreferrer">
          View on VirusTotal<ExternalLink className="size-3" aria-hidden /><span className="sr-only">(opens in a new tab)</span>
        </a>
      )}
    </span>
  );
}

/**
 * The cached reputation of a digest named in a rule or catalog item (`GET /jit/reputation/{sha256}`), with the
 * publishing consequence spelled out when engines flagged it.
 */
export function DigestReputation({ sha256, compact }: { sha256: string; compact?: boolean }) {
  const h = sha256.trim().toLowerCase();
  const valid = HEX64.test(h);
  const q = useQuery({ queryKey: jitKey("reputation", h), queryFn: () => jitApi.reputation(h), enabled: valid, staleTime: 60_000, retry: false });
  if (!valid) return null;
  if (q.isLoading) return <span className="text-[12px] text-ink-500">Checking reputation…</span>;
  if (q.error) return <span className="text-[12px] text-ink-500">Reputation not available.</span>;
  const r = q.data;
  if (!r || r.state === "not_configured") return compact ? null : <span className="text-[12px] text-ink-500">Hash lookups are off.</span>;
  const flagged = r.state === "found" && (r.malicious ?? 0) > 0;
  if (compact) {
    return <span className={flagged ? "text-[12px] font-medium text-red-700" : "text-[12px] text-ink-600"}>{flagged && <AlertTriangle className="mr-0.5 inline size-3" aria-hidden />}{reputationSummary(r)}</span>;
  }
  return (
    <span className="block text-[12.5px]">
      <ReputationValue r={r} sha256={h} />
      {flagged && (
        <span className="mt-0.5 block text-red-800">
          A digest at or above the VirusTotal deny threshold is refused everywhere and cannot be published in an automatic-approval rule.
        </span>
      )}
    </span>
  );
}
