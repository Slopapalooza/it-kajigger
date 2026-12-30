// Banners across the top of every page: the demo notice (demo build only), a server that does not answer and maintenance mode
// (everyone), and for
// administrators a new server release, a newer agent build no rollout offers yet, and a problem with the HTTPS
// certificate.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { Archive, CloudDownload, FlaskConical, Lock, Rocket, Unplug, Wrench, X } from "lucide-react";
import { useEffect, useState } from "react";
import { Link, useLocation } from "react-router";
import { fmtDateTime, httpUrl } from "@/lib/format";
import { useAuthStatus, useIsAdmin, useScope } from "@/lib/scope";
import { api } from "@/lib/api";
import { useServerAway } from "@/lib/serverAway";
import { PROBLEM_KEY } from "@/pages/automation/admin/Https";
import { BACKUP_PROBLEM_KEY, type BackupProblem } from "@/pages/automation/admin/ServerBackups";
import { useUpdateStatus } from "@/pages/automation/admin/Updates";
import { rolloutNeeded, useUpdatesOverview } from "@/pages/rmm/agentUpdates";
import { plural } from "@/lib/format";

export default function SystemBanners() {
  const isAdmin = useIsAdmin();
  return (
    <>
      {import.meta.env.MODE === "demo" && <DemoBanner />}
      <ServerAwayBanner />
      <MaintenanceBanner />
      {isAdmin && <HttpsBanner />}
      {isAdmin && <BackupBanner />}
      {isAdmin && <UpdateBanner />}
      {isAdmin && <RolloutBanner />}
    </>
  );
}

const OPENSSF = "https://www.bestpractices.dev/projects/19083";
const REPO = "https://github.com/Slopapalooza/it-kajigger";

/** The demo build (docs/demo.md): says what this is, so nobody mistakes the sample data for a real company's, and
 * shows the project's OpenSSF badges and a link to its security commitment in the README. The badge images come from
 * bestpractices.dev, so they always show the current level. */
function DemoBanner() {
  return (
    <div role="note" className="flex shrink-0 flex-wrap items-center gap-x-3 gap-y-1 border-b border-brand-200 bg-brand-50 px-4 py-1.5 text-[13px] text-brand-900 print:hidden">
      <FlaskConical className="size-4 shrink-0" />
      <span className="min-w-0 flex-1">
        <strong className="font-semibold">Demo:</strong> all data is fictional and runs in your browser.
        <span className="max-sm:hidden"> Changes last until you reload; remote control, scripts, payments, and email don't work here.</span>
      </span>
      <span className="flex shrink-0 flex-wrap items-center gap-x-2 gap-y-1 max-xl:order-last max-xl:basis-full sm:max-xl:pl-7">
        <a href={OPENSSF} target="_blank" rel="noreferrer"><img src={`${OPENSSF}/badge`} alt="OpenSSF Best Practices badge" referrerPolicy="no-referrer" className="h-4" /></a>
        <a href={`${OPENSSF}/baseline-1`} target="_blank" rel="noreferrer"><img src={`${OPENSSF}/baseline`} alt="OpenSSF Baseline badge" referrerPolicy="no-referrer" className="h-4" /></a>
        <a href={`${REPO}#our-security-commitment`} target="_blank" rel="noreferrer" className="underline underline-offset-2 xl:ml-1">Our security commitment</a>
      </span>
      <a href={REPO} target="_blank" rel="noreferrer" className="shrink-0 font-semibold underline-offset-2 hover:underline">Get IT-Kajigger</a>
    </div>
  );
}

function ServerAwayBanner() {
  if (!useServerAway()) return null;
  return (
    <div role="status" className="flex shrink-0 items-center gap-2 border-b border-amber-200 bg-amber-50 px-4 py-2 text-[13px] text-amber-900 print:hidden">
      <Unplug className="size-4 shrink-0" aria-hidden />
      <span><strong className="font-semibold">The server does not answer.</strong> This page shows what it loaded last, and keeps what you typed. It goes on by itself once the server is back.</span>
    </div>
  );
}

function MaintenanceBanner() {
  const status = useAuthStatus();
  const qc = useQueryClient();
  const isAdmin = useIsAdmin();
  const scope = useScope();
  // Follow maintenance mode while the app is open: it can start (an update) or end at any time. A write refused
  // for maintenance (api.ts) refreshes it at once.
  useEffect(() => {
    const on = () => void qc.invalidateQueries({ queryKey: ["auth-status"] });
    const timer = window.setInterval(on, 30_000);
    window.addEventListener("kj:maintenance", on);
    return () => {
      window.clearInterval(timer);
      window.removeEventListener("kj:maintenance", on);
    };
  }, [qc]);
  const m = status.data?.maintenance;
  if (!m) return null;
  return (
    <div role="status" className="flex shrink-0 items-center gap-3 border-b border-amber-200 bg-amber-50 px-4 py-2 text-[13px] text-amber-900 print:hidden">
      <Wrench className="size-4 shrink-0" />
      <span className="min-w-0 flex-1">
        <strong className="font-semibold">Maintenance mode:</strong> {m.reason}. Nothing can be changed until it ends (by {fmtDateTime(m.ends_at)} at the latest).
      </span>
      {isAdmin && <Link to={scope.to("/admin/updates")} className="shrink-0 font-semibold underline-offset-2 hover:underline">{m.run_id ? "See progress" : "Manage"}</Link>}
    </div>
  );
}

const HIDE_KEY = "kj.update.hidden";

function UpdateBanner() {
  const { data } = useUpdateStatus(false);
  const scope = useScope();
  const onUpdatesPage = useLocation().pathname.endsWith("/admin/updates");
  const [hidden, setHidden] = useState<string | null>(() => {
    try {
      return localStorage.getItem(HIDE_KEY);
    } catch {
      return null;
    }
  });
  if (onUpdatesPage || !data?.available || !data.latest || data.maintenance || hidden === data.latest.version) return null;
  if (data.run && !["succeeded", "failed", "rolled_back", "rollback_failed", "canceled"].includes(data.run.state)) return null;
  const hide = () => {
    try {
      localStorage.setItem(HIDE_KEY, data.latest!.version);
    } catch { /* storage unavailable */ }
    setHidden(data.latest!.version);
  };
  return (
    <div role="status" className="flex shrink-0 items-center gap-3 border-b border-brand-200 bg-brand-50 px-4 py-2 text-[13px] text-brand-900 print:hidden">
      <CloudDownload className="size-4 shrink-0" />
      <span className="min-w-0 flex-1">
        IT-Kajigger <strong className="font-semibold">{data.latest.version}</strong> is available (this server runs {data.version}).
        {httpUrl(data.latest.notes_url) && <> <a href={httpUrl(data.latest.notes_url)!} target="_blank" rel="noreferrer" className="font-semibold underline-offset-2 hover:underline">Release notes</a></>}
      </span>
      <Link to={scope.to("/admin/updates")} className="shrink-0 rounded-md bg-brand-600 px-2.5 py-1 font-semibold text-white hover:bg-brand-700">Update now</Link>
      <button type="button" onClick={hide} aria-label="Hide until the next release" title="Hide until the next release" className="shrink-0 rounded p-1 text-brand-700 hover:bg-brand-100">
        <X className="size-4" />
      </button>
    </div>
  );
}

const ROLLOUT_HIDE_KEY = "kj.rollout.hidden";

/** After a server update brings a newer agent build: devices still run an older agent, and no rollout offers the new
 * one yet. It can be hidden until the next agent version. */
function RolloutBanner() {
  const { data } = useUpdatesOverview({ refetchInterval: 10 * 60_000 });
  const scope = useScope();
  const onPage = useLocation().pathname.endsWith("/admin/agent-updates");
  const [hidden, setHidden] = useState<string | null>(() => {
    try {
      return localStorage.getItem(ROLLOUT_HIDE_KEY);
    } catch {
      return null;
    }
  });
  const need = rolloutNeeded(data);
  if (!need || onPage || hidden === need.version) return null;
  const hide = () => {
    try {
      localStorage.setItem(ROLLOUT_HIDE_KEY, need.version);
    } catch { /* storage unavailable */ }
    setHidden(need.version);
  };
  return (
    <div role="status" className="flex shrink-0 items-center gap-3 border-b border-amber-200 bg-amber-50 px-4 py-2 text-[13px] text-amber-900 print:hidden">
      <Rocket className="size-4 shrink-0" />
      <span className="min-w-0 flex-1">
        Agent <strong className="font-semibold">{need.version}</strong> is available, and {plural(need.behind, "device runs", "devices run")} an older agent. Start a rollout to update {need.behind === 1 ? "it" : "them"}, or have agents update automatically.
      </span>
      <Link to={scope.to("/admin/agent-updates")} className="shrink-0 rounded-md bg-amber-600 px-2.5 py-1 font-semibold text-white hover:bg-amber-700">Start a rollout</Link>
      <button type="button" onClick={hide} aria-label="Hide until the next agent version" title="Hide until the next agent version" className="shrink-0 rounded p-1 text-amber-700 hover:bg-amber-100">
        <X className="size-4" />
      </button>
    </div>
  );
}

const HTTPS_HIDE_KEY = "kj.https.hidden";

/** A certificate that expired, failed to renew, or does not match the server's address. A warning can be hidden until its
 * text changes; an error only for this browser session. */
function HttpsBanner() {
  const { data } = useQuery({
    queryKey: PROBLEM_KEY,
    queryFn: () => api.get<{ problem: { severity: "warning" | "error"; message: string } | null }>("/system/https/problem"),
    refetchInterval: 10 * 60_000,
    staleTime: 60_000,
    retry: false,
  });
  const scope = useScope();
  const onPage = useLocation().pathname.endsWith("/admin/https");
  const p = data?.problem;
  const store = p?.severity === "error" ? "session" : "local";
  const read = () => {
    try {
      return (store === "session" ? sessionStorage : localStorage).getItem(HTTPS_HIDE_KEY);
    } catch {
      return null;
    }
  };
  const [hidden, setHidden] = useState<string | null>(read);
  useEffect(() => setHidden(read()), [store]); // eslint-disable-line react-hooks/exhaustive-deps
  if (!p || onPage || hidden === p.message) return null;
  const hide = () => {
    try {
      (store === "session" ? sessionStorage : localStorage).setItem(HTTPS_HIDE_KEY, p.message);
    } catch { /* storage unavailable */ }
    setHidden(p.message);
  };
  const error = p.severity === "error";
  return (
    <div role="status" className={`flex shrink-0 items-center gap-3 border-b px-4 py-2 text-[13px] print:hidden ${error ? "border-red-200 bg-red-50 text-red-900" : "border-amber-200 bg-amber-50 text-amber-900"}`}>
      <Lock className="size-4 shrink-0" />
      <span className="min-w-0 flex-1"><strong className="font-semibold">HTTPS:</strong> {p.message}</span>
      <Link to={scope.to("/admin/https")} className="shrink-0 font-semibold underline-offset-2 hover:underline">Fix it</Link>
      <button type="button" onClick={hide} aria-label="Hide" title="Hide" className={`shrink-0 rounded p-1 ${error ? "text-red-700 hover:bg-red-100" : "text-amber-700 hover:bg-amber-100"}`}>
        <X className="size-4" />
      </button>
    </div>
  );
}

const BACKUP_HIDE_KEY = "kj.backup.hidden";

/** A scheduled server backup that failed or did not run, or a backup that does not restore. It can be hidden for this
 * browser session only: it comes back until a backup succeeds. */
function BackupBanner() {
  const { data } = useQuery({
    queryKey: BACKUP_PROBLEM_KEY,
    queryFn: () => api.get<{ problem: BackupProblem | null }>("/system/backups/problem"),
    refetchInterval: 10 * 60_000,
    staleTime: 60_000,
    retry: false,
  });
  const scope = useScope();
  const onPage = useLocation().pathname.endsWith("/admin/server-backups");
  const [hidden, setHidden] = useState<string | null>(() => {
    try {
      return sessionStorage.getItem(BACKUP_HIDE_KEY);
    } catch {
      return null;
    }
  });
  const p = data?.problem;
  if (!p || onPage || hidden === p.message) return null;
  const hide = () => {
    try {
      sessionStorage.setItem(BACKUP_HIDE_KEY, p.message);
    } catch { /* storage unavailable */ }
    setHidden(p.message);
  };
  return (
    <div role="status" className="flex shrink-0 items-center gap-3 border-b border-red-200 bg-red-50 px-4 py-2 text-[13px] text-red-900 print:hidden">
      <Archive className="size-4 shrink-0" />
      <span className="min-w-0 flex-1"><strong className="font-semibold">{p.title}:</strong> {p.message}</span>
      <Link to={scope.to("/admin/server-backups")} className="shrink-0 font-semibold underline-offset-2 hover:underline">Open Server backups</Link>
      <button type="button" onClick={hide} aria-label="Hide" title="Hide for this session" className="shrink-0 rounded p-1 text-red-700 hover:bg-red-100">
        <X className="size-4" />
      </button>
    </div>
  );
}
