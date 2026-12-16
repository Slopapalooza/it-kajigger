// Links between the Admin access pages, under each page's header.
import { useQuery } from "@tanstack/react-query";
import { NavLink } from "react-router";
import { cx } from "@/components/ui";
import { useScope } from "@/lib/scope";
import { jitApi, jitKey } from "./api";

/** Counts for the queue header and badges (GET /jit/summary), in the page's client scope. */
export function useSummary() {
  const scope = useScope();
  return useQuery({ queryKey: jitKey("summary", scope.query), queryFn: () => jitApi.summary(scope.query), refetchInterval: 15_000 });
}

const LINKS = [
  { path: "/jit", label: "Requests", end: true, badge: "awaiting_approval" as const },
  { path: "/jit/leases", label: "Admin sessions", badge: "closure_unverified" as const },
  { path: "/jit/rules", label: "Rules" },
  { path: "/jit/catalog", label: "Catalog" },
  { path: "/jit/blocklist", label: "Blocklist" },
  { path: "/jit/capabilities", label: "Device support" },
  { path: "/jit/audit", label: "Audit" },
  { path: "/jit/settings", label: "Settings" },
];

export function JitNav() {
  const scope = useScope();
  const { data } = useSummary();
  return (
    <nav aria-label="Admin access" className="mb-4 flex flex-wrap gap-1 max-md:flex-nowrap max-md:overflow-x-auto max-md:py-px">
      {LINKS.map((l) => {
        const n = l.badge ? data?.[l.badge] ?? 0 : 0;
        return (
          <NavLink
            key={l.path}
            to={scope.to(l.path)}
            end={l.end}
            className={({ isActive }) => cx(
              "flex h-8 items-center gap-1.5 rounded-lg px-3 text-[13px] font-medium whitespace-nowrap ring-1",
              isActive ? "bg-white text-brand-700 shadow-card ring-ink-200" : "text-ink-600 ring-transparent hover:bg-white/70 hover:text-ink-900",
            )}
          >
            {l.label}
            {n > 0 && (
              <span className={cx("rounded-full px-1.5 text-[11px] font-semibold tabular-nums", l.badge === "closure_unverified" ? "bg-red-50 text-red-700" : "bg-ink-100 text-ink-600")}>
                {n}<span className="sr-only">{l.badge === "closure_unverified" ? " whose end is not confirmed" : " waiting"}</span>
              </span>
            )}
          </NavLink>
        );
      })}
    </nav>
  );
}
