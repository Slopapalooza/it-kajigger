// A toast on any page when an admin access request starts waiting for approval, for a technician who can approve it.
// The alert channels (notify_new_requests) reach technicians away from the portal; this reaches the ones looking at it.
import { useQuery } from "@tanstack/react-query";
import { Bell } from "lucide-react";
import { useEffect, useRef } from "react";
import { useNavigate } from "react-router";
import { useFeedback } from "@/components/ui";
import { api, type List } from "@/lib/api";
import { can, useMode, useScope, useUser } from "@/lib/scope";
import { jitApi, PERM, type RequestRow } from "./api";
import { PlainText } from "./shared";
import { claimIds, newlyWaiting, type ClaimStore } from "./waitingFacts";

/** More new requests than this in one answer become one toast that counts them. */
const MAX_SINGLE = 3;

const clip = (v: string | null | undefined, max = 80) => (v && v.length > max ? `${v.slice(0, max)} [shortened]` : v);

/** localStorage, or null where the page cannot reach it (blocked storage). */
function pageStore(): ClaimStore {
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

/** Claims ids for this tab (claimIds): under a Web Lock where the page has them; on plain http there are none. */
const claim = (userId: number, ids: readonly number[]) =>
  claimIds(`kj.jit.waiting-toasted.${userId}`, ids, pageStore(), typeof navigator !== "undefined" ? navigator.locks : undefined);

export function WaitingToasts() {
  const user = useUser();
  // Approving needs jit.approve and a user who is not read-only; one needing security review also needs jit.security.
  const canApprove = user.role !== "readonly" && can(user, PERM.approve);
  const canSecurity = can(user, PERM.security);
  const { single } = useMode();
  const { forClient } = useScope();
  const { toast } = useFeedback();
  const navigate = useNavigate();
  // Every client this technician may see, whatever page is open: the server scopes the list to them.
  const q = useQuery({
    queryKey: ["jit", "waiting-toasts", user.id],
    queryFn: () => api.get<List<RequestRow>>(jitApi.requestsPath, { state: "awaiting_approval", sort: "-created_at", limit: 50 }),
    enabled: canApprove,
    refetchInterval: 30_000,
    retry: false,
  });
  const seen = useRef<{ user: number; ids: Set<number> } | null>(null);
  const handled = useRef<unknown>(null);
  useEffect(() => {
    if (!canApprove) seen.current = handled.current = null;
  }, [canApprove]);
  useEffect(() => {
    if (!canApprove || !q.data || handled.current === q.data) return;
    handled.current = q.data;
    const prior = seen.current?.user === user.id ? seen.current.ids : null;
    const { fresh, seen: ids } = newlyWaiting(Array.isArray(q.data.items) ? q.data.items : [], prior, canSecurity);
    seen.current = { user: user.id, ids };
    if (fresh.length === 0) return;
    const show = (mine: Set<number>) => {
      const shown = fresh.filter((r) => mine.has(r.id));
      if (shown.length === 0) return;
      const open = (path: string) => ({ label: "Open requests", onClick: () => navigate(path) });
      if (shown.length > MAX_SINGLE) {
        toast(`${shown.length} admin access requests are waiting for approval.`, "info", { icon: Bell, action: open("/jit") });
        return;
      }
      for (const r of shown) {
        toast(
          <span>
            Admin access requested: <PlainText value={clip(r.display_name)} empty="(no name)" /> on{" "}
            <PlainText value={clip(r.device_name)} empty="a device" />
            {!single && r.client_name ? <> (<PlainText value={clip(r.client_name)} />)</> : null}
          </span>,
          "info",
          { icon: Bell, action: open(forClient(r.client_id, "/jit")) },
        );
      }
    };
    void claim(user.id, fresh.map((r) => r.id)).then(show);
  }, [q.data, canApprove, canSecurity, user.id, single, forClient, toast, navigate]);
  return null;
}
