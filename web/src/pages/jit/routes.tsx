import { Route } from "react-router";
import { EmptyState } from "@/components/ui";
import { ShieldUser } from "lucide-react";
import { useCan } from "@/lib/scope";
import type { ReactNode } from "react";
import Audit from "./Audit";
import Blocklist from "./Blocklist";
import CapabilitiesPage from "./Capabilities";
import Catalog from "./Catalog";
import Leases from "./Leases";
import QrApprove from "./QrApprove";
import Queue from "./Queue";
import RequestDetail from "./RequestDetail";
import RuleEditor from "./RuleEditor";
import Rules from "./Rules";
import Settings from "./Settings";
import { PERM } from "./api";

/** Every Admin access page needs jit.view; the server refuses the data otherwise, so say so instead of failing. */
function ViewGate({ children }: { children: ReactNode }) {
  const allowed = useCan(PERM.view);
  if (!allowed) {
    return <EmptyState icon={ShieldUser} title="No access to admin access requests">Your role does not include viewing admin access requests. An administrator can add it to your role.</EmptyState>;
  }
  return <>{children}</>;
}

const gate = (el: ReactNode) => <ViewGate>{el}</ViewGate>;

/** Routes for this area, mounted both at "/" (all clients) and "/c/:clientId" (one client). Paths are relative. */
export function jitRoutes() {
  return (
    <>
      <Route path="jit" element={gate(<Queue />)} />
      <Route path="jit/requests/:id" element={gate(<RequestDetail />)} />
      <Route path="jit/leases" element={gate(<Leases />)} />
      <Route path="jit/rules" element={gate(<Rules />)} />
      <Route path="jit/rules/:id" element={gate(<RuleEditor />)} />
      <Route path="jit/catalog" element={gate(<Catalog />)} />
      <Route path="jit/blocklist" element={gate(<Blocklist />)} />
      <Route path="jit/audit" element={gate(<Audit />)} />
      <Route path="jit/capabilities" element={gate(<CapabilitiesPage />)} />
      <Route path="jit/settings" element={gate(<Settings />)} />
    </>
  );
}

/** The phone-friendly QR approval page: outside the client scope and outside the app shell (it signs in on its own). */
export function jitQrRoute() {
  return <Route path="/jit/qr/:challengeId" element={<QrApprove />} />;
}
