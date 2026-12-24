import { QueryClient, QueryClientProvider, useQueryClient } from "@tanstack/react-query";
import { StrictMode, useEffect, useRef, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { BrowserRouter, Navigate, Outlet, Route, Routes, useLocation, useNavigate } from "react-router";
import "./app.css";
import { CustomerFacing, FeedbackProvider, Loading } from "./components/ui";
import AppShell from "./layout/AppShell";
import { watchActivity } from "./lib/activity";
import { api, ApiError } from "./lib/api";
import { shouldLoadNewBuild } from "./lib/build";
import { useAuthStatus, useMode, useScope } from "./lib/scope";
import { msp } from "./components/MspOnly";
import { Login, Setup } from "./pages/Auth";
import { automationRoutes } from "./pages/automation/routes";
import PayPage from "./pages/billing/PayPage";
import { billingRoutes } from "./pages/billing/routes";
import Clients from "./pages/Clients";
import Dashboard from "./pages/Dashboard";
import NotFound from "./pages/NotFound";
import { netboxRoutes } from "./pages/netbox/routes";
import { psaRoutes } from "./pages/psa/routes";
import { jitQrRoute, jitRoutes } from "./pages/jit/routes";
import { rmmRoutes } from "./pages/rmm/routes";
import QuoteView from "./pages/billing/QuoteView";
import { portalRoutes } from "./pages/portal";
import { reportRoutes } from "./pages/reports";

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 5_000,
      refetchOnWindowFocus: false,
      retry: (count, err) => !(err instanceof ApiError && err.status >= 400 && err.status < 500) && count < 2,
    },
  },
});

function RequireAuth({ children }: { children: ReactNode }) {
  const status = useAuthStatus();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const location = useLocation();
  useEffect(() => {
    const onUnauthorized = () => {
      // The session ended: cached data belongs to whoever was signed in, so none of it survives to the next sign-in.
      navigate("/login", { state: { from: location.pathname + location.search } });
      qc.clear();
    };
    window.addEventListener("kj:unauthorized", onUnauthorized);
    return () => window.removeEventListener("kj:unauthorized", onUnauthorized);
  }, [location.pathname, location.search]); // eslint-disable-line react-hooks/exhaustive-deps
  useEffect(() => watchActivity(() => void api.get("/auth/status").catch(() => undefined)), []);
  if (status.isLoading) return <div className="pt-24"><Loading /></div>;
  if (status.data?.needs_setup) return <Navigate to="/setup" replace />;
  if (!status.data?.user) return <SignedOut from={location.pathname + location.search} />;
  return <>{children}</>;
}

/** The session ended without a request failing (the status check found nobody signed in): drop what the previous
 * technician's pages cached, so the next person to sign in on this tab never sees it, and come back here after. */
function SignedOut({ from }: { from: string }) {
  const qc = useQueryClient();
  useEffect(() => {
    qc.removeQueries({ predicate: (q) => q.queryKey[0] !== "auth-status" });
  }, [qc]);
  return <Navigate to="/login" replace state={{ from }} />;
}

/** After a server upgrade, loads the new UI on the next change of page (see lib/build.ts). The router has already
 * moved to the new address, so reloading opens the page the technician asked for. */
function LoadNewBuild() {
  const { pathname } = useLocation();
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;
      return;
    }
    if (shouldLoadNewBuild()) window.location.reload();
  }, [pathname]);
  return null;
}

function ScopedNotFound() {
  const { base } = useScope();
  return <NotFound home={base || "/"} />;
}

/** "/c/:clientId/x" in MSP mode. Single company mode has no client addresses: links to one go to "/x". */
function ClientScope() {
  const { single } = useMode();
  const { pathname, search, hash } = useLocation();
  if (single) return <Navigate to={(pathname.replace(/^\/c\/[^/]+/, "") || "/") + search + hash} replace />;
  return <Outlet />;
}

/** Pages available both for all clients ("/x") and for one client ("/c/:clientId/x"). */
function scopedRoutes() {
  return (
    <>
      <Route index element={<Dashboard />} />
      <Route path="clients" element={msp(<Clients />)} />
      {psaRoutes()}
      {billingRoutes()}
      {rmmRoutes()}
      {jitRoutes()}
      {automationRoutes()}
      {netboxRoutes()}
      {reportRoutes()}
      <Route path="*" element={<ScopedNotFound />} />
    </>
  );
}

/** The path the app is served under: "/" unless KAJIGGER_DEMO_BASE sets another path for the demo build (vite.config.ts). */
const ROUTER_BASE = import.meta.env.BASE_URL.replace(/\/$/, "") || "/";

// Reuse the root across hot reloads in development (creating a second root on the same node breaks React).
function renderApp() {
  const container = document.getElementById("root")! as HTMLElement & { __kjRoot?: ReturnType<typeof createRoot> };
  (container.__kjRoot ??= createRoot(container)).render(
    <StrictMode>
      <QueryClientProvider client={queryClient}>
        <FeedbackProvider>
          <BrowserRouter basename={ROUTER_BASE}>
            <LoadNewBuild />
            <Routes>
              <Route path="/login" element={<Login />} />
              <Route path="/setup" element={<Setup />} />
              {/* Pages customers see: plain errors, never the internal error picture. */}
              <Route element={<CustomerFacing><Outlet /></CustomerFacing>}>
                <Route path="/pay/:key" element={<PayPage />} />
                <Route path="/quote/:key" element={<QuoteView />} />
                {portalRoutes()}
              </Route>
              {jitQrRoute()}
              <Route element={<RequireAuth><AppShell /></RequireAuth>}>
                <Route path="/c/:clientId" element={<ClientScope />}>{scopedRoutes()}</Route>
                <Route path="/">{scopedRoutes()}</Route>
              </Route>
            </Routes>
          </BrowserRouter>
        </FeedbackProvider>
      </QueryClientProvider>
    </StrictMode>,
  );
}

// Development only: canned Admin access answers while the server lacks them. A dynamic import inside the DEV branch,
// so the production build has no chunk for the mock and none of its sample data (a static import kept its top-level
// data in the bundle). The app renders after the mock is installed, so the first requests already see it.
if (import.meta.env.MODE === "demo") {
  // The demo build (docs/demo.md): a fake API with fictional data answers every request in the browser. The same
  // pattern as the dev mock below: a dynamic import behind a build-time constant, so other builds contain none of it.
  import("./demo/install")
    .then((m) => m.installDemo())
    .catch((e: unknown) => console.error("The demo data did not load.", e))
    .finally(renderApp);
} else if (import.meta.env.DEV) {
  import("./pages/jit/devMock")
    .then((m) => m.installJitDevMock())
    .catch((e: unknown) => console.error("The Admin access dev mock did not load.", e))
    .finally(renderApp);
} else {
  renderApp();
}
