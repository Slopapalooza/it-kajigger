// Session and client scope. Every page exists at "/x" (all clients) and "/c/:clientId/x" (one client).
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { useParams } from "react-router";
import { api, type Query } from "./api";

export type User = {
  id: number; email: string; name: string; role: "admin" | "technician" | "readonly"; role_name: string; permissions: string[];
  all_clients: boolean; client_ids: number[]; totp_enabled: boolean; has_password: boolean; sso_linked: boolean; preferences: Record<string, any>;
};
export type AuthStatus = {
  needs_setup: boolean; user: User | null; company_name: string | null;
  /** The server was set up before but has no accounts now: its first-run page opens again only on the server. */
  setup_closed?: boolean;
  /** The company logo's address, "" when none is uploaded. */
  logo_url?: string;
  sso?: { enabled: boolean; label: string; password_login: "all" | "admins" };
  /** The server version (signed-in users only). */
  version?: string;
  /** The operating mode: "msp" serves client companies, "single" one organization's own IT (see useMode). */
  mode?: "msp" | "single";
  /** The client that is the company in single company mode (signed-in users only). */
  company_client_id?: number;
  /** Maintenance mode, when it is on: changes are refused until it ends. */
  maintenance?: { reason: string; started_at: string; started_by: string; ends_at: string; run_id?: string } | null;
};

export type Client = {
  id: number; name: string; abbreviation: string | null; type: string | null; website: string | null; phone: string | null; email: string | null;
  address: string | null; city: string | null; state: string | null; postal_code: string | null; country: string | null; notes: string | null;
  tags: string[]; netbox_tenant_id: number | null; netbox_tenant_slug: string | null; netbox_tenant_name: string | null;
  device_approval: "automatic" | "manual"; archived_at: string | null; created_at: string;
  contact_count: number; device_count: number; devices_online: number; open_tickets: number; open_alerts: number;
};

export function useAuthStatus() {
  return useQuery({ queryKey: ["auth-status"], queryFn: () => api.get<AuthStatus>("/auth/status"), staleTime: 60_000, retry: false });
}

/** The signed-in user. Only call inside the authenticated shell. */
export function useUser(): User {
  const { data } = useAuthStatus();
  return data!.user!;
}

export function useCanWrite(): boolean {
  return useUser().role !== "readonly";
}

export function useIsAdmin(): boolean {
  return useUser().role === "admin";
}

/** Whether the technician's role allows a permission (any of several). Administrators can do everything. */
export function can(user: User, perm: string | string[]): boolean {
  if (user.role === "admin") return true;
  const list = Array.isArray(perm) ? perm : [perm];
  return list.some((p) => user.permissions?.includes(p));
}

export function useCan(perm: string | string[]): boolean {
  return can(useUser(), perm);
}

/**
 * Whether the technician may change records guarded by a permission: the role has it and the user is not read-only.
 * Use the permission the server checks for the writes on that page, so the UI never offers an action that fails.
 */
export function useCanEdit(perm: string | string[]): boolean {
  const user = useUser();
  return user.role !== "readonly" && can(user, perm);
}

export type Mode = {
  /** Single company mode: one organization's own IT. No client switching, billing, or accounting. */
  single: boolean;
  /** The client record that is the company (single company mode only). */
  companyId?: number;
};

/**
 * The operating mode. In single company mode the whole UI is scoped to the company (useScope reports it as the
 * selected client at every address), and MSP-only menus, pages, and controls are hidden.
 */
export function useMode(): Mode {
  const { data } = useAuthStatus();
  const single = data?.mode === "single" && !!data.company_client_id;
  return { single, companyId: single ? data!.company_client_id : undefined };
}

export type Scope = {
  /** Selected client id, or undefined when viewing all clients. */
  clientId?: number;
  client?: Client;
  /** URL prefix for links that should stay in the current scope ("" or "/c/12"). */
  base: string;
  /** Build an in-scope path: to("/tickets") -> "/c/12/tickets". */
  to: (path: string) => string;
  /** Path scoped to a specific client, regardless of the current scope. */
  forClient: (clientId: number | null | undefined, path: string) => string;
  /** `{client_id}` when one client is selected, `{}` otherwise (and always in single company mode); spread into list queries. */
  query: Query;
};

export function useScope(): Scope {
  const params = useParams();
  const mode = useMode();
  // Single company mode: always the company, at the plain addresses ("/tickets"; "/c/:id/..." redirects there).
  const id = mode.single ? mode.companyId : params.clientId ? Number(params.clientId) : undefined;
  const { data } = useQuery({
    queryKey: ["client", id],
    queryFn: () => api.get<Client>(`/clients/${id}`),
    enabled: !!id,
    staleTime: 30_000,
  });
  const base = id && !mode.single ? `/c/${id}` : "";
  return {
    clientId: id,
    client: data,
    base,
    to: (path) => base + path,
    forClient: (cid, path) => (cid && !mode.single ? `/c/${cid}${path}` : path),
    // Single company mode lists everything (no client filter): there is one company, and records without a client
    // (tickets from unknown senders, stock purchases) must not disappear.
    query: id && !mode.single ? { client_id: id } : {},
  };
}

/**
 * The scope of the NetBox pages. Single company mode shows all of NetBox (an organization's own NetBox rarely uses
 * tenants), not the company's tenant; MSP mode is the same as useScope.
 */
export function useNetBoxScope(): Scope {
  const scope = useScope();
  const { single } = useMode();
  if (!single) return scope;
  return { ...scope, clientId: undefined, client: undefined, query: {} };
}

export function useInvalidate() {
  const qc = useQueryClient();
  return (...keys: string[]) => {
    for (const k of keys) void qc.invalidateQueries({ predicate: (q) => q.queryKey.some((part) => typeof part === "string" && part.startsWith(k)) });
  };
}
