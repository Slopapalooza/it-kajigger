// List helpers that complement components/table.tsx: URL-synced filters and client-side lists for small endpoints.
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { useLocation, useSearchParams } from "react-router";
import type { ListState } from "@/components/table";
import { useDebounced } from "@/components/ui";
import { api, type List, type Query } from "@/lib/api";

/**
 * Changes query-string parameters in place (no new history entry). It starts from the live URL rather than the last render's copy,
 * so two changes made in quick succession never overwrite each other.
 */
export function usePatchParams(): (fn: (p: URLSearchParams) => void) => void {
  const [, setSp] = useSearchParams();
  return useCallback((fn) => {
    const next = new URLSearchParams(window.location.search);
    fn(next);
    setSp(next, { replace: true });
  }, [setSp]);
}

/** Sets a parameter, or removes it when the value is empty. */
export function putParam(p: URLSearchParams, key: string, value: string | null | undefined) {
  if (value) p.set(key, value);
  else p.delete(key);
}

/** One query-string parameter as state. Setting the fallback value removes it from the URL. */
export function useParam(key: string, fallback = ""): [string, (v: string) => void] {
  const [sp] = useSearchParams();
  const patch = usePatchParams();
  const value = sp.get(key) ?? fallback;
  const set = useCallback((v: string) => patch((p) => putParam(p, key, v === fallback ? "" : v)), [key, fallback, patch]);
  return [value, set];
}

export type UrlList<T> = ListState<T> & {
  /** Current filter values (only the keys present in the URL). */
  filters: Record<string, string>;
  setFilter: (key: string, value: string | null | undefined) => void;
  /** Replace every filter at once (search, sort, and page are reset). */
  replaceFilters: (next: Record<string, string>) => void;
};

/**
 * A server list whose search, sort, page, and filters live in the query string, so a filtered view can be bookmarked and linked to.
 * `keys` lists the filter parameters passed through to the API.
 */
export function useUrlList<T = Record<string, any>>(path: string, base: Query, opts: { keys: readonly string[]; pageSize?: number; refetchInterval?: number }): UrlList<T> {
  const pageSize = opts.pageSize ?? 50;
  const [sp, setSp] = useSearchParams();
  const urlQ = sp.get("q") ?? "";
  const sort = sp.get("sort") ?? "";
  const page = Math.max(0, Number(sp.get("page") ?? 0) || 0);

  const filters = useMemo(() => {
    const f: Record<string, string> = {};
    for (const k of opts.keys) {
      const v = sp.get(k);
      if (v) f[k] = v;
    }
    return f;
  }, [sp]); // eslint-disable-line react-hooks/exhaustive-deps

  const update = usePatchParams();

  // The search box is local state, debounced into the URL. A URL change from elsewhere (a link, a saved group) flows back in.
  const [q, setQ] = useState(urlQ);
  const dq = useDebounced(q);
  const written = useRef(urlQ);
  useEffect(() => {
    if (urlQ !== written.current) {
      written.current = urlQ;
      setQ(urlQ);
    }
  }, [urlQ]);
  useEffect(() => {
    if (dq === written.current) return;
    written.current = dq;
    update((p) => {
      if (dq) p.set("q", dq);
      else p.delete("q");
      p.delete("page");
    });
  }, [dq]); // eslint-disable-line react-hooks/exhaustive-deps

  const full = { ...base, ...filters, q: urlQ, sort, limit: pageSize, offset: page * pageSize };
  const res = useQuery({
    queryKey: ["list", path, full],
    queryFn: ({ signal }) => api.get<List<T>>(path, full, signal),
    placeholderData: keepPreviousData,
    refetchInterval: opts.refetchInterval,
  });

  return {
    rows: res.data?.items ?? [], total: res.data?.total ?? 0, loading: res.isLoading, fetching: res.isFetching, error: res.error,
    q, setQ, sort,
    setSort: (v) => update((p) => { putParam(p, "sort", v); p.delete("page"); }),
    page,
    setPage: (v) => update((p) => putParam(p, "page", v > 0 ? String(v) : "")),
    pageSize, refetch: () => void res.refetch(),
    filters,
    setFilter: (key, value) => update((p) => { putParam(p, key, value); p.delete("page"); }),
    replaceFilters: (next) => {
      written.current = next.q ?? "";
      setQ(next.q ?? "");
      setSp(new URLSearchParams(next), { replace: true });
    },
  };
}

type Source<T> = { data?: T[]; isLoading: boolean; isFetching: boolean; error: unknown; refetch: () => unknown };

/** Search, sort, and page an already-loaded array so it can be shown with DataTable. For endpoints that return everything at once. */
export function useLocalList<T extends Record<string, any>>(src: Source<T>, opts: { text?: (row: T) => string; filter?: (row: T) => boolean; pageSize?: number; sort?: string } = {}): ListState<T> {
  const pageSize = opts.pageSize ?? 100;
  const [q, setQ] = useState("");
  const [sort, setSort] = useState(opts.sort ?? "");
  const [page, setPage] = useState(0);
  const { text, filter } = opts;
  const rows = useMemo(() => {
    const needle = q.trim().toLowerCase();
    let out = (src.data ?? []).filter((r) => (!filter || filter(r)) && (!needle || (text ? text(r) : JSON.stringify(r)).toLowerCase().includes(needle)));
    if (sort) {
      const desc = sort.startsWith("-");
      const field = sort.replace(/^-/, "");
      out = [...out].sort((a, b) => {
        const x = a[field], y = b[field];
        if (x == null && y == null) return 0;
        if (x == null) return 1;
        if (y == null) return -1;
        const c = typeof x === "number" && typeof y === "number" ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true, sensitivity: "base" });
        return desc ? -c : c;
      });
    }
    return out;
  }, [src.data, q, sort, filter, text]);
  const pages = Math.max(1, Math.ceil(rows.length / pageSize));
  const current = Math.min(page, pages - 1);
  return {
    rows: rows.slice(current * pageSize, (current + 1) * pageSize), total: rows.length, loading: src.isLoading, fetching: src.isFetching, error: src.error,
    q, setQ: (v) => { setQ(v); setPage(0); }, sort, setSort: (v) => { setSort(v); setPage(0); }, page: current, setPage, pageSize, refetch: () => void src.refetch(),
  };
}

/** Fetches every item of a list endpoint (up to `limit`) as a plain array. */
export function useAll<T>(key: string, path: string, query: Query = {}, opts: { refetchInterval?: number; enabled?: boolean; limit?: number } = {}) {
  return useQuery({
    queryKey: [key, path, query],
    queryFn: async ({ signal }) => (await api.get<List<T>>(path, { limit: opts.limit ?? 1000, ...query }, signal)).items ?? [],
    refetchInterval: opts.refetchInterval,
    enabled: opts.enabled ?? true,
    placeholderData: keepPreviousData,
  });
}

// The Devices list a device page's back link returns to: the folder, filters, search, and page last shown.
const DEVICES_LIST_KEY = "kj.devices.list";

/** Remembers the Devices list's address for the browser session (the Devices page calls it). */
export function useRememberDevicesList() {
  const { pathname, search } = useLocation();
  useEffect(() => {
    try {
      sessionStorage.setItem(DEVICES_LIST_KEY, pathname + search);
    } catch {
      // Storage is off: the back link goes to the plain list.
    }
  }, [pathname, search]);
}

/**
 * Where "Devices" on a device page goes: the last Devices list shown, when it was the all-clients list or this scope's
 * (`devicesPath`), else the plain list. A device opened from the all-clients list has its client's address, so both count.
 */
export function devicesListBack(devicesPath: string): string {
  const shows = (last: string, path: string) => last === path || last.startsWith(path + "?");
  try {
    const last = sessionStorage.getItem(DEVICES_LIST_KEY);
    if (last && (shows(last, devicesPath) || shows(last, "/devices"))) return last;
  } catch {
    // Storage is off.
  }
  return devicesPath;
}
