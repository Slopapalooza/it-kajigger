// Registry panel: a key's subkeys and values, a search under it, and changes to values and keys. Every change names
// what it expects to replace and is exported before it runs, so it can be put back from the device's registry
// changes. HKLM\SAM and HKLM\SECURITY are never read, and values that hold secrets show masked.
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  ChevronDown, ChevronRight, Copy, Download, Folder, FolderLock, FolderPlus, Link2, Lock, Pencil, Plus, RefreshCcw, Search,
  TextCursorInput, Trash2, Undo2, UserRound, X,
} from "lucide-react";
import { useMemo, useRef, useState, type ReactNode } from "react";
import { useSearchParams } from "react-router";
import { Badge, Button, Card, Checkbox, cx, EmptyState, ErrorNote, Field, HelpTip, Input, Loading, Menu, Modal, Select, Textarea, Tooltip, useFeedback, type MenuItem } from "@/components/ui";
import { SearchInput } from "@/components/table";
import { api, errorMessage, type List } from "@/lib/api";
import { fmtBytes, fmtDateTime } from "@/lib/format";
import { useInvalidate } from "@/lib/scope";
import { ghostCall, statusLabel, statusTone, useGhostRead, type CallResult, type Operation, type Workspace } from "./api";
import { ReadOnlyBadge } from "./parts";
import { ChangeDialog, outcomeMessage, type ChangeRequest } from "./ChangeDialog";

// ---------------------------------------------------------------- shapes (agent protocol 11.2)

export type RegRoot = "HKLM" | "HKU" | "HKCR" | "HKCC";
export type RegView = "64" | "32";
export type RegFormat = "string" | "multi" | "dword" | "qword" | "hex";

export type RegSubkey = {
  name: string; subkeys?: number; denied?: boolean; blocked?: boolean; link?: boolean;
  /** HKU only: the profile's account, whether it is the per-user classes hive, and whether that user is signed in. */
  user?: string; classes?: boolean; signed_in?: boolean;
};

export type RegValue = {
  name: string; type: string; size: number; format: RegFormat; data: unknown; fingerprint: string; truncated?: boolean; masked?: boolean;
};

export type RegKeyInfo = { subkeys: number; values: number; stamp: string; modified: string | null };

export type RegListing = {
  root: RegRoot; path: string; view?: RegView; real?: string; exists?: false; denied?: true;
  key?: RegKeyInfo; subkeys?: RegSubkey[]; subkeys_total?: number; more?: boolean; values?: RegValue[]; values_more?: boolean;
};

export type RegMatch = { path: string; kind: "key" | "value" | "data"; value?: string; type?: string; data?: string };
export type RegSearch = { matches: RegMatch[]; keys_scanned: number; denied: number; stopped: "limit" | "time" | "canceled" | null; seconds: number };

export type RegState = Partial<RegValue> & Partial<RegKeyInfo> & { exists?: boolean; keys?: number };

export type RegistryChange = {
  op_id: string; workspace_id: number; operation: string; summary: string; status: Operation["status"]; error: string | null;
  result: { key?: string; before?: RegState; after?: RegState; actual?: RegState; masked_not_exported?: number } | null;
  can_undo: boolean; has_export: boolean; created_at: string; finished_at: string | null; technician: string | null;
};

export const REG_ROOTS: { root: RegRoot; full: string; help: string }[] = [
  { root: "HKLM", full: "HKEY_LOCAL_MACHINE", help: "The computer's settings, software, and services" },
  { root: "HKU", full: "HKEY_USERS", help: "Loaded user profiles; a signed-in user's HKCU is here" },
  { root: "HKCR", full: "HKEY_CLASSES_ROOT", help: "File types and COM registrations" },
  { root: "HKCC", full: "HKEY_CURRENT_CONFIG", help: "The current hardware profile" },
];
const FULL: Record<RegRoot, string> = Object.fromEntries(REG_ROOTS.map((r) => [r.root, r.full])) as Record<RegRoot, string>;

const TYPES = ["REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_DWORD", "REG_QWORD", "REG_BINARY", "REG_NONE"] as const;

// ---------------------------------------------------------------- formatting

const join = (path: string, name: string) => (path ? `${path}\\${name}` : name);
const parentOf = (path: string) => (path.includes("\\") ? path.slice(0, path.lastIndexOf("\\")) : "");
const leafOf = (path: string) => path.slice(path.lastIndexOf("\\") + 1);
export const valueLabel = (name: string) => (name === "" ? "(Default)" : name);

export function keyText(root: RegRoot, path: string, view: RegView = "64") {
  return `${root}${path ? `\\${path}` : ""}${view === "32" ? " (32-bit view)" : ""}`;
}

/** Reads an address as typed or pasted: HKLM\…, HKEY_LOCAL_MACHINE\…, or Computer\HKEY_LOCAL_MACHINE\…. */
export function parseAddress(text: string): { root: RegRoot; path: string } | { error: string } {
  const parts = text.trim().replace(/\//g, "\\").split("\\").filter(Boolean);
  if (parts[0]?.toLowerCase() === "computer") parts.shift();
  const head = (parts.shift() ?? "").toUpperCase();
  if (head === "HKCU" || head === "HKEY_CURRENT_USER") {
    return { error: "HKCU belongs to one user: open HKU and pick their profile (it says who is signed in)." };
  }
  const found = REG_ROOTS.find((r) => r.root === head || r.full === head);
  if (!found) return { error: "Start with HKLM, HKU, HKCR, or HKCC." };
  return { root: found.root, path: parts.join("\\") };
}

function hex32(n: number) {
  return `0x${n.toString(16).padStart(8, "0")}`;
}

function qwordHex(s: string) {
  try {
    return `0x${BigInt(s).toString(16).padStart(16, "0")}`;
  } catch {
    return "";
  }
}

function hexBytes(s: string, max = 48) {
  const pairs = s.match(/../g) ?? [];
  const shown = pairs.slice(0, max).join(" ");
  return pairs.length > max ? `${shown} …` : shown;
}

/** A value's data as the table shows it: text, lines, numbers in decimal and hex, bytes in hex. */
export function valueText(v: Pick<RegValue, "format" | "data" | "size" | "truncated" | "masked">): ReactNode {
  if (v.masked) return <span className="inline-flex items-center gap-1 text-ink-500"><Lock className="size-3.5" />Hidden: holds a secret</span>;
  if (v.data === null || v.data === undefined) return <span className="text-ink-500">Too large to list here ({fmtBytes(v.size)}); open it to see it</span>;
  const cut = v.truncated ? <span className="text-ink-400"> … (shortened)</span> : null;
  switch (v.format) {
    case "string":
      return (v.data as string) === "" ? <span className="text-ink-400">(empty)</span> : <span className="break-all">{v.data as string}{cut}</span>;
    case "multi": {
      const lines = v.data as string[];
      if (!lines.length) return <span className="text-ink-400">(no lines)</span>;
      return <span className="break-all">{lines.slice(0, 3).join(" · ")}{lines.length > 3 ? <span className="text-ink-400"> and {lines.length - 3} more</span> : null}{cut}</span>;
    }
    case "dword": {
      const n = v.data as number;
      return <span className="font-mono text-[12.5px]">{n} <span className="text-ink-500">({hex32(n)})</span></span>;
    }
    case "qword": {
      const s = v.data as string;
      return <span className="font-mono text-[12.5px]">{s} <span className="text-ink-500">({qwordHex(s)})</span></span>;
    }
    default:
      return v.size === 0 ? <span className="text-ink-400">(zero-length binary value)</span> : <span className="font-mono text-[12px] break-all">{hexBytes(v.data as string)}{cut}</span>;
  }
}

/** A before or after state from a change's result, in words. */
export function stateText(s: RegState | null | undefined): string {
  if (!s) return "unknown";
  if (!s.exists) return "absent";
  if (s.subkeys !== undefined && s.format === undefined) return `a key with ${s.subkeys} subkeys and ${s.values ?? 0} values`;
  if (s.masked) return `hidden, it holds a secret (${s.type})`;
  switch (s.format) {
    case "string": return `"${String(s.data ?? "")}" (${s.type})`;
    case "multi": return `${((s.data as string[]) ?? []).map((l) => `"${l}"`).join(", ") || "no lines"} (${s.type})`;
    case "dword": return `${s.data} (${hex32(Number(s.data))}, ${s.type})`;
    case "qword": return `${s.data} (${qwordHex(String(s.data))}, ${s.type})`;
    default: return `${s.size ?? 0} bytes (${s.type})`;
  }
}

/** A .reg file as Registry Editor writes them: UTF-16LE with a byte order mark. */
function saveReg(text: string, name: string) {
  const bytes = new Uint8Array(2 + text.length * 2);
  bytes[0] = 0xff;
  bytes[1] = 0xfe;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    bytes[2 + i * 2] = c & 0xff;
    bytes[3 + i * 2] = c >> 8;
  }
  const url = URL.createObjectURL(new Blob([bytes], { type: "application/octet-stream" }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function newSearchId() {
  return `s-${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;
}

// ---------------------------------------------------------------- change requests

type Target = { root: RegRoot; path: string; view: RegView };

function expectOf(v: RegValue) {
  return { exists: true, type: v.type, fingerprint: v.fingerprint };
}

function deleteValueChange(t: Target, v: RegValue): ChangeRequest {
  const where = keyText(t.root, t.path, t.view);
  return {
    title: `Delete value ${valueLabel(v.name)}?`, danger: true, confirmLabel: "Delete value", done: `${valueLabel(v.name)} deleted`,
    impact: v.masked
      ? <>Deletes {valueLabel(v.name)} from <b className="font-semibold">{where}</b>. It holds a secret, so its data is never exported: <b className="font-semibold">this cannot be undone.</b></>
      : <>Deletes {valueLabel(v.name)} from <b className="font-semibold">{where}</b>. Programs that read it fall back to their defaults. What it held is exported first, so it can be put back with Undo.</>,
    check: <>{valueLabel(v.name)} still holds what this panel shows ({v.type}).</>,
    operation: "registry.delete_value", params: { ...t, name: v.name }, expect: expectOf(v),
  };
}

function deleteKeyChange(t: Target, info: RegKeyInfo): ChangeRequest {
  const where = keyText(t.root, t.path, t.view);
  return {
    title: `Delete key ${leafOf(t.path)}?`, danger: true, confirmLabel: "Delete key", done: `${leafOf(t.path)} deleted`,
    impact: <><b className="font-semibold">Deletes {where}</b> with its {info.subkeys} subkeys and {info.values} values. The whole tree is exported first (up to 2,000 keys) so it can be put back with Undo; values that hold secrets are not exported and do not come back.</>,
    check: <>the key still has {info.subkeys} subkeys and {info.values} values, and was last changed {info.modified ? fmtDateTime(info.modified) : "when this panel read it"}.</>,
    operation: "registry.delete_key", params: { ...t }, expect: { subkeys: info.subkeys, values: info.values, stamp: info.stamp },
  };
}

// ---------------------------------------------------------------- undo and export, shared with Changes and results

export function useRegistryUndo(ws: Workspace) {
  const { toast, confirm } = useFeedback();
  const qc = useQueryClient();
  const [busy, setBusy] = useState<string | null>(null);
  const undo = async (op: { op_id: string; summary: string }) => {
    const ok = await confirm({
      title: "Undo this registry change?",
      message: <>Puts back what it replaced: <i>{op.summary}</i>. The device does it only if the key or value is still as the change left it; otherwise nothing is changed and you see what is there now. The undo is recorded as a change of its own.</>,
      confirmLabel: "Undo change",
    });
    if (!ok) return;
    setBusy(op.op_id);
    try {
      const res = await api.post<CallResult>(`/rmm/ghost/${ws.id}/registry/undo`, { op_id: op.op_id });
      const msg = outcomeMessage(res, "Change undone");
      toast(msg.text, msg.tone);
    } catch (e) {
      toast(errorMessage(e), "error");
    } finally {
      setBusy(null);
      void qc.invalidateQueries({ queryKey: ["ghost", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-operations", ws.id] });
      void qc.invalidateQueries({ queryKey: ["ghost-registry-changes", ws.id] });
    }
  };
  const download = async (opId: string) => {
    try {
      const res = await api.get<{ reg: string; key: string | null }>(`/rmm/ghost/${ws.id}/registry/changes/${opId}`);
      saveReg(res.reg, `${ws.device_name}-${opId}.reg`.replace(/[^\w.-]+/g, "_"));
    } catch (e) {
      toast(errorMessage(e), "error");
    }
  };
  return { undo, download, busy };
}

/** Undo and .reg for one registry change; used by Changes and results too. */
export function RegistryChangeActions({ ws, op, tools }: {
  ws: Workspace; op: { op_id: string; summary: string; status: string; can_undo?: boolean; has_export?: boolean }; tools: ReturnType<typeof useRegistryUndo>;
}) {
  const canChange = ws.write.includes("registry");
  const hasExport = op.has_export ?? op.status === "ok";
  return (
    <span className="inline-flex gap-1.5">
      {hasExport && <Button size="sm" variant="ghost" icon={Download} onClick={() => void tools.download(op.op_id)} title="What this change replaced, as a .reg file">.reg</Button>}
      {canChange && op.can_undo && <Button size="sm" icon={Undo2} loading={tools.busy === op.op_id} onClick={() => void tools.undo(op)}>Undo</Button>}
    </span>
  );
}

// ---------------------------------------------------------------- the panel

export default function RegistryPanel({ ws }: { ws: Workspace }) {
  const canChange = ws.write.includes("registry");
  const [sp, setSp] = useSearchParams();
  const addr = parseAddress(sp.get("key") ?? "HKLM");
  const root: RegRoot = "error" in addr ? "HKLM" : addr.root;
  const path = "error" in addr ? "" : addr.path;
  const view: RegView = sp.get("view") === "32" ? "32" : "64";
  const target: Target = { root, path, view };
  const [limit, setLimit] = useState(1000);
  const list = useGhostRead<RegListing>(ws.id, "registry.list", { root, path, view, offset: 0, limit }, { staleTime: 5_000 });
  const [filter, setFilter] = useState("");
  const [change, setChange] = useState<ChangeRequest | null>(null);
  const [editing, setEditing] = useState<{ value: RegValue | null } | null>(null);
  const [renaming, setRenaming] = useState<RegValue | null>(null);
  const [creatingKey, setCreatingKey] = useState(false);
  const [address, setAddress] = useState<string | null>(null);
  const [addressError, setAddressError] = useState<string | null>(null);
  const { toast } = useFeedback();
  const invalidate = useInvalidate();
  const go = (next: Partial<Target>) => {
    const t = { ...target, ...next };
    const params: Record<string, string> = { panel: "registry", key: `${t.root}${t.path ? `\\${t.path}` : ""}` };
    if (t.view === "32") params.view = "32";
    setSp(params);
    setFilter("");
    setLimit(1000);
    setAddress(null);
    setAddressError(null);
  };
  const changes = useQuery({
    queryKey: ["ghost-registry-changes", ws.id],
    queryFn: () => api.get<List<RegistryChange>>(`/rmm/ghost/${ws.id}/registry/changes`),
    refetchInterval: 15_000,
  });

  const data = list.data;
  const f = filter.trim().toLowerCase();
  const subkeys = useMemo(() => (data?.subkeys ?? []).filter((s) => !f || s.name.toLowerCase().includes(f) || (s.user ?? "").toLowerCase().includes(f)), [data, f]);
  const values = useMemo(() => (data?.values ?? []).filter((v) => !f || v.name.toLowerCase().includes(f) || (typeof v.data === "string" && v.data.toLowerCase().includes(f))), [data, f]);
  const requested = `${FULL[root]}${path ? `\\${path}` : ""}`;
  const elsewhere = data?.real && data.real.toLowerCase() !== requested.toLowerCase() ? data.real : null;
  // A hive's top key (HKLM\SOFTWARE, a user's profile in HKU) is never deleted, so the button is not offered there.
  const hiveTop = (data?.real ?? requested).split("\\").filter(Boolean).length <= 2;
  const segments = path ? path.split("\\") : [];

  const submitAddress = () => {
    const parsed = parseAddress(address ?? "");
    if ("error" in parsed) {
      setAddressError(parsed.error);
      return;
    }
    go({ root: parsed.root, path: parsed.path });
  };
  const copyPath = async () => {
    try {
      await navigator.clipboard.writeText(data?.real ?? requested);
      toast("Key path copied");
    } catch {
      toast("The browser did not allow copying", "error");
    }
  };
  const afterChange = (res: CallResult) => {
    invalidate("ghost-registry-changes");
    if (res.status === "ok" && change?.operation === "registry.delete_key") go({ path: parentOf(path) });
  };

  return (
    <div>
      <div className="mb-3.5 flex flex-wrap items-start justify-between gap-3">
        <h2 className="flex items-center gap-2 text-xl font-semibold">Registry{!canChange && <ReadOnlyBadge />}</h2>
        <Button icon={RefreshCcw} loading={list.isFetching} onClick={() => void list.refetch()}>Refresh</Button>
      </div>

      <Card pad={false} className="overflow-hidden">
        <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2.5">
          <div role="group" aria-label="Root key" className="inline-flex rounded-lg border border-ink-200 p-0.5">
            {REG_ROOTS.map((r) => (
              <button key={r.root} type="button" title={`${r.full}: ${r.help}`} onClick={() => go({ root: r.root, path: "" })}
                className={cx("rounded-md px-2.5 py-1 font-mono text-[12.5px] font-medium", root === r.root ? "bg-brand-600 text-white" : "text-ink-700 hover:bg-ink-50")}>
                {r.root}
              </button>
            ))}
          </div>
          <div className="inline-flex items-center gap-1">
            <div role="group" aria-label="Registry view" className="inline-flex rounded-lg border border-ink-200 p-0.5">
              {(["64", "32"] as const).map((v) => (
                <button key={v} type="button" onClick={() => go({ view: v })}
                  title={v === "64" ? "What 64-bit programs see" : "What 32-bit programs see: HKLM\\SOFTWARE and HKCR through WOW6432Node"}
                  className={cx("rounded-md px-2.5 py-1 text-[12.5px] font-medium", view === v ? "bg-ink-800 text-white" : "text-ink-700 hover:bg-ink-50")}>
                  {v}-bit
                </button>
              ))}
            </div>
            <HelpTip label="What do 64-bit and 32-bit change?">
              Which copy of the registry to show. 32-bit programs on 64-bit Windows read their own copy of HKLM\SOFTWARE and HKCR
              (under WOW6432Node), so a setting can differ between the two.
            </HelpTip>
          </div>
          <form className="flex min-w-[260px] flex-1 items-center gap-1.5" onSubmit={(e) => { e.preventDefault(); submitAddress(); }}>
            <Input aria-label="Key address" className="font-mono text-[12.5px]" value={address ?? keyText(root, path)} onChange={(e) => { setAddress(e.target.value); setAddressError(null); }} />
            <Button type="submit" size="sm">Go</Button>
          </form>
          <Button size="sm" variant="ghost" icon={Copy} aria-label="Copy the key's path" title="Copy the key's path" onClick={() => void copyPath()} />
        </div>
        {addressError && <div className="border-b border-ink-100 bg-amber-50 px-3 py-1.5 text-[12.5px] text-amber-900">{addressError}</div>}

        <div className="flex flex-wrap items-center gap-x-1 gap-y-1 border-b border-ink-100 px-3 py-2 text-[13px]">
          <button type="button" className="font-mono font-medium text-brand-700 hover:underline" onClick={() => go({ path: "" })}>{root}</button>
          {segments.map((s, i) => (
            <span key={i} className="inline-flex items-center gap-1">
              <ChevronRight className="size-3.5 text-ink-400" />
              {i === segments.length - 1
                ? <span className="font-medium text-ink-900">{s}</span>
                : <button type="button" className="text-brand-700 hover:underline" onClick={() => go({ path: segments.slice(0, i + 1).join("\\") })}>{s}</button>}
            </span>
          ))}
          {view === "32" && <Badge tone="blue" className="ml-1.5">32-bit view</Badge>}
          <span className="ml-auto flex flex-wrap items-center gap-1.5">
            {canChange && path && data?.key && (
              <>
                <Button size="sm" icon={FolderPlus} onClick={() => setCreatingKey(true)}>New key</Button>
                <Button size="sm" icon={Plus} onClick={() => setEditing({ value: null })}>New value</Button>
                {!hiveTop && <Button size="sm" variant="ghost" icon={Trash2} className="text-red-700" onClick={() => setChange(deleteKeyChange(target, data.key!))}>Delete key</Button>}
              </>
            )}
          </span>
        </div>
        {elsewhere && (
          <div className="flex items-center gap-2 border-b border-ink-100 bg-ink-50 px-3 py-1.5 text-[12.5px] text-ink-700">
            <Link2 className="size-3.5 text-ink-500" />Windows opens this key at <span className="font-mono">{elsewhere}</span>
          </div>
        )}

        {list.isLoading ? <Loading label="Reading the registry on the device" /> : list.error ? <ErrorNote error={list.error} className="m-3" /> : !data ? null : data.denied ? (
          <EmptyState icon={FolderLock} title="Access denied" action={path ? <Button onClick={() => go({ path: parentOf(path) })}>Up one level</Button> : undefined}>
            Windows does not let the agent open this key, even as SYSTEM.
          </EmptyState>
        ) : data.exists === false ? (
          <EmptyState icon={Folder} title="This key does not exist" action={path ? <Button onClick={() => go({ path: parentOf(path) })}>Up one level</Button> : undefined}>
            {view === "32" ? "Not in the 32-bit view. Try the 64-bit view." : "It may have been deleted, or the address is mistyped."}
          </EmptyState>
        ) : (
          <>
            <div className="flex flex-wrap items-center gap-2 border-b border-ink-100 px-3 py-2">
              <SearchInput value={filter} onChange={setFilter} placeholder="Filter this key" className="w-60" />
              <span className="ml-auto text-[12.5px] text-ink-500">
                {data.subkeys_total ?? 0} subkeys · {data.key?.values ?? data.values?.length ?? 0} values
                {data.key?.modified ? ` · changed ${fmtDateTime(data.key.modified)}` : ""}
              </span>
            </div>
            <div className="grid min-h-[320px] md:grid-cols-[minmax(220px,2fr)_5fr]">
              <div className="max-h-[560px] overflow-auto border-ink-100 md:border-r" aria-label="Subkeys">
                {path && (
                  <button type="button" onClick={() => go({ path: parentOf(path) })} className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-[13px] text-ink-600 hover:bg-ink-50">
                    <Folder className="size-4 text-ink-400" />..
                  </button>
                )}
                {subkeys.length === 0 && <p className="px-3 py-2 text-[12.5px] text-ink-500">{f ? "No subkeys match." : "No subkeys."}</p>}
                {subkeys.map((s) => <SubkeyRow key={s.name} s={s} hku={root === "HKU" && !path} onOpen={() => go({ path: join(path, s.name) })} />)}
                {data.more && (
                  <div className="px-3 py-2 text-[12.5px] text-ink-500">
                    Showing {data.subkeys?.length} of {data.subkeys_total}.{" "}
                    {limit < 5000 ? <button type="button" className="text-brand-700 hover:underline" onClick={() => setLimit(5000)}>Show up to 5,000</button> : "Search to find the rest."}
                  </div>
                )}
              </div>
              <div className="max-h-[560px] overflow-auto" aria-label="Values">
                <table className="w-full text-[13px]">
                  <thead className="sticky top-0 bg-ink-50 text-left text-xs font-semibold text-ink-600">
                    <tr><th className="px-3 py-2">Name</th><th className="px-3 py-2">Type</th><th className="px-3 py-2">Data</th><th /></tr>
                  </thead>
                  <tbody>
                    {values.length === 0 && (
                      <tr><td colSpan={4} className="px-3 py-3 text-[12.5px] text-ink-500">{f ? "No values match." : "No values."}</td></tr>
                    )}
                    {values.map((v) => {
                      const items: MenuItem[] = [
                        { label: "Edit", icon: Pencil, disabled: !!v.masked, onSelect: () => setEditing({ value: v }) },
                        { label: "Rename", icon: TextCursorInput, disabled: !!v.masked || v.name === "", onSelect: () => setRenaming(v) },
                        "separator",
                        { label: "Delete", icon: Trash2, danger: true, onSelect: () => setChange(deleteValueChange(target, v)) },
                      ];
                      return (
                        <tr key={v.name} className="border-t border-ink-100 align-top hover:bg-ink-50">
                          <td className="px-3 py-1.5 font-medium text-ink-900">{v.name === "" ? <span className="text-ink-500">(Default)</span> : <span className="break-all">{v.name}</span>}</td>
                          <td className="px-3 py-1.5 font-mono text-[12px] whitespace-nowrap text-ink-600">{v.type}</td>
                          <td className="px-3 py-1.5 text-ink-800">{valueText(v)}</td>
                          <td className="px-3 py-1.5 text-right">
                            {canChange && <Menu trigger={<Button size="sm" variant="ghost" aria-label={`Actions for ${valueLabel(v.name)}`}>…<ChevronDown className="size-3.5 text-ink-400" /></Button>} items={items} />}
                          </td>
                        </tr>
                      );
                    })}
                    {data.values_more && (
                      <tr><td colSpan={4} className="px-3 py-2 text-[12.5px] text-ink-500">The first 2,000 values are shown. Search by value name to find the rest.</td></tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </>
        )}
      </Card>

      <SearchCard ws={ws} target={target} onOpen={(p) => go({ path: p })} />

      <Card title="Registry changes on this device" help="Every registry change made through Ghost Shell on this device, from any workspace. Each one exported what it replaced before it ran." className="mt-4" pad={false}>
        <ChangeList ws={ws} q={changes} />
      </Card>

      <ChangeDialog workspace={ws} request={change} onClose={() => setChange(null)} onDone={afterChange} />
      {editing && data && (
        <ValueEditor ws={ws} target={target} value={editing.value} existing={data.values ?? []} onClose={() => setEditing(null)} onReview={(r) => { setEditing(null); setChange(r); }} />
      )}
      {renaming && (
        <RenameDialog target={target} value={renaming} existing={data?.values ?? []} onClose={() => setRenaming(null)} onReview={(r) => { setRenaming(null); setChange(r); }} />
      )}
      {creatingKey && (
        <NewKeyDialog target={target} existing={data?.subkeys ?? []} onClose={() => setCreatingKey(false)} onReview={(r) => { setCreatingKey(false); setChange(r); }} />
      )}
    </div>
  );
}

function SubkeyRow({ s, hku, onOpen }: { s: RegSubkey; hku: boolean; onOpen: () => void }) {
  if (s.blocked) {
    return (
      <div className="flex items-center gap-2 px-3 py-1.5 text-[13px] text-ink-500">
        <Lock className="size-4" />{s.name}
        <Tooltip content="Password hashes and stored secrets: Ghost Shell never reads this hive"><span className="ml-auto"><Badge>never read</Badge></span></Tooltip>
      </div>
    );
  }
  return (
    <button type="button" onClick={onOpen} className="flex w-full items-center gap-2 px-3 py-1.5 text-left text-[13px] hover:bg-ink-50">
      {s.denied ? <FolderLock className="size-4 shrink-0 text-amber-600" /> : s.link ? <Link2 className="size-4 shrink-0 text-ink-500" /> : hku && s.user ? <UserRound className="size-4 shrink-0 text-brand-600" /> : <Folder className="size-4 shrink-0 text-amber-500" />}
      <span className="min-w-0">
        {hku && s.user ? (
          <>
            <span className="block truncate font-medium text-ink-900">{s.user}{s.classes ? " (classes)" : ""}</span>
            <span className="block truncate font-mono text-[11px] text-ink-500">{s.name}</span>
          </>
        ) : <span className="block truncate text-ink-900">{s.name}</span>}
      </span>
      <span className="ml-auto flex shrink-0 items-center gap-1">
        {s.signed_in && !s.classes && <Badge tone="green" dot>signed in</Badge>}
        {s.denied && <Badge tone="yellow">access denied</Badge>}
        {s.link && <Badge>link</Badge>}
        {!s.denied && !!s.subkeys && <ChevronRight className="size-3.5 text-ink-400" />}
      </span>
    </button>
  );
}

// ---------------------------------------------------------------- search

function SearchCard({ ws, target, onOpen }: { ws: Workspace; target: Target; onOpen: (path: string) => void }) {
  const [query, setQuery] = useState("");
  const [what, setWhat] = useState({ keys: true, values: true, data: true });
  const [running, setRunning] = useState<string | null>(null);
  const [result, setResult] = useState<{ at: string; query: string; res: RegSearch } | null>(null);
  const [error, setError] = useState<unknown>(null);
  const live = useRef<string | null>(null);
  const at = keyText(target.root, target.path, target.view);
  const start = async () => {
    const q = query.trim();
    if (!q) return;
    const id = newSearchId();
    live.current = id;
    setRunning(id);
    setError(null);
    try {
      const res = await ghostCall<RegSearch>(ws.id, "registry.search", { ...target, query: q, ...what, search_id: id, max_results: 200, max_seconds: 15 });
      if (live.current !== id) return;
      if (res.status !== "ok") setError(new Error(res.error ?? `The device answered ${statusLabel[res.status] ?? res.status}`));
      else setResult({ at, query: q, res: res.result! });
    } catch (e) {
      if (live.current === id) setError(e);
    } finally {
      if (live.current === id) setRunning(null);
    }
  };
  const cancel = async () => {
    if (!running) return;
    try {
      await ghostCall(ws.id, "registry.search_cancel", { search_id: running });
    } catch {
      // The search answers with what it found either way.
    }
  };
  const stopped = result?.res.stopped;
  return (
    <Card title="Search" help="Key names, value names, and text or number data under the key shown above. Values that hold secrets are never searched by their data." className="mt-4" pad={false}>
      <form className="flex flex-wrap items-center gap-2 px-3 py-2.5" onSubmit={(e) => { e.preventDefault(); void start(); }}>
        <Input aria-label="Search for" className="w-72" placeholder={`Find under ${at}`} value={query} onChange={(e) => setQuery(e.target.value)} maxLength={256} />
        <Checkbox checked={what.keys} onChange={(v) => setWhat({ ...what, keys: v })} label="Keys" />
        <Checkbox checked={what.values} onChange={(v) => setWhat({ ...what, values: v })} label="Value names" />
        <Checkbox checked={what.data} onChange={(v) => setWhat({ ...what, data: v })} label="Data" />
        {running
          ? <Button icon={X} onClick={() => void cancel()}>Cancel search</Button>
          : <Button type="submit" variant="primary" icon={Search} disabled={!query.trim() || !(what.keys || what.values || what.data)}>Search</Button>}
        {running && <span className="text-[12.5px] text-ink-500">Searching on the device (stops after 15 seconds or 200 results)…</span>}
      </form>
      <ErrorNote error={error} className="mx-3 mb-3" />
      {result && (
        <div className="border-t border-ink-100">
          <div className="px-3 py-2 text-[12.5px] text-ink-600">
            {result.res.matches.length} found for “{result.query}” under {result.at} · {result.res.keys_scanned.toLocaleString()} {result.res.keys_scanned === 1 ? "key" : "keys"} searched in {result.res.seconds.toFixed(1)} s
            {result.res.denied ? ` · ${result.res.denied} ${result.res.denied === 1 ? "key" : "keys"} could not be opened` : ""}
            {stopped && <Badge tone="yellow" className="ml-2">{stopped === "limit" ? "stopped at 200 results" : stopped === "time" ? "stopped at the time limit" : "canceled"}</Badge>}
          </div>
          {result.res.matches.length > 0 && (
            <div className="max-h-[360px] overflow-auto">
              <table className="w-full text-[13px]">
                <tbody>
                  {result.res.matches.map((m, i) => (
                    <tr key={i} className="border-t border-ink-100 align-top hover:bg-ink-50">
                      <td className="px-3 py-1.5"><Badge tone={m.kind === "key" ? "brand" : m.kind === "value" ? "blue" : "gray"}>{m.kind === "key" ? "Key" : m.kind === "value" ? "Value" : "Data"}</Badge></td>
                      <td className="px-3 py-1.5">
                        <button type="button" className="text-left font-mono text-[12px] break-all text-brand-700 hover:underline" onClick={() => onOpen(m.path)}>{target.root}\{m.path}</button>
                        {m.kind !== "key" && <div className="text-[12.5px] text-ink-700">{valueLabel(m.value ?? "")} <span className="font-mono text-[11.5px] text-ink-500">{m.type}</span>{m.data ? <span className="text-ink-600"> = {m.data}</span> : null}</div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
    </Card>
  );
}

// ---------------------------------------------------------------- change history

function ChangeList({ ws, q }: { ws: Workspace; q: ReturnType<typeof useQuery<List<RegistryChange>>> }) {
  const tools = useRegistryUndo(ws);
  const items = q.data?.items ?? [];
  if (q.isLoading) return <Loading />;
  if (q.error) return <ErrorNote error={q.error} className="m-3" />;
  if (!items.length) return <EmptyState title="No registry changes on this device yet">Changes made here are listed with what they replaced, so they can be undone.</EmptyState>;
  return (
    <div className="max-h-[420px] overflow-auto">
      <table className="w-full text-[13px]">
        <thead className="sticky top-0 bg-ink-50 text-left text-xs font-semibold text-ink-600">
          <tr><th className="px-3 py-2">Time</th><th className="px-3 py-2">Change</th><th className="px-3 py-2">Result</th><th /></tr>
        </thead>
        <tbody>
          {items.map((op) => (
            <tr key={op.op_id} className="border-t border-ink-100 align-top">
              <td className="px-3 py-2 whitespace-nowrap text-ink-700">{fmtDateTime(op.created_at)}<div className="text-xs text-ink-500">{op.technician ?? "a former user"}</div></td>
              <td className="px-3 py-2">
                <div>{op.summary}</div>
                {op.status === "ok" && op.result && (
                  <div className="mt-0.5 text-xs text-ink-600">Before: {stateText(op.result.before)} · After: {stateText(op.result.after)}</div>
                )}
                {!!op.result?.masked_not_exported && <div className="mt-0.5 text-xs text-amber-800">{op.result.masked_not_exported} values that held secrets were not exported and do not come back with Undo.</div>}
              </td>
              <td className="px-3 py-2">
                <Badge tone={statusTone[op.status] ?? "gray"} dot>{statusLabel[op.status] ?? op.status}</Badge>
                {op.status === "stale" && op.result?.actual && <div className="mt-1 text-xs text-ink-600">Found: {stateText(op.result.actual)}</div>}
                {op.status !== "ok" && op.status !== "stale" && op.error && <div className="mt-1 text-xs text-ink-600">{op.error}</div>}
              </td>
              <td className="px-3 py-2 text-right whitespace-nowrap"><RegistryChangeActions ws={ws} op={op} tools={tools} /></td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// ---------------------------------------------------------------- dialogs

function numberText(v: RegValue | null): string {
  if (!v || v.masked || v.data === null) return "";
  if (v.format === "dword" || v.format === "qword") return String(v.data);
  return "";
}

/** The data a value's editor starts with, in the form its type takes. */
function initialText(v: RegValue | null): string {
  if (!v || v.masked || v.data === null || v.data === undefined) return "";
  switch (v.format) {
    case "string": return v.data as string;
    case "multi": return (v.data as string[]).join("\n");
    case "dword": case "qword": return numberText(v);
    default: return hexBytes(v.data as string, Number.MAX_SAFE_INTEGER);
  }
}

function ValueEditor({ ws, target, value, existing, onClose, onReview }: {
  ws: Workspace; target: Target; value: RegValue | null; existing: RegValue[]; onClose: () => void; onReview: (r: ChangeRequest) => void;
}) {
  const isNew = value === null;
  // A value the list shortened is read in full before it is edited.
  const full = useGhostRead<RegValue & { exists: boolean }>(ws.id, "registry.value", { ...target, name: value?.name ?? "" }, { enabled: !!value?.truncated || (!!value && value.data === null) });
  const current = value && full.data?.exists ? full.data : value;
  const [name, setName] = useState("");
  const [type, setType] = useState<string>(value?.type ?? "REG_SZ");
  const [text, setText] = useState<string | null>(null);
  const [hexNumber, setHexNumber] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const body = text ?? initialText(current);
  const tooLarge = !!current?.truncated;
  // How the data is edited: text, lines, a number, or hex bytes. A value listed in a form its type does not usually
  // take (a REG_DWORD that is not four bytes) is edited as the bytes it holds.
  const mode: "text" | "lines" | "number" | "hex" =
    type === "REG_SZ" || type === "REG_EXPAND_SZ" ? "text"
      : type === "REG_MULTI_SZ" ? "lines"
        : (type === "REG_DWORD" || type === "REG_QWORD" || type === "REG_DWORD_BIG_ENDIAN") && (isNew || current?.format === "dword" || current?.format === "qword") ? "number"
          : "hex";
  const numeric = mode === "number";
  const editable = isNew || mode !== "hex" || current?.format === "hex";

  const review = () => {
    setError(null);
    const valueName = isNew ? name : value!.name;
    if (isNew && existing.some((v) => v.name.toLowerCase() === valueName.toLowerCase())) {
      setError(`A value named ${valueLabel(valueName)} already exists here; edit it instead.`);
      return;
    }
    const params: Record<string, unknown> = { ...target, name: valueName, type };
    let shown: string;
    if (mode === "text") {
      params.data = body;
      shown = `"${body.length > 80 ? `${body.slice(0, 80)}…` : body}"`;
    } else if (mode === "lines") {
      const lines = body.split(/\r?\n/).filter((l) => l !== "");
      params.data = lines;
      shown = lines.length ? lines.slice(0, 3).map((l) => `"${l}"`).join(", ") + (lines.length > 3 ? ` and ${lines.length - 3} more` : "") : "no lines";
    } else if (numeric) {
      const raw = body.trim();
      const max = type === "REG_QWORD" ? 2n ** 64n - 1n : 2n ** 32n - 1n;
      let n: bigint;
      try {
        n = hexNumber || /^0x/i.test(raw) ? BigInt(/^0x/i.test(raw) ? raw : `0x${raw}`) : BigInt(raw);
      } catch {
        setError(hexNumber ? "Enter a hexadecimal number." : "Enter a whole number.");
        return;
      }
      if (raw === "" || n < 0n || n > max) {
        setError(`${type} takes a number from 0 to ${max.toString()}.`);
        return;
      }
      params.data = n.toString();
      shown = `${n.toString()} (0x${n.toString(16)})`;
    } else {
      const digits = body.replace(/[\s,]/g, "");
      if (!/^([0-9a-fA-F]{2})*$/.test(digits)) {
        setError("Enter hex bytes, two digits each, such as 01 a0 ff.");
        return;
      }
      params.hex = digits.toLowerCase();
      shown = `${digits.length / 2} bytes`;
    }
    const where = keyText(target.root, target.path, target.view);
    const label = valueLabel(valueName);
    onReview({
      title: isNew ? `Create value ${label}?` : `Change ${label}?`,
      impact: isNew
        ? <>Adds {label} ({type}) to <b className="font-semibold">{where}</b> holding {shown}. Programs that read it see the new value at once or when they next start.</>
        : <>Sets {label} in <b className="font-semibold">{where}</b> to {shown} ({type}). What it holds now is exported first, so it can be put back with Undo.</>,
      check: isNew ? <>no value named {label} exists yet.</> : <>{label} still holds what this panel shows ({current!.type}).</>,
      operation: "registry.set_value",
      params,
      expect: isNew ? { exists: false } : expectOf(current!),
      confirmLabel: isNew ? "Create value" : "Change value",
      done: isNew ? `${label} created` : `${label} changed`,
    });
  };

  return (
    <Modal open onClose={onClose} size="md" title={isNew ? "New value" : `Edit ${valueLabel(value!.name)}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={tooLarge || !editable || full.isLoading || (isNew && !name.trim())} onClick={review}>Review change</Button></>}>
      <div className="space-y-3 text-[13.5px]">
        <p className="text-[12.5px] text-ink-600">In <span className="font-mono">{keyText(target.root, target.path, target.view)}</span></p>
        {isNew && (
          <div className="grid gap-3 sm:grid-cols-[1fr_200px]">
            <Field label="Name" required hint="Names that mean a password or secret are refused: Ghost Shell does not write secrets.">
              <Input value={name} onChange={(e) => setName(e.target.value)} maxLength={16383} autoFocus />
            </Field>
            <Field label="Type">
              <Select value={type} onChange={(e) => { setType(e.target.value); setText(""); }}>
                {TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </Select>
            </Field>
          </div>
        )}
        {!isNew && <p><span className="font-mono text-[12px] text-ink-600">{type}</span> · {fmtBytes(current?.size ?? 0)}</p>}
        {full.isLoading ? <Loading label="Reading the whole value" /> : full.error ? <ErrorNote error={full.error} /> : tooLarge ? (
          <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">This value is too large to edit in Ghost Shell ({fmtBytes(current?.size ?? 0)}). Use the terminal for it.</p>
        ) : !editable ? (
          <p className="rounded-lg border border-amber-200 bg-amber-50 px-3 py-2 text-amber-900">Ghost Shell edits {type} values as hex bytes, and this one is listed as text. Use the terminal for it.</p>
        ) : numeric ? (
          <Field label="Data" hint={hexNumber ? "Hexadecimal" : "Decimal"}>
            <div className="flex items-center gap-2">
              <Input className="font-mono" value={body} onChange={(e) => setText(e.target.value)} inputMode={hexNumber ? "text" : "numeric"} autoFocus={!isNew} />
              <div role="group" aria-label="Base" className="inline-flex rounded-lg border border-ink-200 p-0.5">
                {[false, true].map((h) => (
                  <button key={String(h)} type="button" aria-pressed={hexNumber === h} onClick={() => {
                    // Read the number in the base it is shown in now; picking that same base again changes nothing.
                    if (h === hexNumber) return;
                    try {
                      const raw = body.trim();
                      const n = hexNumber ? BigInt(`0x${raw.replace(/^0x/i, "")}`) : BigInt(raw);
                      if (raw) setText(h ? n.toString(16) : n.toString());
                    } catch { /* left as typed */ }
                    setHexNumber(h);
                  }} className={cx("rounded-md px-2 py-1 text-[12px] font-medium", hexNumber === h ? "bg-ink-800 text-white" : "text-ink-700 hover:bg-ink-50")}>
                    {h ? "Hex" : "Decimal"}
                  </button>
                ))}
              </div>
            </div>
          </Field>
        ) : (
          <Field label="Data" hint={mode === "lines" ? "One line per string; empty lines are left out." : mode === "text" ? undefined : "Hex bytes, two digits each (spaces between bytes are fine)."}>
            <Textarea className={cx(mode === "hex" && "font-mono text-[12.5px]")}
              rows={mode === "lines" ? 6 : 3} value={body} onChange={(e) => setText(e.target.value)} autoFocus={!isNew} />
          </Field>
        )}
        {error && <p className="text-[12.5px] text-red-700">{error}</p>}
      </div>
    </Modal>
  );
}

function RenameDialog({ target, value, existing, onClose, onReview }: {
  target: Target; value: RegValue; existing: RegValue[]; onClose: () => void; onReview: (r: ChangeRequest) => void;
}) {
  const [name, setName] = useState(value.name);
  const taken = name.toLowerCase() !== value.name.toLowerCase() && existing.some((v) => v.name.toLowerCase() === name.toLowerCase());
  const review = () => onReview({
    title: `Rename ${valueLabel(value.name)}?`,
    impact: <>Renames {valueLabel(value.name)} to {valueLabel(name)} in <b className="font-semibold">{keyText(target.root, target.path, target.view)}</b>. Programs that read the old name no longer find it. It can be renamed back with Undo.</>,
    check: <>{valueLabel(value.name)} still holds what this panel shows, and no value named {valueLabel(name)} exists.</>,
    operation: "registry.rename_value", params: { ...target, name: value.name, new_name: name }, expect: expectOf(value),
    confirmLabel: "Rename", done: `Renamed to ${name}`,
  });
  return (
    <Modal open onClose={onClose} size="sm" title={`Rename ${valueLabel(value.name)}`}
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!name || name === value.name || taken} onClick={review}>Review change</Button></>}>
      <Field label="New name" error={taken ? "A value with this name already exists." : undefined}>
        <Input value={name} onChange={(e) => setName(e.target.value)} autoFocus />
      </Field>
    </Modal>
  );
}

function NewKeyDialog({ target, existing, onClose, onReview }: {
  target: Target; existing: RegSubkey[]; onClose: () => void; onReview: (r: ChangeRequest) => void;
}) {
  const [name, setName] = useState("");
  const taken = existing.some((s) => s.name.toLowerCase() === name.trim().toLowerCase());
  const bad = name.includes("\\");
  const review = () => onReview({
    title: `Create key ${name.trim()}?`,
    impact: <>Adds an empty key <b className="font-semibold">{keyText(target.root, join(target.path, name.trim()), target.view)}</b>. It can be removed with Undo while it is still empty.</>,
    check: <>no key with this name exists yet.</>,
    operation: "registry.create_key", params: { ...target, name: name.trim() }, expect: { exists: false },
    confirmLabel: "Create key", done: `${name.trim()} created`,
  });
  return (
    <Modal open onClose={onClose} size="sm" title="New key"
      footer={<><Button onClick={onClose}>Cancel</Button><Button variant="primary" disabled={!name.trim() || taken || bad} onClick={review}>Review change</Button></>}>
      <Field label="Name" hint={`Under ${keyText(target.root, target.path, target.view)}`} error={taken ? "A key with this name already exists." : bad ? "A key name cannot hold a backslash." : undefined}>
        <Input value={name} onChange={(e) => setName(e.target.value)} autoFocus maxLength={255} />
      </Field>
    </Modal>
  );
}
