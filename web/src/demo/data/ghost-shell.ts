// The Ghost Shell terminal in the demo: a small pretend Windows PowerShell and Command Prompt. It edits the line the
// way a console does (backspace, history with the arrow keys, Tab completion, Ctrl+C), knows the commands a technician
// reaches for first, and works on the same pretend computer as the panels (ghost-host.ts). Anything else answers with
// the shell's usual "not recognized" error and a pointer to `help`.

import { devices, previousVersion } from "./base";
import {
  controlService, deleteSpoolFiles, eventsOf, findService, jobControl, killProcess, lobOf, printerJobs, readPrinters, readProcesses, setStartup,
  spoolerOf, type Host,
} from "./ghost-host";
import { fillDisk } from "./ghost-disk";

export type TermState = "starting" | "open" | "exited" | "failed" | "closed";
type Shell = "powershell" | "cmd";

export type Term = {
  id: string;
  wsId: number;
  h: Host;
  shell: Shell;
  context: "system" | "user";
  contextUser: string | null;
  /** The terminal's width in columns, from the panel's resize calls: tables fit it, as in a real console. */
  cols: number;
  chunks: { cursor: number; data: string }[];
  next: number;
  state: TermState;
  exitCode: number | null;
  error: string | null;
  /** Nested shells: `cmd` inside PowerShell, and back with `exit`. */
  modes: Shell[];
  line: string;
  cwd: string;
  history: string[];
  hist: number;
  busy: boolean;
  typeahead: string;
  timers: ReturnType<typeof setTimeout>[];
  waiters: (() => void)[];
  lastCR: boolean;
  tab: { base: string; prefix: string; list: string[]; i: number } | null;
};

// ---------------------------------------------------------------- output plumbing

const enc = new TextEncoder();
function b64(text: string): string {
  let s = "";
  for (const b of enc.encode(text)) s += String.fromCharCode(b);
  return btoa(s);
}
function unb64(data: string): string {
  const s = atob(data);
  const bytes = new Uint8Array(s.length);
  for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function emit(t: Term, text: string) {
  if (!text) return;
  t.chunks.push({ cursor: t.next++, data: b64(text.replace(/\r?\n/g, "\r\n")) });
  wake(t);
}
function wake(t: Term) {
  const w = t.waiters;
  t.waiters = [];
  w.forEach((f) => f());
}

const gray = (s: string) => `\x1b[90m${s}\x1b[0m`;
const red = (s: string) => `\x1b[91m${s}\x1b[0m`;
const yellow = (s: string) => `\x1b[93m${s}\x1b[0m`;

const mode = (t: Term) => t.modes[t.modes.length - 1]!;
const prompt = (t: Term) => (mode(t) === "powershell" ? `PS ${t.cwd}> ` : `${t.cwd}>`);

// ---------------------------------------------------------------- lifecycle

let termSeq = 0;

export function startTerm(wsId: number, h: Host, shell: Shell, context: "system" | "user", cols = 120): Term {
  const t: Term = {
    id: `t${Date.now().toString(36)}${(++termSeq).toString(36)}`, wsId, h, shell, context, contextUser: context === "user" ? h.user : null, cols,
    chunks: [], next: 0, state: "starting", exitCode: null, error: null, modes: [shell], line: "", cwd: "C:\\WINDOWS\\system32", history: [], hist: 0,
    busy: false, typeahead: "", timers: [], waiters: [], lastCR: false, tab: null,
  };
  t.timers.push(setTimeout(() => {
    t.timers = [];
    t.state = "open";
    emit(t, banner(t) + prompt(t));
    flushTypeahead(t);
  }, 700));
  return t;
}

function banner(t: Term) {
  const hint = gray("Demo: a simulated shell on a pretend computer. Type help to see what it knows.");
  if (t.shell === "cmd") return `Microsoft Windows [Version 10.0.${t.h.d.os_build}]\n(c) Microsoft Corporation. All rights reserved.\n\n${hint}\n\n`;
  return `Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n\n${hint}\n\n`;
}

export function closeTerm(t: Term, state: TermState = "closed", error: string | null = null) {
  if (t.state !== "open" && t.state !== "starting") return;
  t.timers.forEach(clearTimeout);
  t.timers = [];
  t.state = state;
  t.error = error;
  wake(t);
}

export async function termOutput(t: Term, after: number) {
  const ended = () => t.state !== "open" && t.state !== "starting";
  if (!t.chunks.some((c) => c.cursor >= after) && !ended()) {
    await new Promise<void>((resolve) => {
      const done = () => {
        clearTimeout(timer);
        t.waiters = t.waiters.filter((w) => w !== done);
        resolve();
      };
      const timer = setTimeout(done, 15_000);
      t.waiters.push(done);
    });
  }
  return {
    chunks: t.chunks.filter((c) => c.cursor >= after), cursor: t.next, state: t.state, exit_code: t.exitCode, error: t.error, lost: false,
    context: t.context, context_user: t.contextUser,
  };
}

// ---------------------------------------------------------------- the line editor

export function termInput(t: Term, data: string) {
  if (t.state !== "open" && t.state !== "starting") return;
  const text = unb64(data);
  if (t.busy || t.state === "starting") {
    if (text.includes("\x03")) return cancel(t);
    t.typeahead += text;
    return;
  }
  feed(t, text);
}

function feed(t: Term, text: string) {
  for (let i = 0; i < text.length; i++) {
    if (t.busy) {
      t.typeahead += text.slice(i);
      return;
    }
    const c = text[i]!;
    if (c !== "\t") t.tab = null;
    if (c === "\x1b") {
      const m = /^\x1b\[([0-9;]*)([A-Za-z~])/.exec(text.slice(i)) ?? /^\x1bO([A-Za-z])/.exec(text.slice(i));
      if (m) {
        const key = m[m.length - 1];
        if (key === "A") recall(t, -1);
        else if (key === "B") recall(t, 1);
        i += m[0].length - 1;
      }
      continue;
    }
    if (c === "\n" && t.lastCR) {
      t.lastCR = false;
      continue;
    }
    t.lastCR = c === "\r";
    if (c === "\r" || c === "\n") submit(t);
    else if (c === "\x7f" || c === "\b") {
      if (t.line) {
        t.line = t.line.slice(0, -1);
        emit(t, "\b \b");
      }
    } else if (c === "\x03") {
      t.line = "";
      emit(t, "^C\n" + prompt(t));
    } else if (c === "\x0c") {
      emit(t, "\x1b[2J\x1b[3J\x1b[H" + prompt(t) + t.line);
    } else if (c === "\x15") {
      redraw(t, "");
    } else if (c === "\t") complete(t);
    else if (c >= " ") {
      t.line += c;
      emit(t, c);
    }
  }
}

function redraw(t: Term, line: string) {
  t.line = line;
  emit(t, `\r\x1b[K${prompt(t)}${line}`);
}

function recall(t: Term, dir: number) {
  if (!t.history.length) return;
  t.hist = Math.max(0, Math.min(t.history.length, t.hist + dir));
  redraw(t, t.history[t.hist] ?? "");
}

function complete(t: Term) {
  if (!t.tab) {
    const m = /(\S*)$/.exec(t.line)!;
    const prefix = m[1]!;
    if (!prefix) return;
    const first = t.line.slice(0, t.line.length - prefix.length).trim() === "";
    const pool = first ? (mode(t) === "powershell" ? PS_NAMES : CMD_NAMES) : t.h.services.map((s) => s.name);
    const list = pool.filter((n) => n.toLowerCase().startsWith(prefix.toLowerCase())).sort();
    if (!list.length) return;
    t.tab = { base: t.line.slice(0, t.line.length - prefix.length), prefix, list, i: -1 };
  }
  t.tab.i = (t.tab.i + 1) % t.tab.list.length;
  redraw(t, t.tab.base + t.tab.list[t.tab.i]);
}

function submit(t: Term) {
  const line = t.line;
  t.line = "";
  emit(t, "\n");
  if (line.trim()) {
    if (t.history[t.history.length - 1] !== line) t.history.push(line);
  }
  t.hist = t.history.length;
  runParts(t, mode(t) === "powershell" ? splitOutside(line, ";") : splitOutside(line, "&").filter((p) => p !== ""));
}

function cancel(t: Term) {
  t.timers.forEach(clearTimeout);
  t.timers = [];
  t.typeahead = "";
  t.busy = false;
  emit(t, "^C\n" + prompt(t));
}

type Step = { wait: number; text: string | (() => string) };
type Exit = { exit: number };

/**
 * Runs the commands of one line in turn. Each one is looked at only when the one before it has finished, so
 * `Stop-Service Spooler; Remove-Item ...\PRINTERS\*; Start-Service Spooler` sees the spooler already stopped.
 */
function runParts(t: Term, parts: string[]) {
  t.busy = true;
  const next = () => {
    const part = parts.shift();
    if (part === undefined) return finish(t);
    const out = runOne(t, part);
    if (!Array.isArray(out)) {
      if (t.modes.length > 1) {
        t.modes.pop();
        emit(t, "\n");
        return next();
      }
      t.busy = false;
      t.exitCode = out.exit;
      return closeTerm(t, "exited");
    }
    let at = 0;
    for (const s of out) {
      at += s.wait;
      t.timers.push(setTimeout(() => emit(t, typeof s.text === "function" ? s.text() : s.text), at));
    }
    t.timers.push(setTimeout(next, at + 10));
  };
  next();
}

function finish(t: Term) {
  t.timers = [];
  t.busy = false;
  emit(t, prompt(t));
  flushTypeahead(t);
}

function flushTypeahead(t: Term) {
  if (!t.typeahead) return;
  const more = t.typeahead;
  t.typeahead = "";
  feed(t, more);
}

// ---------------------------------------------------------------- parsing

function tokenize(s: string): string[] {
  const out: string[] = [];
  const re = /"([^"]*)"|'([^']*)'|(\S+)/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(s))) out.push(m[1] ?? m[2] ?? m[3]!);
  return out;
}

/** Splits on a separator outside quotes and braces. */
function splitOutside(s: string, sep: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let q: string | null = null;
  let depth = 0;
  for (const c of s) {
    if (q) {
      if (c === q) q = null;
    } else if (c === "'" || c === '"') q = c;
    else if (c === "{") depth++;
    else if (c === "}") depth--;
    else if (c === sep && depth === 0) {
      parts.push(cur);
      cur = "";
      continue;
    }
    cur += c;
  }
  parts.push(cur);
  return parts.map((p) => p.trim());
}

type Args = { pos: string[]; named: Map<string, string | true>; raw: string };

/** PowerShell-style arguments: `-Name value`, `-Name:value`, switches, and the rest positional. */
function parseArgs(tokens: string[], valued: string[], raw: string): Args {
  const named = new Map<string, string | true>();
  const pos: string[] = [];
  for (let i = 0; i < tokens.length; i++) {
    const tok = tokens[i]!;
    const m = /^-([A-Za-z][\w]*)(?::(.*))?$/.exec(tok);
    if (m && !/^-\d/.test(tok)) {
      const key = m[1]!.toLowerCase();
      const full = valued.find((v) => v === key) ?? valued.find((v) => v.startsWith(key) && key.length >= 2);
      if (m[2] !== undefined) named.set(full ?? key, m[2]);
      else if (full && i + 1 < tokens.length) named.set(full, tokens[++i]!);
      else named.set(key, true);
    } else pos.push(tok);
  }
  return { pos, named, raw };
}
const str = (a: Args, ...keys: string[]) => {
  for (const k of keys) {
    const v = a.named.get(k);
    if (typeof v === "string") return v;
  }
  return null;
};
const has = (a: Args, ...keys: string[]) => keys.some((k) => [...a.named.keys()].some((n) => n === k || (n.length >= 3 && k.startsWith(n))));
const wild = (pattern: string) => new RegExp(`^${pattern.replace(/[.+^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*").replace(/\?/g, ".")}$`, "i");

// ---------------------------------------------------------------- objects and formatting

type Row = Record<string, unknown>;
type Table = {
  rows: Row[];
  cols: string[];
  labels?: Record<string, string>;
  fmt?: Record<string, (v: unknown) => string>;
  right?: string[];
  aliases?: Record<string, string>;
  list?: boolean;
  /** Printed above the table, such as Get-ChildItem's "Directory: ..." line. */
  head?: string;
};

function keyOf(tb: Table, name: string): string {
  const n = name.toLowerCase();
  const alias = tb.aliases?.[n];
  if (alias) return alias;
  const keys = tb.rows[0] ? Object.keys(tb.rows[0]) : tb.cols;
  return keys.find((k) => k.toLowerCase() === n) ?? name;
}

function cell(tb: Table, k: string, v: unknown) {
  const f = tb.fmt?.[k];
  if (f) return f(v);
  if (v == null) return "";
  if (typeof v === "boolean") return v ? "True" : "False";
  return String(v);
}

function renderTable(tb: Table, cols = 120): string {
  if (!tb.rows.length) return "";
  if (tb.list) return renderList(tb);
  const labels = tb.cols.map((k) => tb.labels?.[k] ?? k);
  const cells = tb.rows.map((r) => tb.cols.map((k) => cell(tb, k, r[k]).replace(/\s*\n\s*/g, " ")));
  const width = tb.cols.map((_, i) => Math.min(60, Math.max(labels[i]!.length, ...cells.map((c) => c[i]!.length))));
  // As in a console: the last column gets what is left of the width.
  const used = width.slice(0, -1).reduce((x, y) => x + y + 1, 0);
  width[width.length - 1] = Math.max(labels[labels.length - 1]!.length, Math.min(Math.max(...cells.map((c) => c[c.length - 1]!.length), 0), Math.max(20, cols - 1) - used));
  const pad = (s: string, i: number, last: boolean) => {
    const w = width[i]!;
    const cut = s.length > w ? s.slice(0, w - 3) + "..." : s;
    return tb.right?.includes(tb.cols[i]!) ? cut.padStart(w) : last ? cut : cut.padEnd(w);
  };
  const line = (vals: string[]) => vals.map((v, i) => pad(v, i, i === vals.length - 1)).join(" ").trimEnd();
  const out = [line(labels), line(labels.map((l) => "-".repeat(l.length))), ...cells.map(line)];
  return `${tb.head ?? ""}\n${out.join("\n")}\n\n`;
}

function renderList(tb: Table): string {
  const w = Math.max(...tb.cols.map((k) => (tb.labels?.[k] ?? k).length));
  return `\n${tb.rows.map((r) => tb.cols.map((k) => `${(tb.labels?.[k] ?? k).padEnd(w)} : ${cell(tb, k, r[k]).split("\n").join("\n" + " ".repeat(w + 3))}`).join("\n")).join("\n\n")}\n\n\n`;
}

/** The pipeline commands a technician types after a cmdlet: Where, Sort, Select, Format, Measure. */
function pipe(tb: Table, stage: string): Table | string {
  const toks = tokenize(stage);
  const cmd = (toks[0] ?? "").toLowerCase();
  const rest = stage.slice(toks[0]?.length ?? 0).trim();
  const a = parseArgs(toks.slice(1), ["first", "last", "property", "expandproperty", "skip"], rest);
  const props = (list: string[]) => list.flatMap((p) => p.split(",")).map((p) => p.trim()).filter(Boolean);
  switch (cmd) {
    case "where-object": case "where": case "?": {
      const m = /\$?_?\.?([\w()]+)\s+-(eq|ne|like|notlike|match|gt|lt|ge|le)\s+['"]?([^'"}]*)['"]?/i.exec(rest);
      if (!m) return tb;
      const k = keyOf(tb, m[1]!);
      const op = m[2]!.toLowerCase();
      const want = m[3]!.trim();
      const test = (v: unknown) => {
        const s = cell({ ...tb, fmt: undefined }, k, v);
        const n = Number(v);
        const wn = Number(want);
        const numeric = typeof v === "number" && !Number.isNaN(wn);
        switch (op) {
          case "eq": return numeric ? n === wn : s.toLowerCase() === want.toLowerCase();
          case "ne": return numeric ? n !== wn : s.toLowerCase() !== want.toLowerCase();
          case "like": return wild(want).test(s);
          case "notlike": return !wild(want).test(s);
          case "match": return new RegExp(want, "i").test(s);
          case "gt": return n > wn;
          case "lt": return n < wn;
          case "ge": return n >= wn;
          default: return n <= wn;
        }
      };
      return { ...tb, rows: tb.rows.filter((r) => test(r[k])) };
    }
    case "sort-object": case "sort": {
      const by = props(a.pos).map((p) => keyOf(tb, p));
      const prop = str(a, "property");
      if (prop) by.unshift(...props([prop]).map((p) => keyOf(tb, p)));
      const desc = has(a, "descending");
      const k = by[0] ?? tb.cols[0]!;
      const rows = [...tb.rows].sort((x, y) => {
        const p = x[k];
        const q = y[k];
        const c = typeof p === "number" && typeof q === "number" ? p - q : String(p ?? "").localeCompare(String(q ?? ""));
        return desc ? -c : c;
      });
      return { ...tb, rows };
    }
    case "select-object": case "select": {
      let rows = tb.rows;
      const skip = Number(str(a, "skip") ?? 0);
      if (skip) rows = rows.slice(skip);
      const first = str(a, "first");
      const last = str(a, "last");
      if (first) rows = rows.slice(0, Number(first));
      if (last) rows = rows.slice(-Number(last));
      const expand = str(a, "expandproperty");
      if (expand) {
        const k = keyOf(tb, expand);
        return rows.map((r) => cell(tb, k, r[k])).join("\n") + "\n";
      }
      const picked = props([...(str(a, "property") ? [str(a, "property")!] : []), ...a.pos]);
      if (!picked.length) return { ...tb, rows };
      if (picked[0] === "*") return { ...tb, rows, cols: Object.keys(rows[0] ?? {}), list: true };
      const cols = picked.map((p) => keyOf(tb, p));
      return { ...tb, rows, cols, list: cols.length > 4 };
    }
    case "format-table": case "ft": {
      const picked = props([...(str(a, "property") ? [str(a, "property")!] : []), ...a.pos]);
      return { ...tb, list: false, cols: picked.length ? picked.map((p) => keyOf(tb, p)) : tb.cols };
    }
    case "format-list": case "fl": {
      const picked = props([...(str(a, "property") ? [str(a, "property")!] : []), ...a.pos]);
      return { ...tb, list: true, cols: picked[0] === "*" ? Object.keys(tb.rows[0] ?? {}) : picked.length ? picked.map((p) => keyOf(tb, p)) : tb.cols };
    }
    case "measure-object": case "measure":
      return `\nCount    : ${tb.rows.length}\nAverage  :\nSum      :\nMaximum  :\nMinimum  :\nProperty :\n\n\n`;
    case "out-string": case "out-host": case "more": case "out-default":
      return tb;
    default:
      return tb;
  }
}

// ---------------------------------------------------------------- the pretend computer, in shell terms

const now = () => new Date();
const usDate = (d: Date) => d.toLocaleDateString("en-US");
const usTime = (d: Date) => d.toLocaleTimeString("en-US");
const usStamp = (d: Date) => `${usDate(d)} ${usTime(d)}`;
const cap = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);
const startWord: Record<string, string> = { auto: "Automatic", manual: "Manual", disabled: "Disabled" };

function serviceTable(h: Host, filter?: (s: Host["services"][number]) => boolean): Table {
  const rows = h.services.filter(filter ?? (() => true)).sort((a, b) => a.name.localeCompare(b.name)).map((s) => ({
    Status: cap(s.status), Name: s.name, DisplayName: s.display_name, StartType: startWord[s.start_type], ServiceType: "Win32OwnProcess", ProcessId: s.pid,
    Description: s.description,
  }));
  return { rows, cols: ["Status", "Name", "DisplayName"], aliases: { servicename: "Name" } };
}

function processTable(h: Host, userName = false): Table {
  const r = h.rand;
  const rows = readProcesses(h).map((p) => {
    const age = p.started_at ? (Date.now() - Date.parse(p.started_at)) / 1000 : 0;
    return {
      Handles: Math.floor(120 + ((p.pid * 37) % 1900)), NPM: Math.floor(9_000 + ((p.pid * 13) % 60_000)), PM: Math.floor(p.mem_bytes * 0.62),
      WS: p.mem_bytes, CPU: p.pid === 4 ? 0 : Math.round(age * (p.cpu_percent / 100) * 0.25 * 100) / 100 + Math.round(r() * 100) / 100, Id: p.pid,
      SI: p.user && !p.user.startsWith("NT AUTHORITY") ? 1 : 0,
      ProcessName: p.name.replace(/\.exe$/i, ""), Path: p.command_line.match(/^"?([A-Z]:\\[^"]+?\.exe)/i)?.[1] ?? null,
      StartTime: p.started_at ? usStamp(new Date(p.started_at)) : null, UserName: p.user, CommandLine: p.command_line, "CPU%": p.cpu_percent,
    };
  }).sort((a, b) => a.ProcessName.localeCompare(b.ProcessName));
  const k = (v: unknown) => String(Math.round(Number(v) / 1024));
  return {
    rows, cols: ["Handles", "NPM", "PM", "WS", "CPU", "Id", "SI", "ProcessName", ...(userName ? ["UserName"] : [])],
    labels: { NPM: "NPM(K)", PM: "PM(K)", WS: "WS(K)", CPU: "CPU(s)" }, right: ["Handles", "NPM", "PM", "WS", "CPU", "Id", "SI"],
    fmt: { NPM: k, PM: k, WS: k, CPU: (v) => Number(v).toFixed(2) },
    aliases: { name: "ProcessName", workingset: "WS", workingset64: "WS", memory: "WS", id: "Id", pid: "Id", cpu: "CPU" },
  };
}

/** Where a name resolves for this computer: the client's own machines, the gateway, and a few public hosts. */
function resolve(h: Host, name: string): { ip: string; fqdn: string; up: boolean; ms: number } | null {
  const n = name.toLowerCase().replace(/\.$/, "");
  if (/^\d+\.\d+\.\d+\.\d+$/.test(n)) {
    const dev = devices.find((d) => d.client_id === h.d.client_id && d.local_ips.includes(n));
    if (dev) return { ip: n, fqdn: `${dev.hostname}.${dev.domain}`, up: dev.online, ms: 0 };
    if (n === h.gateway || n === "127.0.0.1") return { ip: n, fqdn: n, up: true, ms: 0 };
    if (n.startsWith("10.") || n.startsWith("192.168.") || n.startsWith("172.")) return { ip: n, fqdn: n, up: false, ms: 0 };
    return { ip: n, fqdn: n, up: true, ms: 11 + Math.floor(h.rand() * 9) };
  }
  if (n === "localhost") return { ip: "127.0.0.1", fqdn: h.fqdn, up: true, ms: 0 };
  const short = n.replace(`.${h.d.domain}`, "");
  const dev = devices.find((d) => d.client_id === h.d.client_id && d.hostname.toLowerCase() === short);
  if (dev) return { ip: dev.local_ips[0]!, fqdn: `${dev.hostname}.${dev.domain}`, up: dev.online, ms: 0 };
  const known: Record<string, string> = {
    "example.com": "93.184.215.14", "example.net": "93.184.215.14", "example.org": "93.184.215.14", "itkajigger.com": "185.199.108.153",
    "time.windows.com": "168.61.215.74", "kajigger.brightline-it.example": "192.0.2.250",
  };
  if (known[n]) return { ip: known[n], fqdn: n, up: true, ms: 14 + Math.floor(h.rand() * 12) };
  if (n === h.d.domain) return { ip: h.dc, fqdn: n, up: true, ms: 0 };
  return null;
}

// Text files the pretend disk holds (`C:\Scripts`, an app's settings).
const SCRIPT_PS1 = `<#
.SYNOPSIS
    Clears temporary files older than a number of days.
.NOTES
    Runs nightly from Task Scheduler as SYSTEM.
#>
param(
    [int]$Days = 7,
    [string[]]$Paths = @("$env:SystemRoot\\Temp", "C:\\Users\\*\\AppData\\Local\\Temp")
)

$cutoff = (Get-Date).AddDays(-$Days)
$removed = 0
foreach ($path in $Paths) {
    Get-ChildItem -Path $path -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $_.LastWriteTime -lt $cutoff } |
        ForEach-Object {
            try {
                Remove-Item -LiteralPath $_.FullName -Force -ErrorAction Stop
                $removed++
            } catch {
                Write-Verbose "Skipped $($_.FullName): $_"
            }
        }
}
"{0:u} removed {1} files older than {2} days" -f (Get-Date), $removed, $Days |
    Add-Content -Path "C:\\Scripts\\Logs\\cleanup.log"
`;
const SPOOLER_CMD = `@echo off
:: Clears stuck print jobs and restarts the print spooler.
net stop spooler /y
del /q /f "%SystemRoot%\\System32\\spool\\PRINTERS\\*.*"
net start spooler
echo %DATE% %TIME% spooler restarted >> C:\\Scripts\\Logs\\spooler.log
`;
const mapDrives = (code: string) => `@echo off
rem Maps the shared drives for whoever signs in. Runs from the logon script.
setlocal
set SERVER=\\\\${code}-FS01
if not exist S:\\ net use S: %SERVER%\\Shared /persistent:no
if not exist P:\\ net use P: %SERVER%\\Public /persistent:no
if errorlevel 1 (
    echo Could not reach %SERVER%. >> "%TEMP%\\map-drives.log"
    exit /b 1
)
endlocal
`;
const appConfig = (code: string, db: string) => `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="Server" value="${code}-APP01" />
    <add key="Database" value="${db}" />
    <add key="LogLevel" value="Warning" />
    <add key="AutoUpdate" value="true" />
  </appSettings>
  <connectionStrings>
    <add name="Main" connectionString="Server=${code}-APP01;Database=${db};Integrated Security=true" providerName="System.Data.SqlClient" />
  </connectionStrings>
  <startup>
    <supportedRuntime version="v4.0" sku=".NETFramework,Version=v4.8" />
  </startup>
</configuration>
`;

// A small pretend disk, the same one the Files panel shows and changes (ghost-files.ts).
export type Entry = {
  name: string; dir?: boolean; size?: number; at?: number;
  /** For the Files panel: a link (listed with its target, never followed), attributes, and a file only in the cloud. */
  link?: { type: "junction" | "symlink" | "mount"; target: string };
  attrs?: string[];
  cloud?: boolean;
  /** For the Disk space view: a folder that cannot be read, a file some program has open, and another name of a file that is counted elsewhere. */
  denied?: boolean;
  busy?: boolean;
  twin?: boolean;
  /** An uploaded file's bytes; any other file's content is made up from its name and size. */
  data?: Uint8Array;
};
export type Disk = Map<string, { path: string; entries: Entry[] }>;
const disks = new Map<number, Disk>();

/**
 * A device's pretend disk: made once, then kept, so what the Files panel changes shows in the terminal too. The print
 * spool folder always shows the queue as it is now.
 */
export function diskOf(h: Host): Disk {
  const fresh = seedDisk(h);
  let disk = disks.get(h.d.id);
  if (!disk) {
    disk = fresh;
    fillDisk(h, disk);
    disks.set(h.d.id, disk);
  }
  const spool = "c:\\windows\\system32\\spool\\printers";
  disk.set(spool, fresh.get(spool)!);
  return disk;
}

/** What the terminal's `dir` shows: hidden items are left out, as Windows does. */
function fsOf(t: Term): Disk {
  const out: Disk = new Map();
  for (const [k, v] of diskOf(t.h)) out.set(k, { path: v.path, entries: v.entries.filter((e) => !e.attrs?.includes("hidden")) });
  return out;
}

function seedDisk(h: Host): Disk {
  const d = h.d;
  const old = (days: number) => Date.now() - days * 86400_000;
  const L = lobOf(h.code);
  const profile = h.user ?? "Administrator";
  const map = new Map<string, { path: string; entries: Entry[] }>();
  const add = (path: string, entries: Entry[]) => map.set(path.toLowerCase(), { path, entries });
  const dirs = (...names: string[]) => names.map((name, i) => ({ name, dir: true, at: old(30 + i * 17) }));
  add("C:\\", [...dirs("PerfLogs", "Program Files", "Program Files (x86)", "ProgramData", "Users", "Windows")]);
  add("C:\\Program Files", dirs("Common Files", "ITKJ", "ITKJ-Remote", ...(d.role === "workstation" || d.hostname.endsWith("APP01") ? [L.appTitle] : []), ...(d.role === "workstation" ? ["Microsoft Office"] : []), "Windows Defender", "WindowsPowerShell"));
  add("C:\\Program Files\\ITKJ", dirs("Endpoint Agent"));
  add("C:\\Program Files\\ITKJ\\Endpoint Agent", [{ name: "itkj-agent.exe", size: 14_872_064, at: old(9) }, { name: "itkj-tray.exe", size: 6_221_312, at: old(9) }]);
  add("C:\\Program Files\\ITKJ-Remote", [{ name: "ITKJ-Remote.exe", size: 24_510_976, at: old(40) }]);
  add("C:\\Program Files (x86)", dirs("Common Files", "Microsoft", "Windows Defender"));
  add("C:\\ProgramData", dirs("ITKJ", "Microsoft", "Package Cache"));
  add("C:\\Users", [...dirs("Public"), ...(d.role === "workstation" ? dirs(profile) : dirs("Administrator", `administrator.${h.code}`))]);
  const home = `C:\\Users\\${d.role === "workstation" ? profile : "Administrator"}`;
  add(home, dirs("Desktop", "Documents", "Downloads", "Music", "Pictures", "Videos"));
  add(`${home}\\Documents`, h.code === "SRA" ? [{ name: "Q4 estimates.xlsx", size: 88_412, at: old(0.2) }, { name: "Engagement letter template.docx", size: 41_233, at: old(60) }] : [{ name: "Notes.txt", size: 2_114, at: old(3) }]);
  add(`${home}\\Downloads`, d.trait === "threat" ? [{ name: "Statement_Nov_2026.pdf.exe", size: 1_263_616, at: old(0.03) }, { name: "W-9 form.pdf", size: 140_234, at: old(12) }] : [{ name: "W-9 form.pdf", size: 140_234, at: old(12) }]);
  for (const sub of ["Desktop", "Music", "Pictures", "Videos"]) add(`${home}\\${sub}`, []);
  add("C:\\Windows", [...dirs("addins", "appcompat", "assembly", "Boot", "Fonts", "Logs", "Panther", "servicing", "SoftwareDistribution", "System32", "SysWOW64", "Temp"),
    { name: "explorer.exe", size: 2_774_400, at: old(25) }, { name: "HelpPane.exe", size: 1_068_544, at: old(25) }, { name: "notepad.exe", size: 360_448, at: old(25) },
    { name: "regedit.exe", size: 405_504, at: old(25) }, { name: "win.ini", size: 92, at: old(300) }, { name: "WindowsUpdate.log", size: 276, at: old(25) }]);
  add("C:\\Windows\\System32", [...dirs("config", "drivers", "spool", "wbem", "WindowsPowerShell"),
    ...["cmd.exe", "control.exe", "eventvwr.msc", "gpupdate.exe", "ipconfig.exe", "mmc.exe", "msinfo32.exe", "notepad.exe", "PING.EXE", "services.msc", "sfc.exe", "spoolsv.exe", "Taskmgr.exe", "whoami.exe"]
      .map((name, i) => ({ name, size: 60_000 + ((i * 7919) % 900_000), at: old(25) }))]);
  add("C:\\Windows\\System32\\drivers", dirs("etc"));
  add("C:\\Windows\\System32\\drivers\\etc", ["hosts", "lmhosts.sam", "networks", "protocol", "services"].map((name, i) => ({ name, size: [824, 3683, 407, 1358, 17635][i], at: old(900) })));
  add("C:\\Windows\\System32\\spool", dirs("drivers", "PRINTERS", "prtprocs", "SERVERS", "tools"));
  add("C:\\Windows\\System32\\spool\\PRINTERS", [...h.spoolFiles].sort().flatMap((id) => {
    const job = [...h.jobs.values()].flat().find((j) => j.id === id);
    const at = job?.submitted ? Date.parse(job.submitted) : Date.now();
    const n = String(id).padStart(5, "0");
    return [{ name: `${n}.SHD`, size: 45_056, at }, { name: `${n}.SPL`, size: job?.size ?? 200_000, at }];
  }));
  add("C:\\Windows\\Temp", [{ name: "MpCmdRun.log", size: 41_210, at: old(0.4) }, { name: "itkj-update.log", size: 1_877, at: old(9) }]);
  add("C:\\WINDOWS\\system32\\config\\systemprofile", dirs("AppData", "Desktop"));

  // Scripts, settings, and notes in text, for the Files panel's editor.
  const crlf = (body: string) => new TextEncoder().encode(body.replace(/\r?\n/g, "\r\n"));
  const txt = (name: string, body: string, days: number): Entry => {
    const data = crlf(body);
    return { name, size: data.length, at: old(days), data, attrs: ["archive"] };
  };
  const stamp = (daysAgo: number) => new Date(old(daysAgo)).toISOString().replace("T", " ").slice(0, 19) + "Z";
  map.get("c:\\")!.entries.push({ name: "Scripts", dir: true, at: old(120) });
  add("C:\\Scripts", [
    ...dirs("Logs"),
    txt("Clear-TempFiles.ps1", SCRIPT_PS1, 21),
    d.role === "workstation" ? txt("Map-Drives.cmd", mapDrives(h.code), 40) : txt("Restart-Spooler.cmd", SPOOLER_CMD, 40),
    txt("settings.json", `{\n  "client": "${h.code}",\n  "cleanup": { "days": 7, "includeUserTemp": true },\n  "notify": { "email": "help@brightline-it.example", "onFailureOnly": true },\n  "maintenanceWindow": { "start": "01:00", "end": "05:00" }\n}\n`, 12),
  ]);
  add("C:\\Scripts\\Logs", [txt("cleanup.log", [6, 5, 4, 3, 2, 1].map((n) => `${stamp(n)} removed ${180 + ((n * 97 + h.code.length * 13) % 260)} files older than 7 days`).join("\n") + "\n", 0.6)]);
  if (map.get("c:\\program files")!.entries.some((e) => e.name === L.appTitle)) {
    add(`C:\\Program Files\\${L.appTitle}`, [{ name: L.app, size: 18_874_368, at: old(30) }, txt(`${L.app}.config`, appConfig(h.code, L.svc), 30)]);
  }
  const notes = map.get(`${home}\\Documents`.toLowerCase())?.entries.find((e) => e.name === "Notes.txt");
  if (notes) Object.assign(notes, txt("Notes.txt", "Printer on 2nd floor needs toner by Friday.\nAsk IT about the new laptop for the intern.\nVPN: use the Brightline app, not the old client.\n", 3));
  // The few files the terminal can show (`type`, `Get-Content`) hold that text, so the Files panel reads the same.
  for (const [key, text] of Object.entries(FILES)) {
    const at = key.lastIndexOf("\\");
    const e = map.get(key.slice(0, at))?.entries.find((x) => x.name.toLowerCase() === key.slice(at + 1));
    if (e && !e.dir) {
      e.data = crlf(text({ h } as Term));
      e.size = e.data.length;
    }
  }

  // Hidden and system items, links, and files that are listed but never read: what the Files panel shows besides.
  const hs = ["hidden", "system"];
  const GiB = 1024 ** 3;
  map.get("c:\\")!.entries.push(
    { name: "Documents and Settings", dir: true, at: old(400), attrs: hs, link: { type: "junction", target: "C:\\Users" } },
    { name: "pagefile.sys", size: (d.role === "server" ? 8 : 4) * GiB, at: old(2), attrs: ["hidden", "system", "archive"] },
    ...(d.role === "workstation" ? [{ name: "hiberfil.sys", size: 6 * GiB, at: old(2), attrs: ["hidden", "system", "archive"] }] : []),
    { name: "swapfile.sys", size: 16 * 1024 ** 2, at: old(2), attrs: ["hidden", "system", "archive"] },
  );
  map.get("c:\\users")!.entries.push(
    { name: "All Users", dir: true, at: old(400), attrs: hs, link: { type: "symlink", target: "C:\\ProgramData" } },
    { name: "Default", dir: true, at: old(400), attrs: ["hidden", "read_only"] },
    { name: "Default User", dir: true, at: old(400), attrs: hs, link: { type: "junction", target: "C:\\Users\\Default" } },
  );
  add("C:\\Users\\Default", dirs("AppData", "Desktop", "Documents"));
  map.get(home.toLowerCase())!.entries.push(
    { name: "AppData", dir: true, at: old(90), attrs: ["hidden"] },
    { name: "Application Data", dir: true, at: old(90), attrs: hs, link: { type: "junction", target: `${home}\\AppData\\Roaming` } },
    { name: "NTUSER.DAT", size: 3_407_872, at: old(0.1), attrs: ["hidden", "archive"] },
    ...(d.role === "workstation" ? [{ name: "Synced Files", dir: true, at: old(80) }] : []),
  );
  add(`${home}\\AppData`, dirs("Local", "LocalLow", "Roaming"));
  add(`${home}\\AppData\\Roaming`, dirs("Microsoft"));
  add(`${home}\\AppData\\Roaming\\Microsoft`, dirs("Credentials", "Protect", "Windows").map((e) => ({ ...e, attrs: ["system"] })));
  add(`${home}\\AppData\\Roaming\\Microsoft\\Credentials`, [{ name: "DFBE70A7E5CC19A398EBF1B96859CE5D", size: 11_874, at: old(30), attrs: hs }]);
  if (d.role === "workstation") {
    add(`${home}\\Synced Files`, [
      { name: "Team budget 2027.xlsx", size: 228_311, at: old(2), cloud: true, attrs: ["archive", "cloud_only"] },
      { name: "Onboarding checklist.docx", size: 61_440, at: old(40), cloud: true, attrs: ["archive", "cloud_only"] },
      { name: "Phone list.txt", size: 1_204, at: old(9), attrs: ["archive", "pinned"] },
    ]);
  }
  add("C:\\Windows\\System32\\config", [
    ...dirs("RegBack", "systemprofile"),
    ...["DEFAULT", "SAM", "SECURITY", "SOFTWARE", "SYSTEM"].map((name, i) => ({ name, size: [786_432, 65_536, 32_768, 98_041_856, 18_350_080][i], at: old(0.01), attrs: ["archive"] })),
  ]);
  add("C:\\Windows\\System32\\config\\RegBack", []);
  add("C:\\ProgramData\\ITKJ", [...dirs("ghost-staging", "logs"), { name: "agent.db", size: 2_310_144, at: old(0.01) }, { name: "device.key", size: 1_679, at: old(120) }]);
  if (d.hostname.includes("DC")) {
    map.get("c:\\windows")!.entries.push({ name: "NTDS", dir: true, at: old(500) });
    add("C:\\Windows\\NTDS", [{ name: "ntds.dit", size: 41_943_040, at: old(0.01) }, { name: "edb.log", size: 10_485_760, at: old(0.01) }]);
  }
  // A file server's shares, with one folder large enough to page through.
  if (d.hostname.includes("FS")) {
    map.get("c:\\")!.entries.push({ name: "Shares", dir: true, at: old(300) });
    add("C:\\Shares", dirs("Clients", "Public", "Scans"));
    add("C:\\Shares\\Scans", Array.from({ length: 460 }, (_, i) => {
      const at = old(0.05 + i * 0.37);
      const t = new Date(at);
      const two = (n: number) => String(n).padStart(2, "0");
      const stamp = `${t.getFullYear()}-${two(t.getMonth() + 1)}-${two(t.getDate())} ${two(t.getHours())}${two(t.getMinutes())}`;
      return { name: `Scan ${stamp}.pdf`, size: 90_000 + ((i * 104_729) % 2_400_000), at };
    }));
  }
  for (const v of d.metrics?.volumes ?? []) {
    if (v.name === "C:" || map.has(`${v.name.toLowerCase()}\\`)) continue;
    const big = (name: string, gb: number, days: number) => ({ name, size: Math.round(gb * GiB), at: old(days) });
    add(`${v.name}\\`, [...dirs("Archive", "Nightly"), { name: "README.txt", size: 312, at: old(200) }]);
    add(`${v.name}\\Nightly`, [big(`${d.hostname} 2026-12-11.vhdx`, 212, 1), big(`${d.hostname} 2026-12-10.vhdx`, 209, 2)]);
  }
  return map;
}

const FILES: Record<string, (t: Term) => string> = {
  "c:\\windows\\system32\\drivers\\etc\\hosts": () => "# Copyright (c) 1993-2009 Microsoft Corp.\n#\n# This is a sample HOSTS file used by Microsoft TCP/IP for Windows.\n#\n# localhost name resolution is handled within DNS itself.\n#\t127.0.0.1       localhost\n#\t::1             localhost\n",
  "c:\\windows\\win.ini": () => "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n",
  "c:\\windows\\temp\\itkj-update.log": (t) => `${new Date(Date.now() - 9 * 86400_000).toISOString()} updated ITKJ Endpoint Agent from ${previousVersion(t.h.d.agent_version)} to ${t.h.d.agent_version}\n${new Date(Date.now() - 9 * 86400_000 + 41_000).toISOString()} service ITKJEndpointAgent is running\n`,
};

function resolvePath(t: Term, p: string): string {
  let path = p.replace(/\//g, "\\").replace(/^"|"$/g, "");
  if (path === "~") path = "C:\\WINDOWS\\system32\\config\\systemprofile";
  path = path.replace(/^\$env:ITKJ_USER_PROFILE/i, t.contextUser ? `C:\\Users\\${t.contextUser}` : "").replace(/^%ITKJ_USER_PROFILE%/i, t.contextUser ? `C:\\Users\\${t.contextUser}` : "");
  if (/^[a-z]:$/i.test(path)) path += "\\";
  let parts: string[];
  if (/^[a-z]:\\/i.test(path)) parts = path.slice(3).split("\\");
  else if (path.startsWith("\\")) parts = path.slice(1).split("\\");
  else parts = [...t.cwd.slice(3).split("\\"), ...path.split("\\")];
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return "C:\\" + out.join("\\");
}

function lookupDir(t: Term, path: string) {
  return fsOf(t).get(path.toLowerCase()) ?? null;
}

// ---------------------------------------------------------------- commands

type Ctx = { t: Term; h: Host; a: Args; name: string; ps: boolean };
type Result = string | Table | Step[] | Exit;
type Cmd = { valued?: string[]; run: (c: Ctx) => Result };

const quick = (text: string, wait = 120): Step[] => [{ wait, text }];

function psError(c: Ctx, message: string, category: string, id: string) {
  const line = c.a.raw ? `${c.name} ${c.a.raw}` : c.name;
  return red(`${c.name} : ${message}\nAt line:1 char:1\n+ ${line}\n+ ${"~".repeat(Math.min(line.length, 60))}\n    + CategoryInfo          : ${category}\n    + FullyQualifiedErrorId : ${id}`) + "\n";
}

function notRecognized(t: Term, name: string, line: string): string {
  const hint = gray("[demo] This simulated shell knows a set of common commands. Type help to see them.");
  if (mode(t) === "cmd") return `'${name}' is not recognized as an internal or external command,\noperable program or batch file.\n${hint}\n`;
  return red(`${name} : The term '${name}' is not recognized as the name of a cmdlet, function, script file, or operable program. Check the spelling of the name, or if a path was included, verify that the path is correct and try again.\nAt line:1 char:1\n+ ${line}\n+ ${"~".repeat(Math.min(name.length, 60))}\n    + CategoryInfo          : ObjectNotFound: (${name}:String) [], CommandNotFoundException\n    + FullyQualifiedErrorId : CommandNotFoundException`) + `\n\n${hint}\n`;
}

function serviceNames(c: Ctx): string[] {
  return [...(str(c.a, "name") ? [str(c.a, "name")!] : []), ...c.a.pos].flatMap((p) => p.split(",")).map((p) => p.trim()).filter(Boolean);
}

function serviceAction(c: Ctx, action: "start" | "stop" | "restart"): Result {
  const names = serviceNames(c);
  if (!names.length) return psError(c, "Cannot process command because of one or more missing mandatory parameters: Name.", "InvalidArgument: (:) [], ParameterBindingException", "MissingMandatoryParameter");
  const steps: Step[] = [];
  for (const n of names) {
    const matches = c.h.services.filter((s) => wild(n).test(s.name) || wild(n).test(s.display_name));
    if (!matches.length) {
      steps.push({ wait: 120, text: psError(c, `Cannot find any service with service name '${n}'.`, `ObjectNotFound: (${n}:String) [${cap(action)}-Service], ServiceCommandException`, `NoServiceFoundForGivenName,Microsoft.PowerShell.Commands.${cap(action)}ServiceCommand`) });
      continue;
    }
    for (const s of matches) {
      const label = `${s.display_name} (${s.name})`;
      if (action === "start" && s.status === "running") continue;
      if (action === "stop" && s.status === "stopped") continue;
      const slow = s.name === "Spooler" || s.name === c.h.services.find((x) => x.name === lobOf(c.h.code).svc)?.name;
      if (slow && action !== "start") steps.push({ wait: 600, text: yellow(`WARNING: Waiting for service '${label}' to stop...`) + "\n" });
      if (slow && action !== "stop") steps.push({ wait: 900, text: yellow(`WARNING: Waiting for service '${label}' to start...`) + "\n" });
      steps.push({
        wait: slow ? 700 : 350,
        text: () => {
          const res = controlService(c.h, s, action);
          if (res.status === "ok") return "";
          const verb = action === "start" ? "started" : action === "stop" ? "stopped" : "restarted";
          return psError(c, `Service '${label}' cannot be ${verb} due to the following error: ${res.error}`, `OpenError: (System.ServiceProcess.ServiceController:ServiceController) [${cap(action)}-Service], ServiceCommandException`, `CouldNotStopService,Microsoft.PowerShell.Commands.${cap(action)}ServiceCommand`);
        },
      });
    }
  }
  return steps.length ? steps : quick("", 200);
}

function pingSteps(c: Ctx, target: string | undefined, count = 4): Result {
  if (!target) return quick("\nUsage: ping [-t] [-a] [-n count] [-l size] target_name\n\n");
  const r = resolve(c.h, target);
  if (!r) return quick(`Ping request could not find host ${target}. Please check the name and try again.\n`, 900);
  const head = r.fqdn === r.ip ? `\nPinging ${r.ip} with 32 bytes of data:\n` : `\nPinging ${r.fqdn} [${r.ip}] with 32 bytes of data:\n`;
  const steps: Step[] = [{ wait: 150, text: head }];
  const times: number[] = [];
  for (let i = 0; i < count; i++) {
    if (r.up) {
      const ms = r.ms + Math.floor(c.h.rand() * (r.ms ? 6 : 2));
      times.push(ms);
      steps.push({ wait: i ? 1000 : 30, text: `Reply from ${r.ip}: bytes=32 time${ms ? `=${ms}ms` : "<1ms"} TTL=${r.ms ? 117 : 128}\n` });
    } else steps.push({ wait: 1600, text: "Request timed out.\n" });
  }
  const recv = times.length;
  let tail = `\nPing statistics for ${r.ip}:\n    Packets: Sent = ${count}, Received = ${recv}, Lost = ${count - recv} (${Math.round(((count - recv) / count) * 100)}% loss),\n`;
  if (recv) tail += `Approximate round trip times in milli-seconds:\n    Minimum = ${Math.min(...times)}ms, Maximum = ${Math.max(...times)}ms, Average = ${Math.round(times.reduce((x, y) => x + y, 0) / recv)}ms\n`;
  steps.push({ wait: 50, text: tail });
  return steps;
}

function ipconfig(c: Ctx): Result {
  const h = c.h;
  const all = /\/all/i.test(c.a.raw);
  if (/\/flushdns/i.test(c.a.raw)) return quick("\nWindows IP Configuration\n\nSuccessfully flushed the DNS Resolver Cache.\n", 300);
  if (/\/(release|renew)/i.test(c.a.raw)) return quick(gray("[demo] ipconfig /release and /renew are not run in the demo: on a real device they would drop the connection Ghost Shell is using.") + "\n");
  const wifi = h.d.hostname.includes("-LT-");
  const adapter = wifi ? "Wireless LAN adapter Wi-Fi" : "Ethernet adapter Ethernet";
  const mac = (h.d.is_virtual ? "00-15-5D-" : "8C-04-BA-") + [h.d.id * 37, h.d.id * 91, h.d.id * 53].map((n) => (n % 256).toString(16).padStart(2, "0").toUpperCase()).join("-");
  const v6 = `fe80::${(h.d.id * 4099).toString(16)}:2a7f:91b3:${(h.d.id * 613).toString(16)}%${wifi ? 18 : 12}`;
  const lines = ["", "Windows IP Configuration", ""];
  if (all) {
    lines.push(`   Host Name . . . . . . . . . . . . : ${h.d.hostname}`, `   Primary Dns Suffix  . . . . . . . : ${h.d.domain}`, "   Node Type . . . . . . . . . . . . : Hybrid",
      "   IP Routing Enabled. . . . . . . . : No", "   WINS Proxy Enabled. . . . . . . . : No", `   DNS Suffix Search List. . . . . . : ${h.d.domain}`, "");
  }
  lines.push("", `${adapter}:`, "", `   Connection-specific DNS Suffix  . : ${h.d.domain}`);
  if (all) lines.push(`   Description . . . . . . . . . . . : ${wifi ? "Intel(R) Wi-Fi 7 BE200 320MHz" : h.d.is_virtual ? "Microsoft Hyper-V Network Adapter" : "Intel(R) Ethernet Connection (17) I219-LM"}`, `   Physical Address. . . . . . . . . : ${mac}`, `   DHCP Enabled. . . . . . . . . . . : ${h.d.role === "server" ? "No" : "Yes"}`, "   Autoconfiguration Enabled . . . . : Yes");
  lines.push(`   Link-local IPv6 Address . . . . . : ${v6}`, `   IPv4 Address. . . . . . . . . . . : ${h.lan}${all ? "(Preferred)" : ""}`, "   Subnet Mask . . . . . . . . . . . : 255.255.255.0");
  if (all && h.d.role !== "server") {
    const leased = new Date(Date.now() - 3 * 3600_000);
    lines.push(`   Lease Obtained. . . . . . . . . . : ${leased.toLocaleString("en-US", { dateStyle: "full", timeStyle: "medium" })}`, `   Lease Expires . . . . . . . . . . : ${new Date(leased.getTime() + 8 * 86400_000).toLocaleString("en-US", { dateStyle: "full", timeStyle: "medium" })}`);
  }
  lines.push(`   Default Gateway . . . . . . . . . : ${h.gateway}`);
  if (all) lines.push(...(h.d.role !== "server" ? [`   DHCP Server . . . . . . . . . . . : ${h.dc}`] : []), `   DNS Servers . . . . . . . . . . . : ${h.d.hostname.endsWith("DC01") ? "127.0.0.1" : h.dc}`, "   NetBIOS over Tcpip. . . . . . . . : Enabled");
  return quick(lines.join("\n") + "\n", 200);
}

function systeminfo(c: Ctx): Result {
  const d = c.h.d;
  const boot = new Date(d.last_boot_at);
  const total = Math.round(d.ram_bytes / 1024 ** 2);
  const used = d.metrics ? Math.round(d.metrics.mem_used / 1024 ** 2) : Math.round(total * 0.5);
  const fixes = hotfixes(c.h);
  const lines = [
    "", `Host Name:                 ${d.hostname}`, `OS Name:                   Microsoft ${d.os_name}`, `OS Version:                10.0.${d.os_build.split(".")[0]} N/A Build ${d.os_build.split(".")[0]}`,
    "OS Manufacturer:           Microsoft Corporation", `OS Configuration:          ${d.hostname.endsWith("DC01") ? "Primary Domain Controller" : d.role === "server" ? "Member Server" : "Member Workstation"}`,
    "OS Build Type:             Multiprocessor Free", `Registered Owner:          ${d.client_name}`, `System Boot Time:          ${boot.toLocaleDateString("en-US")}, ${boot.toLocaleTimeString("en-US")}`,
    `System Manufacturer:       ${d.manufacturer}`, `System Model:              ${d.model}`, "System Type:               x64-based PC",
    "Processor(s):              1 Processor(s) Installed.", `                           [01]: ${d.cpu_model}`, `Total Physical Memory:     ${total.toLocaleString("en-US")} MB`,
    `Available Physical Memory: ${(total - used).toLocaleString("en-US")} MB`, `Domain:                    ${d.domain}`, "Logon Server:              N/A",
    `Hotfix(s):                 ${fixes.length} Hotfix(s) Installed.`, ...fixes.map((f, i) => `                           [${String(i + 1).padStart(2, "0")}]: ${f.id}`),
  ];
  return [{ wait: 1400, text: lines.join("\n") + "\n" }];
}

function hotfixes(h: Host) {
  const d = h.d;
  const latest = d.trait === "reboot" ? 0.8 : d.trait === "patchfail" ? 40 : 6 + (d.id % 5);
  return [
    { id: "KB5054979", desc: "Update", days: 120 }, { id: "KB5066128", desc: "Security Update", days: 70 }, { id: "KB5068861", desc: "Security Update", days: latest + 28 },
    { id: d.trait === "patchfail" ? "KB5068861" : "KB5071530", desc: "Security Update", days: latest },
  ].filter((f, i, all) => all.findIndex((x) => x.id === f.id) === i);
}

function eventRows(h: Host, channel: string, n: number, level?: number): Table {
  const rows = eventsOf(h, channel).filter((e) => level == null || e.level === level).slice(0, n).map((e) => ({
    TimeCreated: usStamp(new Date(e.time!)), Id: e.event_id, LevelDisplayName: e.level_name, ProviderName: e.provider, Message: e.message, RecordId: e.record_id,
    LogName: e.channel,
  }));
  return { rows, cols: ["TimeCreated", "Id", "LevelDisplayName", "ProviderName", "Message"], right: ["Id"] };
}

function dirListing(c: Ctx, target: string | undefined): Result {
  const t = c.t;
  const path = resolvePath(t, target ?? t.cwd);
  let dir = lookupDir(t, path);
  let only: string | null = null;
  if (!dir && /[*?]/.test(path)) {
    const parent = path.slice(0, path.lastIndexOf("\\")) || "C:\\";
    dir = lookupDir(t, parent);
    only = path.slice(path.lastIndexOf("\\") + 1);
  }
  if (!dir) {
    if (!c.ps) return quick("File Not Found\n");
    return psError(c, `Cannot find path '${path}' because it does not exist.`, `ObjectNotFound: (${path}:String) [Get-ChildItem], ItemNotFoundException`, "PathNotFound,Microsoft.PowerShell.Commands.GetChildItemCommand");
  }
  const entries = dir.entries.filter((e) => !only || wild(only).test(e.name)).sort((a, b) => Number(!!b.dir) - Number(!!a.dir) || a.name.localeCompare(b.name));
  const shortened = dir.path.toLowerCase() === "c:\\windows\\system32" ? "\n" + gray("[demo] The listing is shortened.") + "\n" : "";
  if (c.ps) {
    if (!entries.length) return quick("");
    const fmtAt = (ms: number) => {
      const d = new Date(ms);
      return `${d.toLocaleDateString("en-US").padStart(10)} ${d.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" }).padStart(8)}`;
    };
    const lines = entries.map((e) => `${e.dir ? "d-----" : "-a----"}        ${fmtAt(e.at ?? Date.now())} ${e.dir ? "".padStart(14) : String(e.size ?? 0).padStart(14)} ${e.name}`);
    return quick(`\n\n    Directory: ${dir.path}\n\n\nMode                 LastWriteTime         Length Name\n----                 -------------         ------ ----\n${lines.join("\n")}\n\n${shortened}`);
  }
  const fmt = (ms: number) => {
    const d = new Date(ms);
    return `${d.toLocaleDateString("en-US", { month: "2-digit", day: "2-digit", year: "numeric" })}  ${d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit" })}`;
  };
  const files = entries.filter((e) => !e.dir);
  const bytes = files.reduce((s, e) => s + (e.size ?? 0), 0);
  const vol = c.h.d.metrics?.volumes[0];
  const lines = [
    ` Volume in drive C is ${vol?.label ?? "Windows"}`, " Volume Serial Number is 6A2E-91F0", "", ` Directory of ${dir.path}`, "",
    ...(dir.path.length > 3 ? [`${fmt(Date.now() - 86400_000)}    <DIR>          .`, `${fmt(Date.now() - 86400_000)}    <DIR>          ..`] : []),
    ...entries.map((e) => `${fmt(e.at ?? Date.now())}    ${e.dir ? "<DIR>         " : (e.size ?? 0).toLocaleString("en-US").padStart(14)} ${e.name}`),
    `${String(files.length).padStart(16)} File(s) ${bytes.toLocaleString("en-US").padStart(14)} bytes`,
    `${String(entries.length - files.length + (dir.path.length > 3 ? 2 : 0)).padStart(16)} Dir(s) ${(vol?.free ?? 0).toLocaleString("en-US").padStart(15)} bytes free`,
  ];
  return quick(lines.join("\n") + "\n" + shortened);
}

function removeItem(c: Ctx): Result {
  const targets = c.a.pos.filter((p) => !/^\/[a-z]$/i.test(p));
  if (!targets.length) return c.ps ? psError(c, "Cannot process command because of one or more missing mandatory parameters: Path.", "InvalidArgument: (:) [], ParameterBindingException", "MissingMandatoryParameter") : quick("The syntax of the command is incorrect.\n");
  const out: string[] = [];
  for (const target of targets) {
    const path = resolvePath(c.t, target);
    if (/^c:\\windows\\system32\\spool\\printers(\\.*)?$/i.test(path)) {
      const files = lookupDir(c.t, "C:\\Windows\\System32\\spool\\PRINTERS")?.entries ?? [];
      const res = deleteSpoolFiles(c.h);
      if (!res.ok) {
        for (const f of files) {
          const p = `C:\\Windows\\System32\\spool\\PRINTERS\\${f.name}`;
          out.push(c.ps ? psError(c, `Cannot remove item ${p}: The process cannot access the file '${p}' because it is being used by another process.`, `WriteError: (${p}:FileInfo) [Remove-Item], IOException`, "RemoveFileSystemItemIOError,Microsoft.PowerShell.Commands.RemoveItemCommand") : `${p}\nThe process cannot access the file because it is being used by another process.\n`);
        }
        if (files.length) out.push(gray("[demo] The Print Spooler holds these files. Stop it first: Stop-Service Spooler") + "\n");
      }
      continue;
    }
    out.push(gray(`[demo] Deleting ${path} is not done in the demo. Only the print spool folder (C:\\Windows\\System32\\spool\\PRINTERS) can be emptied.`) + "\n");
  }
  return quick(out.join(""), 250);
}

function printJobsTable(h: Host, printer: string): Table {
  const rows = printerJobs(h, printer).map((j) => ({
    Id: j.id, ComputerName: "", PrinterName: printer, DocumentName: j.document, SubmittedTime: j.submitted ? usStamp(new Date(j.submitted)) : "",
    JobStatus: j.status.length ? j.status.map((s) => cap(s)).join(", ") : "Normal", UserName: j.owner.split("\\").pop(), TotalPages: j.pages, PagesPrinted: j.pages_printed,
    Size: j.size,
  }));
  return { rows, cols: ["Id", "ComputerName", "PrinterName", "DocumentName", "SubmittedTime", "JobStatus"], right: ["Id"] };
}

function needPrinter(c: Ctx): string | Result {
  const p = str(c.a, "printername") ?? c.a.pos[0];
  if (!p) return psError(c, "Cannot process command because of one or more missing mandatory parameters: PrinterName.", "InvalidArgument: (:) [], ParameterBindingException", "MissingMandatoryParameter");
  const printer = c.h.printers.find((x) => x.name.toLowerCase() === p.toLowerCase());
  if (!printer) return psError(c, `The specified printer was not found.`, `ObjectNotFound: (MSFT_PrintJob:ROOT/StandardCimv2/MSFT_PrintJob) [${c.name}], CimException`, `HRESULT 0x80070709,${c.name}`);
  if (spoolerOf(c.h).status !== "running") return psError(c, "The spooler service is not reachable.  Ensure the spooler service is running.", `NotSpecified: (MSFT_PrintJob:ROOT/StandardCimv2/MSFT_PrintJob) [${c.name}], CimException`, `HRESULT 0x800706ba,${c.name}`);
  return printer.name;
}

function jobCmd(c: Ctx, action: "cancel" | "pause" | "resume" | "restart"): Result {
  const printer = needPrinter(c);
  if (typeof printer !== "string" || printer.includes("CategoryInfo")) return printer;
  const id = Number(str(c.a, "id") ?? c.a.pos[1]);
  if (!id) return psError(c, "Cannot process command because of one or more missing mandatory parameters: ID.", "InvalidArgument: (:) [], ParameterBindingException", "MissingMandatoryParameter");
  const res = jobControl(c.h, printer, id, action);
  if (res.status !== "ok") return psError(c, "The specified job was not found.", `ObjectNotFound: (MSFT_PrintJob:ROOT/StandardCimv2/MSFT_PrintJob) [${c.name}], CimException`, `HRESULT 0x80070057,${c.name}`);
  return quick("", 300);
}

function envVars(t: Term): Record<string, string> {
  const d = t.h.d;
  return {
    ALLUSERSPROFILE: "C:\\ProgramData", COMPUTERNAME: d.hostname, ComSpec: "C:\\WINDOWS\\system32\\cmd.exe", NUMBER_OF_PROCESSORS: String(d.cpu_cores), OS: "Windows_NT",
    Path: "C:\\WINDOWS\\system32;C:\\WINDOWS;C:\\WINDOWS\\System32\\Wbem;C:\\WINDOWS\\System32\\WindowsPowerShell\\v1.0\\", PROCESSOR_ARCHITECTURE: "AMD64",
    ProgramData: "C:\\ProgramData", ProgramFiles: "C:\\Program Files", SystemDrive: "C:", SystemRoot: "C:\\WINDOWS", TEMP: "C:\\WINDOWS\\TEMP", TMP: "C:\\WINDOWS\\TEMP",
    USERDOMAIN: t.h.code, USERNAME: `${d.hostname}$`, USERPROFILE: "C:\\WINDOWS\\system32\\config\\systemprofile", windir: "C:\\WINDOWS",
    ...(t.contextUser ? { ITKJ_USER_PROFILE: `C:\\Users\\${t.contextUser}` } : {}),
  };
}

function expand(t: Term, s: string): string {
  const env = envVars(t);
  const get = (k: string) => Object.entries(env).find(([n]) => n.toLowerCase() === k.toLowerCase())?.[1];
  return s.replace(/\$env:(\w+)/gi, (_m, k: string) => get(k) ?? "").replace(/%(\w+)%/g, (m, k: string) => get(k) ?? m);
}

const HELP = (t: Term) => {
  const lines = [
    "",
    gray("This is a simulated shell for the demo. It works on the same pretend computer as the panels: stop the"),
    gray("Print Spooler here and the Printers panel sees it. It knows these commands:"),
    "",
    "  Services    Get-Service, Start-Service, Stop-Service, Restart-Service, Set-Service, sc, net start|stop",
    "  Processes   Get-Process, Stop-Process, tasklist, taskkill",
    "  Printing    Get-Printer, Get-PrintJob, Remove-PrintJob, Suspend-PrintJob, Resume-PrintJob, Restart-PrintJob",
    "  Events      Get-WinEvent, Get-EventLog",
    "  Network     ipconfig, ping, Test-Connection, Test-NetConnection, nslookup, Resolve-DnsName, tracert, netstat",
    "  System      whoami, hostname, systeminfo, Get-ComputerInfo, Get-CimInstance, Get-HotFix, Get-Volume, quser",
    "  Repair      gpupdate /force, sfc /scannow, DISM /Online /Cleanup-Image /RestoreHealth",
    "  Files       dir, cd, type, Remove-Item (the print spool folder only)",
    "  Shell       cls, history, $env:NAME, cmd, powershell, exit",
    "",
    "  PowerShell pipelines work for Where-Object, Sort-Object, Select-Object, Format-Table, and Format-List.",
    "",
  ];
  if (t.h.d.hostname === "SRA-WS-102") {
    lines.push(gray("Something to try: a print job is stuck at the reception copier on this PC."), "  Get-PrintJob -PrinterName \"Reception Copier\"",
      "  Stop-Service Spooler; Remove-Item C:\\Windows\\System32\\spool\\PRINTERS\\*; Start-Service Spooler", "");
  } else if (t.h.d.trait === "busy") {
    lines.push(gray("Something to try: this server is slow."), "  Get-Process | Sort-Object CPU -Descending | Select-Object -First 5", "  Get-WinEvent -LogName Application -MaxEvents 5", "");
  }
  return lines.join("\n") + "\n";
};

const commands: Record<string, Cmd> = {
  help: { run: (c) => quick(HELP(c.t), 50) },
  "get-help": { run: (c) => quick(HELP(c.t), 50) },
  cls: { run: () => quick("\x1b[2J\x1b[3J\x1b[H", 10) },
  "clear-host": { run: () => quick("\x1b[2J\x1b[3J\x1b[H", 10) },
  clear: { run: () => quick("\x1b[2J\x1b[3J\x1b[H", 10) },
  exit: { run: () => ({ exit: 0 }) },
  cmd: { run: (c) => { c.t.modes.push("cmd"); return quick(`Microsoft Windows [Version 10.0.${c.h.d.os_build}]\n(c) Microsoft Corporation. All rights reserved.\n\n`, 200); } },
  powershell: { run: (c) => { c.t.modes.push("powershell"); return quick("Windows PowerShell\nCopyright (C) Microsoft Corporation. All rights reserved.\n\n", 500); } },
  whoami: {
    run: (c) => /\/user/i.test(c.a.raw)
      ? quick("\nUSER INFORMATION\n----------------\n\nUser Name           SID\n=================== ========\nnt authority\\system S-1-5-18\n")
      : quick("nt authority\\system\n", 80),
  },
  hostname: { run: (c) => quick(`${c.h.d.hostname}\n`, 60) },
  history: { run: (c) => ({ rows: c.t.history.map((h, i) => ({ Id: i + 1, CommandLine: h })), cols: ["Id", "CommandLine"], right: ["Id"] }) },
  "get-history": { run: (c) => commands.history!.run(c) },
  "get-date": { run: () => quick(`\n${now().toLocaleString("en-US", { weekday: "long", year: "numeric", month: "long", day: "numeric", hour: "numeric", minute: "2-digit", second: "2-digit" }).replace(" at ", " ")}\n\n\n`, 50) },
  "get-location": { run: (c) => ({ rows: [{ Path: c.t.cwd }], cols: ["Path"] }) },
  pwd: { run: (c) => commands["get-location"]!.run(c) },
  "set-location": {
    run: (c) => {
      const target = c.a.pos.find((p) => !/^\/[a-z]$/i.test(p)) ?? str(c.a, "path");
      if (!target) {
        if (!c.ps) return quick(`${c.t.cwd}\n`, 30);
        return quick("", 20);
      }
      const path = resolvePath(c.t, target);
      const dir = lookupDir(c.t, path);
      if (!dir) {
        if (!c.ps) return quick("The system cannot find the path specified.\n", 40);
        return psError(c, `Cannot find path '${path}' because it does not exist.`, `ObjectNotFound: (${path}:String) [Set-Location], ItemNotFoundException`, "PathNotFound,Microsoft.PowerShell.Commands.SetLocationCommand");
      }
      c.t.cwd = dir.path;
      return quick("", 20);
    },
  },
  "get-childitem": {
    valued: ["path", "filter"],
    run: (c) => {
      const target = str(c.a, "path") ?? c.a.pos.find((p) => !/^\/[a-z]$/i.test(p));
      if (c.ps && target && /^env:\\?$/i.test(target)) return { rows: Object.entries(envVars(c.t)).map(([Name, Value]) => ({ Name, Value })), cols: ["Name", "Value"] };
      return dirListing(c, target);
    },
  },
  "get-content": {
    run: (c) => {
      const target = c.a.pos[0] ?? str(c.a, "path");
      if (!target) return quick("The syntax of the command is incorrect.\n");
      const path = resolvePath(c.t, target).toLowerCase();
      const f = FILES[path];
      if (f) return quick(f(c.t), 60);
      const dir = lookupDir(c.t, path.slice(0, path.lastIndexOf("\\")) || "C:\\");
      const found = dir?.entries.find((e) => e.name.toLowerCase() === path.slice(path.lastIndexOf("\\") + 1));
      // A file with text of its own (seeded, uploaded, or saved in the Files panel's editor).
      if (found?.data && !found.data.subarray(0, 4096).includes(0)) return quick(new TextDecoder().decode(found.data).replace(/\r\n/g, "\n"), 60);
      if (found) return quick(gray("[demo] This file's contents are not part of the demo.") + "\n");
      if (!c.ps) return quick("The system cannot find the file specified.\n");
      return psError(c, `Cannot find path '${resolvePath(c.t, target)}' because it does not exist.`, `ObjectNotFound: (${target}:String) [Get-Content], ItemNotFoundException`, "PathNotFound,Microsoft.PowerShell.Commands.GetContentCommand");
    },
  },
  "remove-item": { valued: ["path"], run: removeItem },
  "write-output": { run: (c) => quick(c.a.pos.map((p) => expand(c.t, p)).join(c.ps ? "\n" : " ") + "\n", 20) },
  "get-service": {
    valued: ["name", "displayname"],
    run: (c) => {
      const names = serviceNames(c);
      const display = str(c.a, "displayname");
      const tb = serviceTable(c.h, (s) => (!names.length || names.some((n) => wild(n).test(s.name))) && (!display || wild(display).test(s.display_name)));
      if (!tb.rows.length && (names.length || display)) {
        const n = names[0] ?? display!;
        return psError(c, `Cannot find any service with service name '${n}'.`, `ObjectNotFound: (${n}:String) [Get-Service], ServiceCommandException`, "NoServiceFoundForGivenName,Microsoft.PowerShell.Commands.GetServiceCommand");
      }
      return tb;
    },
  },
  "start-service": { valued: ["name"], run: (c) => serviceAction(c, "start") },
  "stop-service": { valued: ["name"], run: (c) => serviceAction(c, "stop") },
  "restart-service": { valued: ["name"], run: (c) => serviceAction(c, "restart") },
  "set-service": {
    valued: ["name", "startuptype", "status"],
    run: (c) => {
      const s = findService(c.h, str(c.a, "name") ?? c.a.pos[0] ?? "");
      if (!s) return psError(c, `Service '${str(c.a, "name") ?? c.a.pos[0] ?? ""}' was not found on computer '.'.`, "ObjectNotFound: (.:String) [Set-Service], InvalidOperationException", "InvalidOperationException,Microsoft.PowerShell.Commands.SetServiceCommand");
      const type = (str(c.a, "startuptype") ?? "").toLowerCase();
      const map: Record<string, "auto" | "manual" | "disabled"> = { automatic: "auto", auto: "auto", manual: "manual", disabled: "disabled" };
      if (map[type]) setStartup(s, map[type]!);
      const status = (str(c.a, "status") ?? "").toLowerCase();
      if (status === "running" || status === "stopped") controlService(c.h, s, status === "running" ? "start" : "stop");
      return quick("", 300);
    },
  },
  "get-process": {
    valued: ["name", "id"],
    run: (c) => {
      const tb = processTable(c.h, has(c.a, "includeusername"));
      const id = str(c.a, "id");
      const names = [...(str(c.a, "name") ? [str(c.a, "name")!] : []), ...c.a.pos].flatMap((p) => p.split(","));
      const rows = tb.rows.filter((r) => (!id || r.Id === Number(id)) && (!names.length || names.some((n) => wild(n.replace(/\.exe$/i, "")).test(String(r.ProcessName)))));
      if (!rows.length) {
        const what = id ? `with identifier ${id}` : `with name "${names[0]}"`;
        return psError(c, `Cannot find a process ${what}. Verify the process name and call the cmdlet again.`, `ObjectNotFound: (${id ?? names[0]}:String) [Get-Process], ProcessCommandException`, "NoProcessFoundForGivenName,Microsoft.PowerShell.Commands.GetProcessCommand");
      }
      return { ...tb, rows };
    },
  },
  "stop-process": {
    valued: ["id", "name"],
    run: (c) => {
      const id = str(c.a, "id") ?? (c.a.pos[0] && /^\d+$/.test(c.a.pos[0]) ? c.a.pos[0] : null);
      const name = str(c.a, "name") ?? (!id ? c.a.pos[0] : null);
      const targets = c.h.procs.filter((p) => (id ? p.pid === Number(id) : name ? wild(name.replace(/\.exe$/i, "")).test(p.name.replace(/\.exe$/i, "")) : false));
      if (!targets.length) return psError(c, `Cannot find a process with ${id ? `the process identifier ${id}` : `the name "${name}"`}. Verify the process ${id ? "identifier" : "name"} and call the cmdlet again.`, `ObjectNotFound: (${id ?? name}:Int32) [Stop-Process], ProcessCommandException`, "NoProcessFoundForGivenId,Microsoft.PowerShell.Commands.StopProcessCommand");
      const out: string[] = [];
      for (const p of targets) {
        const res = killProcess(c.h, p.pid);
        if (res.status !== "ok") out.push(psError(c, `Cannot stop process "${p.name.replace(/\.exe$/i, "")} (${p.pid})" because of the following error: Access is denied`, `CloseError: (System.Diagnostics.Process (${p.name.replace(/\.exe$/i, "")}):Process) [Stop-Process], ProcessCommandException`, "CouldNotStopProcess,Microsoft.PowerShell.Commands.StopProcessCommand"));
      }
      return quick(out.join(""), 200);
    },
  },
  tasklist: {
    run: (c) => {
      const procs = readProcesses(c.h).sort((a, b) => a.pid - b.pid);
      const lines = ["", "Image Name                     PID Session Name        Session#    Mem Usage", "========================= ======== ================ =========== ============",
        ...procs.map((p) => {
          const session = p.user && !p.user.startsWith("NT AUTHORITY") ? 1 : 0;
          return `${p.name.slice(0, 25).padEnd(25)} ${String(p.pid).padStart(8)} ${(session ? "Console" : "Services").padEnd(16)} ${String(session).padStart(11)} ${`${Math.round(p.mem_bytes / 1024).toLocaleString("en-US")} K`.padStart(12)}`;
        })];
      return quick(lines.join("\n") + "\n", 300);
    },
  },
  taskkill: {
    run: (c) => {
      const pid = /\/pid\s+(\d+)/i.exec(c.a.raw)?.[1];
      const im = /\/im\s+("?)([^"\s]+)\1/i.exec(c.a.raw)?.[2];
      const targets = c.h.procs.filter((p) => (pid ? p.pid === Number(pid) : im ? wild(im).test(p.name) : false));
      if (!targets.length) return quick(`ERROR: The process ${pid ? `"${pid}"` : `"${im ?? ""}"`} not found.\n`);
      return quick(targets.map((p) => {
        const res = killProcess(c.h, p.pid);
        return res.status === "ok" ? `SUCCESS: The process "${p.name}" with PID ${p.pid} has been terminated.` : `ERROR: The process "${p.name}" with PID ${p.pid} could not be terminated.\nReason: Access is denied.`;
      }).join("\n") + "\n", 300);
    },
  },
  sc: {
    run: (c) => {
      const [verb, name] = c.a.pos.map((p) => p.toLowerCase());
      if (!verb || !name) return quick("DESCRIPTION:\n        SC is a command line program used for communicating with the\n        Service Control Manager and services.\nUSAGE:\n        sc <server> [command] [service name] <option1> <option2>...\n");
      const s = findService(c.h, name);
      if (!s) return quick(`[SC] OpenService FAILED 1060:\n\nThe specified service does not exist as an installed service.\n\n`);
      const state = () => s.status === "running" ? "4  RUNNING\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_SHUTDOWN)" : "1  STOPPED";
      const block = () => `\nSERVICE_NAME: ${s.name}\n        TYPE               : 10  WIN32_OWN_PROCESS\n        STATE              : ${state()}\n        WIN32_EXIT_CODE    : 0  (0x0)\n        SERVICE_EXIT_CODE  : 0  (0x0)\n        CHECKPOINT         : 0x0\n        WAIT_HINT          : 0x0\n${s.pid ? `        PID                : ${s.pid}\n        FLAGS              :\n` : ""}`;
      if (verb === "query" || verb === "queryex") return quick(block());
      if (verb === "stop" || verb === "start") {
        return [{ wait: 400, text: () => {
          const res = controlService(c.h, s, verb);
          return res.status === "ok" ? block().replace(/STATE {14}: \d+ {2}\w+/, verb === "stop" ? "STATE              : 3  STOP_PENDING" : "STATE              : 2  START_PENDING") : `[SC] ControlService FAILED 1052:\n\n${res.error}\n\n`;
        } }];
      }
      if (verb === "qc") return quick(`[SC] QueryServiceConfig SUCCESS\n\nSERVICE_NAME: ${s.name}\n        TYPE               : 10  WIN32_OWN_PROCESS\n        START_TYPE         : ${s.start_type === "auto" ? "2   AUTO_START" : s.start_type === "manual" ? "3   DEMAND_START" : "4   DISABLED"}\n        BINARY_PATH_NAME   : ${s.args}\n        DISPLAY_NAME       : ${s.display_name}\n        SERVICE_START_NAME : ${s.account}\n`);
      return quick(gray(`[demo] sc ${verb} is not part of the demo. Try sc query, sc qc, sc stop, or sc start.`) + "\n");
    },
  },
  net: {
    run: (c) => {
      const [verb, ...rest] = c.a.pos;
      const v = (verb ?? "").toLowerCase();
      if (v === "start" || v === "stop") {
        if (!rest.length) return quick(`These Windows services are started:\n\n${c.h.services.filter((s) => s.status === "running").map((s) => `   ${s.display_name}`).sort().join("\n")}\n\nThe command completed successfully.\n\n`);
        const s = findService(c.h, rest.join(" "));
        if (!s) return quick("The service name is invalid.\n\nMore help is available by typing NET HELPMSG 2185.\n\n");
        if (v === "start" && s.status === "running") return quick("The requested service has already been started.\n\nMore help is available by typing NET HELPMSG 2182.\n\n");
        if (v === "stop" && s.status !== "running") return quick(`The ${s.display_name} service is not started.\n\nMore help is available by typing NET HELPMSG 3521.\n\n`);
        return [
          { wait: 100, text: `The ${s.display_name} service is ${v === "start" ? "starting" : "stopping"}.` },
          { wait: 500, text: "." },
          { wait: 500, text: () => {
            const res = controlService(c.h, s, v);
            return res.status === "ok" ? `\nThe ${s.display_name} service was ${v === "start" ? "started" : "stopped"} successfully.\n\n` : `\nThe ${s.display_name} service could not be ${v === "start" ? "started" : "stopped"}.\n\n${res.error}\n\n`;
          } },
        ];
      }
      if (v === "user") return quick(`\nUser accounts for \\\\${c.h.d.hostname}\n\n-------------------------------------------------------------------------------\nAdministrator            DefaultAccount           Guest\nWDAGUtilityAccount\nThe command completed successfully.\n\n`);
      if (v === "localgroup") return quick(`Alias name     administrators\nComment        Administrators have complete and unrestricted access to the computer/domain\n\nMembers\n\n-------------------------------------------------------------------------------\nAdministrator\n${c.h.code}\\Domain Admins\n${c.h.code}\\Brightline IT Admins\nThe command completed successfully.\n\n`);
      return quick(gray("[demo] Try net start, net stop <service>, net user, or net localgroup administrators.") + "\n");
    },
  },
  ipconfig: { run: ipconfig },
  ping: { run: (c) => pingSteps(c, c.a.pos.find((p) => !/^-|^\/|^\d+$/.test(p)) ?? c.a.pos[c.a.pos.length - 1], Number(/-n\s+(\d+)/.exec(c.a.raw)?.[1] ?? 4)) },
  "test-connection": {
    valued: ["computername", "count"],
    run: (c) => {
      const target = str(c.a, "computername") ?? c.a.pos[0];
      const r = target ? resolve(c.h, target) : null;
      if (!target || !r) return psError(c, `Testing connection to computer '${target ?? ""}' failed: No such host is known`, `ResourceUnavailable: (${target ?? ""}:String) [Test-Connection], PingException`, "TestConnectionException,Microsoft.PowerShell.Commands.TestConnectionCommand");
      if (!r.up) return [{ wait: 4000, text: psError(c, `Testing connection to computer '${target}' failed: Error due to lack of resources`, `ResourceUnavailable: (${target}:String) [Test-Connection], PingException`, "TestConnectionException,Microsoft.PowerShell.Commands.TestConnectionCommand") }];
      const n = Number(str(c.a, "count") ?? 4);
      const head = "\nSource        Destination     IPV4Address      IPV6Address                              Bytes    Time(ms)\n------        -----------     -----------      -----------                              -----    --------\n";
      const rows = Array.from({ length: n }, () => `${c.h.d.hostname.padEnd(13)} ${target.slice(0, 15).padEnd(15)} ${r.ip.padEnd(16)} ${"".padEnd(40)} ${"32".padEnd(8)} ${r.ms + Math.floor(c.h.rand() * 3)}`);
      return [{ wait: 200, text: head }, ...rows.map((text, i) => ({ wait: i ? 1000 : 50, text: text + "\n" })), { wait: 10, text: "\n\n" }];
    },
  },
  "test-netconnection": {
    valued: ["computername", "port"],
    run: (c) => {
      const target = str(c.a, "computername") ?? c.a.pos[0] ?? "internetbeacon.msedge.net";
      const port = str(c.a, "port");
      const r = resolve(c.h, target);
      if (!r) return [{ wait: 1500, text: yellow(`WARNING: Name resolution of ${target} failed`) + `\n\nComputerName   : ${target}\nRemoteAddress  :\nInterfaceAlias :\nSourceAddress  :\nPingSucceeded  : False\n\n\n` }];
      const ok = r.up && (!port || ["53", "88", "135", "389", "443", "445", "3389", "5985", "80"].includes(port));
      const iface = c.h.d.hostname.includes("-LT-") ? "Wi-Fi" : "Ethernet";
      const body = port
        ? `ComputerName     : ${target}\nRemoteAddress    : ${r.ip}\nRemotePort       : ${port}\nInterfaceAlias   : ${iface}\nSourceAddress    : ${c.h.lan}\nTcpTestSucceeded : ${ok ? "True" : "False"}`
        : `ComputerName           : ${target}\nRemoteAddress          : ${r.ip}\nInterfaceAlias         : ${iface}\nSourceAddress          : ${c.h.lan}\nPingSucceeded          : ${r.up ? "True" : "False"}\nPingReplyDetails (RTT) : ${r.ms} ms`;
      return [{ wait: ok ? 900 : 4200, text: `${ok ? "" : yellow(`WARNING: ${port ? `TCP connect to (${r.ip} : ${port}) failed` : `Ping to ${r.ip} failed with status: TimedOut`}`) + "\n"}\n${body}\n\n\n` }];
    },
  },
  nslookup: {
    run: (c) => {
      const name = c.a.pos[0];
      const dc = c.h.d.hostname.endsWith("DC01") ? { n: "localhost", ip: "127.0.0.1" } : { n: `${c.h.code}-DC01.${c.h.d.domain}`, ip: c.h.dc };
      const head = `Server:  ${dc.n}\nAddress:  ${dc.ip}\n\n`;
      if (!name) return quick(`Default ${head}> ` + gray("[demo] Interactive nslookup is not part of the demo; give a name, like nslookup " + c.h.code + "-FS01") + "\n");
      const r = resolve(c.h, name);
      if (!r || r.fqdn === r.ip && !/^\d/.test(name)) return quick(`${head}*** ${dc.n} can't find ${name}: Non-existent domain\n`, 300);
      return quick(`${head}${r.ms ? "Non-authoritative answer:\n" : ""}Name:    ${r.fqdn}\nAddress:  ${r.ip}\n\n`, 300);
    },
  },
  "resolve-dnsname": {
    run: (c) => {
      const name = c.a.pos[0] ?? "";
      const r = resolve(c.h, name);
      if (!r) return psError(c, `${name} : DNS name does not exist`, `ResourceUnavailable: (${name}:String) [Resolve-DnsName], Win32Exception`, "DNS_ERROR_RCODE_NAME_ERROR,Microsoft.DnsClient.Commands.ResolveDnsName");
      return { rows: [{ Name: r.fqdn, Type: "A", TTL: r.ms ? 300 : 1200, Section: "Answer", IPAddress: r.ip }], cols: ["Name", "Type", "TTL", "Section", "IPAddress"] };
    },
  },
  tracert: {
    run: (c) => {
      const target = c.a.pos[c.a.pos.length - 1];
      const r = target ? resolve(c.h, target) : null;
      if (!target || !r) return quick(`Unable to resolve target system name ${target ?? ""}.\n`, 600);
      const local = r.ms === 0;
      const hops = local ? [r.ip] : [c.h.gateway, c.h.d.public_ip.replace(/\.\d+$/, ".1"), "203.0.113.65", "198.51.100.33", r.ip];
      const steps: Step[] = [{ wait: 200, text: `\nTracing route to ${r.fqdn === r.ip ? r.ip : `${r.fqdn} [${r.ip}]`}\nover a maximum of 30 hops:\n\n` }];
      hops.forEach((ip, i) => {
        const base = i === 0 ? 0 : Math.round(r.ms * ((i + 1) / hops.length));
        const t = () => (base ? `${base + Math.floor(c.h.rand() * 3)} ms` : "<1 ms").padStart(5);
        steps.push({ wait: 700, text: `${String(i + 1).padStart(3)}  ${t()}  ${t()}  ${t()}  ${ip}\n` });
      });
      steps.push({ wait: 50, text: "\nTrace complete.\n" });
      return steps;
    },
  },
  netstat: {
    run: (c) => {
      const pidOf = (name: string) => c.h.services.find((s) => s.name === name)?.pid ?? 0;
      const agent = pidOf("ITKJEndpointAgent");
      const lines = [
        "", "Active Connections", "", "  Proto  Local Address          Foreign Address        State           PID",
        `  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       ${pidOf("RpcSs")}`,
        "  TCP    0.0.0.0:445            0.0.0.0:0              LISTENING       4",
        ...(c.h.d.role === "server" ? [`  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       ${pidOf("TermService")}`, `  TCP    0.0.0.0:5985           0.0.0.0:0              LISTENING       4`] : []),
        `  TCP    ${`${c.h.lan}:${49700 + (c.h.d.id % 90)}`.padEnd(22)} 192.0.2.250:443        ESTABLISHED     ${agent}`,
        `  TCP    ${`${c.h.lan}:${49800 + (c.h.d.id % 90)}`.padEnd(22)} ${`${c.h.dc}:389`.padEnd(22)} ESTABLISHED     788`,
        `  TCP    ${`${c.h.lan}:${49900 + (c.h.d.id % 90)}`.padEnd(22)} ${`${c.h.dc}:445`.padEnd(22)} ESTABLISHED     4`,
      ];
      return [{ wait: 900, text: lines.join("\n") + "\n" }];
    },
  },
  gpupdate: {
    run: () => [
      { wait: 100, text: "Updating policy...\n" },
      { wait: 2600, text: "\nComputer Policy update has completed successfully.\n" },
      { wait: 900, text: "User Policy update has completed successfully.\n\n" },
    ],
  },
  sfc: {
    run: (c) => {
      if (!/\/scannow/i.test(c.a.raw)) return quick("\nMicrosoft (R) Windows (R) Resource Checker Version 6.0\nCopyright (C) Microsoft Corporation. All rights reserved.\n\nScans the integrity of all protected system files and replaces incorrect versions with\ncorrect Microsoft versions.\n\nSFC [/SCANNOW] [/VERIFYONLY]\n");
      const steps: Step[] = [{ wait: 200, text: "\nBeginning system scan.  This process will take some time.\n\n" }, { wait: 900, text: "Beginning verification phase of system scan.\n" }];
      for (let p = 0; p <= 100; p += 4) steps.push({ wait: 180, text: `\rVerification ${p}% complete.` });
      steps.push({ wait: 400, text: "\n\nWindows Resource Protection did not find any integrity violations.\n" });
      return steps;
    },
  },
  dism: {
    run: (c) => {
      if (!/\/online/i.test(c.a.raw) || !/\/(restorehealth|scanhealth|checkhealth)/i.test(c.a.raw)) {
        return quick(`\nDeployment Image Servicing and Management tool\nVersion: 10.0.${c.h.d.os_build.split(".")[0]}.1\n\n` + gray("[demo] Try DISM /Online /Cleanup-Image /RestoreHealth") + "\n");
      }
      const op = /restorehealth/i.test(c.a.raw) ? "restore" : "scan";
      const steps: Step[] = [{ wait: 300, text: `\nDeployment Image Servicing and Management tool\nVersion: 10.0.${c.h.d.os_build.split(".")[0]}.1\n\nImage Version: 10.0.${c.h.d.os_build}\n\n` }];
      for (let p = 0; p <= 100; p += 5) {
        const pct = `${p.toFixed(1)}%`;
        const fill = Math.round(p / 100 * 58);
        const bar = ("=".repeat(fill) + " ".repeat(58 - fill));
        const mid = Math.floor((58 - pct.length) / 2);
        steps.push({ wait: p < 20 ? 400 : 220, text: `\r[${bar.slice(0, mid)}${pct}${bar.slice(mid + pct.length)}]` });
      }
      steps.push({ wait: 300, text: `\n${op === "restore" ? "The restore operation completed successfully." : "No component store corruption detected."}\nThe operation completed successfully.\n` });
      return steps;
    },
  },
  quser: {
    run: (c) => {
      if (!c.h.user) return quick("No User exists for *\n");
      const logon = new Date(Date.now() - 3.2 * 3600_000);
      return quick(` USERNAME              SESSIONNAME        ID  STATE   IDLE TIME  LOGON TIME\n ${c.h.user.padEnd(21)} console             1  Active         12  ${logon.toLocaleDateString("en-US")} ${logon.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" })}\n`, 200);
    },
  },
  systeminfo: { run: systeminfo },
  "get-computerinfo": {
    run: (c) => {
      const d = c.h.d;
      return [{ wait: 1800, text: renderList({
        rows: [{
          WindowsProductName: d.os_name, WindowsVersion: "2009", OsDisplayVersion: d.os_version, OsBuildNumber: d.os_build.split(".")[0],
          CsName: d.hostname, CsDomain: d.domain, CsManufacturer: d.manufacturer, CsModel: d.model, CsProcessors: `{${d.cpu_model}}`, CsNumberOfLogicalProcessors: d.cpu_cores,
          CsTotalPhysicalMemory: d.ram_bytes, OsLastBootUpTime: usStamp(new Date(d.last_boot_at)), OsUptime: `${Math.floor((Date.now() - Date.parse(d.last_boot_at)) / 86400_000)}.${new Date(Date.now() - Date.parse(d.last_boot_at)).toISOString().slice(11, 19)}`,
          BiosSerialNumber: d.serial, TimeZone: "(UTC-07:00) Mountain Time (US & Canada)".replace("Mountain", c.h.code === "HVD" ? "Pacific" : c.h.code === "BWL" ? "Eastern" : "Mountain").replace("-07:00", c.h.code === "HVD" ? "-08:00" : c.h.code === "BWL" ? "-05:00" : "-07:00"),
        }],
        cols: ["WindowsProductName", "WindowsVersion", "OsDisplayVersion", "OsBuildNumber", "CsName", "CsDomain", "CsManufacturer", "CsModel", "CsProcessors", "CsNumberOfLogicalProcessors", "CsTotalPhysicalMemory", "OsLastBootUpTime", "OsUptime", "BiosSerialNumber", "TimeZone"],
      }) }];
    },
  },
  "get-ciminstance": {
    valued: ["classname"],
    run: (c) => {
      const cls = (str(c.a, "classname") ?? c.a.pos[0] ?? "").toLowerCase();
      const d = c.h.d;
      if (cls === "win32_operatingsystem") return { rows: [{ SystemDirectory: "C:\\WINDOWS\\system32", Organization: d.client_name, BuildNumber: d.os_build.split(".")[0], RegisteredUser: d.client_name, SerialNumber: "00330-80000-00000-AA" + String(100 + d.id), Version: `10.0.${d.os_build.split(".")[0]}`, Caption: `Microsoft ${d.os_name}`, LastBootUpTime: usStamp(new Date(d.last_boot_at)) }], cols: ["SystemDirectory", "Organization", "BuildNumber", "RegisteredUser", "SerialNumber", "Version"] };
      if (cls === "win32_logicaldisk") return { rows: (d.metrics?.volumes ?? []).map((v) => ({ DeviceID: v.name, DriveType: 3, ProviderName: "", VolumeName: v.label, Size: v.total, FreeSpace: v.free })), cols: ["DeviceID", "DriveType", "ProviderName", "VolumeName", "Size", "FreeSpace"], right: ["DriveType", "Size", "FreeSpace"] };
      if (cls === "win32_computersystem") return { rows: [{ Name: d.hostname, PrimaryOwnerName: d.client_name, Domain: d.domain, TotalPhysicalMemory: d.ram_bytes, Model: d.model, Manufacturer: d.manufacturer }], cols: ["Name", "PrimaryOwnerName", "Domain", "TotalPhysicalMemory", "Model", "Manufacturer"] };
      if (cls === "win32_bios") return { rows: [{ SMBIOSBIOSVersion: d.is_virtual ? "Hyper-V UEFI Release v4.1" : "1.24.0", Manufacturer: d.is_virtual ? "Microsoft Corporation" : d.manufacturer, Name: "BIOS", SerialNumber: d.serial, Version: "DELL   - 1072009" }], cols: ["SMBIOSBIOSVersion", "Manufacturer", "Name", "SerialNumber", "Version"], list: true };
      return quick(gray("[demo] Try Win32_OperatingSystem, Win32_ComputerSystem, Win32_LogicalDisk, or Win32_BIOS.") + "\n");
    },
  },
  "get-hotfix": {
    run: (c) => ({
      rows: hotfixes(c.h).map((f) => ({ Source: c.h.d.hostname, Description: f.desc, HotFixID: f.id, InstalledBy: "NT AUTHORITY\\SYSTEM", InstalledOn: `${usDate(new Date(Date.now() - f.days * 86400_000))} 12:00:00 AM` })),
      cols: ["Source", "Description", "HotFixID", "InstalledBy", "InstalledOn"],
    }),
  },
  "get-volume": {
    run: (c) => ({
      rows: (c.h.d.metrics?.volumes ?? []).map((v) => ({ DriveLetter: v.name.replace(":", ""), FriendlyName: v.label, FileSystemType: v.fs, DriveType: "Fixed", HealthStatus: "Healthy", OperationalStatus: "OK", SizeRemaining: v.free, Size: v.total })),
      cols: ["DriveLetter", "FriendlyName", "FileSystemType", "DriveType", "HealthStatus", "OperationalStatus", "SizeRemaining", "Size"],
      right: ["SizeRemaining", "Size"], fmt: { SizeRemaining: (v) => `${(Number(v) / 1024 ** 3).toFixed(2)} GB`, Size: (v) => `${(Number(v) / 1024 ** 3).toFixed(2)} GB` },
    }),
  },
  "get-psdrive": {
    run: (c) => ({
      rows: (c.h.d.metrics?.volumes ?? []).map((v) => ({ Name: v.name.replace(":", ""), Used: v.total - v.free, Free: v.free, Provider: "FileSystem", Root: `${v.name}\\` })),
      cols: ["Name", "Used", "Free", "Provider", "Root"], labels: { Used: "Used (GB)", Free: "Free (GB)" }, right: ["Used", "Free"],
      fmt: { Used: (v) => (Number(v) / 1024 ** 3).toFixed(2), Free: (v) => (Number(v) / 1024 ** 3).toFixed(2) },
    }),
  },
  "get-localuser": { run: () => ({ rows: [["Administrator", false, "Built-in account for administering the computer/domain"], ["DefaultAccount", false, "A user account managed by the system."], ["Guest", false, "Built-in account for guest access to the computer/domain"], ["WDAGUtilityAccount", false, "A user account managed and used by the system for Windows Defender Application Guard scenarios."]].map(([Name, Enabled, Description]) => ({ Name, Enabled, Description })), cols: ["Name", "Enabled", "Description"] }) },
  "get-printer": {
    run: (c) => {
      if (spoolerOf(c.h).status !== "running") return psError(c, "The spooler service is not reachable.  Ensure the spooler service is running.", "NotSpecified: (MSFT_Printer:ROOT/StandardCimv2/MSFT_Printer) [Get-Printer], CimException", "HRESULT 0x800706ba,Get-Printer");
      return {
        rows: readPrinters(c.h).printers.map((p) => ({ Name: p.name, ComputerName: "", Type: "Local", DriverName: p.driver, PortName: p.port, Shared: p.shared, Published: false, PrinterStatus: cap(p.status[0] ?? "normal"), JobCount: p.jobs, Location: p.location })),
        cols: ["Name", "ComputerName", "Type", "DriverName", "PortName", "Shared", "Published"],
      };
    },
  },
  "get-printjob": {
    valued: ["printername", "id"],
    run: (c) => {
      const p = needPrinter(c);
      if (typeof p !== "string" || p.includes("CategoryInfo")) return p;
      return printJobsTable(c.h, p);
    },
  },
  "remove-printjob": { valued: ["printername", "id"], run: (c) => jobCmd(c, "cancel") },
  "suspend-printjob": { valued: ["printername", "id"], run: (c) => jobCmd(c, "pause") },
  "resume-printjob": { valued: ["printername", "id"], run: (c) => jobCmd(c, "resume") },
  "restart-printjob": { valued: ["printername", "id"], run: (c) => jobCmd(c, "restart") },
  "get-winevent": {
    valued: ["logname", "maxevents", "filterhashtable"],
    run: (c) => {
      const fh = str(c.a, "filterhashtable") ?? (/@\{[^}]*\}/.exec(c.a.raw)?.[0] ?? null);
      let log = str(c.a, "logname") ?? c.a.pos[0] ?? null;
      let level: number | undefined;
      if (fh) {
        log = /logname\s*=\s*['"]([^'"]+)['"]/i.exec(fh)?.[1] ?? log;
        const lv = /level\s*=\s*(\d)/i.exec(fh)?.[1];
        if (lv) level = Number(lv);
      }
      if (!log) return psError(c, "There is not an event log on the localhost computer that matches \"*\".", "ObjectNotFound: (*:String) [Get-WinEvent], Exception", "NoMatchingLogsFound,Microsoft.PowerShell.Commands.GetWinEventCommand");
      const n = Number(str(c.a, "maxevents") ?? (/-maxevents\s+(\d+)/i.exec(c.a.raw)?.[1]) ?? 20);
      const tb = eventRows(c.h, log, n, level);
      if (!tb.rows.length) return psError(c, "No events were found that match the specified selection criteria.", "ObjectNotFound: (:) [Get-WinEvent], Exception", "NoMatchingEventsFound,Microsoft.PowerShell.Commands.GetWinEventCommand");
      return tb;
    },
  },
  "get-eventlog": {
    valued: ["logname", "newest", "entrytype", "source"],
    run: (c) => {
      const log = str(c.a, "logname") ?? c.a.pos[0];
      if (!log) return psError(c, "Cannot process command because of one or more missing mandatory parameters: LogName.", "InvalidArgument: (:) [], ParameterBindingException", "MissingMandatoryParameter");
      const n = Number(str(c.a, "newest") ?? 20);
      const type = (str(c.a, "entrytype") ?? "").toLowerCase();
      const lvl = type === "error" ? 2 : type === "warning" ? 3 : type === "information" ? 4 : undefined;
      const rows = eventsOf(c.h, log).filter((e) => lvl == null || e.level === lvl || (lvl === 2 && e.level === 1)).slice(0, n).map((e) => ({
        Index: e.record_id, Time: new Date(e.time!).toLocaleString("en-US", { month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit", hour12: false }).replace(",", ""),
        EntryType: e.keywords === "Audit Success" ? "SuccessAudit" : e.keywords === "Audit Failure" ? "FailureAudit" : e.level <= 2 ? "Error" : e.level === 3 ? "Warning" : "Information",
        Source: e.provider, InstanceID: e.event_id, Message: e.message,
      }));
      return { rows, cols: ["Index", "Time", "EntryType", "Source", "InstanceID", "Message"], right: ["Index", "InstanceID"] };
    },
  },
  "restart-computer": { run: (c) => quick(gray(`[demo] Restart-Computer is not run in the demo. On a real device it restarts ${c.h.d.hostname}${c.h.user ? ` and signs ${c.h.user} out` : ""}.`) + "\n") },
  shutdown: { run: (c) => quick(gray(`[demo] shutdown is not run in the demo. On a real device it would restart or shut down ${c.h.d.hostname}${c.h.user ? ` while ${c.h.user} is working` : ""}.`) + "\n") },
  ver: { run: (c) => quick(`\nMicrosoft Windows [Version 10.0.${c.h.d.os_build}]\n`, 30) },
  set: {
    run: (c) => {
      const env = envVars(c.t);
      const want = c.a.pos[0]?.toLowerCase();
      return quick(Object.entries(env).filter(([k]) => !want || k.toLowerCase().startsWith(want)).map(([k, v]) => `${k}=${v}`).join("\n") + "\n", 30);
    },
  },
};

// Aliases, as Windows PowerShell 5.1 and Command Prompt have them.
const aliases: Record<string, string> = {
  gsv: "get-service", sasv: "start-service", spsv: "stop-service", ps: "get-process", gps: "get-process", kill: "stop-process", spps: "stop-process",
  dir: "get-childitem", ls: "get-childitem", gci: "get-childitem", cd: "set-location", chdir: "set-location", sl: "set-location", gl: "get-location",
  type: "get-content", cat: "get-content", gc: "get-content", del: "remove-item", erase: "remove-item", rm: "remove-item", ri: "remove-item", rd: "remove-item", rmdir: "remove-item",
  echo: "write-output", write: "write-output", "write-host": "write-output", h: "history", ghy: "get-history", man: "get-help", "sc.exe": "sc", "ping.exe": "ping",
  "ipconfig.exe": "ipconfig", "net.exe": "net", "whoami.exe": "whoami", "gpupdate.exe": "gpupdate", "tasklist.exe": "tasklist", "taskkill.exe": "taskkill",
  "query": "quser", "quser.exe": "quser", "dism.exe": "dism", "sfc.exe": "sfc", "nslookup.exe": "nslookup", "tracert.exe": "tracert", "netstat.exe": "netstat",
  gcim: "get-ciminstance", "get-wmiobject": "get-ciminstance", gwmi: "get-ciminstance", "systeminfo.exe": "systeminfo", "hostname.exe": "hostname",
  tnc: "test-netconnection", "cmd.exe": "cmd", "powershell.exe": "powershell",
};

/** What exists in Command Prompt: its own commands and the programs on the path, not the cmdlets. */
const CMD_ONLY = new Set(["help", "cls", "exit", "cmd", "powershell", "whoami", "hostname", "ipconfig", "ping", "nslookup", "tracert", "netstat", "gpupdate", "sfc", "dism",
  "quser", "systeminfo", "tasklist", "taskkill", "sc", "net", "ver", "set", "dir", "cd", "chdir", "type", "del", "erase", "rd", "rmdir", "echo", "query", "shutdown"]);
const cmdMap: Record<string, string> = { dir: "get-childitem", cd: "set-location", chdir: "set-location", type: "get-content", del: "remove-item", erase: "remove-item", rd: "remove-item", rmdir: "remove-item", echo: "write-output", query: "quser" };

const PS_NAMES = [
  "Clear-Host", "Get-ChildItem", "Get-CimInstance", "Get-ComputerInfo", "Get-Content", "Get-Date", "Get-EventLog", "Get-Help", "Get-History", "Get-HotFix", "Get-LocalUser",
  "Get-Location", "Get-Printer", "Get-PrintJob", "Get-Process", "Get-PSDrive", "Get-Service", "Get-Volume", "Get-WinEvent", "Remove-Item", "Remove-PrintJob",
  "Resolve-DnsName", "Restart-Computer", "Restart-PrintJob", "Restart-Service", "Resume-PrintJob", "Set-Location", "Set-Service", "Start-Service", "Stop-Process",
  "Stop-Service", "Suspend-PrintJob", "Test-Connection", "Test-NetConnection", "Write-Output", "ipconfig", "gpupdate", "nslookup", "netstat", "systeminfo", "tasklist",
  "taskkill", "tracert", "whoami", "hostname",
];
const CMD_NAMES = [...CMD_ONLY].sort();

function runOne(t: Term, raw: string): Step[] | Exit {
  const line = raw.trim();
  if (!line) return [];
  const ps = mode(t) === "powershell";
  // Variables typed on their own, as PowerShell prints them.
  if (ps && /^\$env:\w+$/i.test(line)) return quick(`${expand(t, line)}\n`, 20);
  if (ps && /^\$psversiontable(\.psversion)?$/i.test(line)) {
    return quick(/psversion$/i.test(line)
      ? `\nMajor  Minor  Build  Revision\n-----  -----  -----  --------\n5      1      ${t.h.d.os_build.split(".")[0]}  ${t.h.d.os_build.split(".")[1]}\n\n\n`
      : `\nName                           Value\n----                           -----\nPSVersion                      5.1.${t.h.d.os_build}\nPSEdition                      Desktop\nBuildVersion                   10.0.${t.h.d.os_build}\nCLRVersion                     4.0.30319.42000\nWSManStackVersion              3.0\nPSRemotingProtocolVersion      2.3\nSerializationVersion           1.1.0.1\n\n\n`, 30);
  }
  if (/^[a-z]:$/i.test(line)) return line.toLowerCase() === "c:" ? [] : quick(ps ? red(`Set-Location : Cannot find drive. A drive with the name '${line[0]}' does not exist.`) + "\n" : "The system cannot find the drive specified.\n");
  const stages = ps ? splitOutside(line, "|") : [line];
  const first = stages[0]!;
  const toks = tokenize(first);
  const typed = toks[0]!;
  let name = typed.toLowerCase();
  if (!ps) {
    if (!CMD_ONLY.has(name) && !CMD_ONLY.has(name.replace(/\.exe$/, ""))) return quick(notRecognized(t, typed, line), 60);
    name = cmdMap[name] ?? name;
  }
  name = aliases[name] ?? name;
  const cmd = commands[name];
  if (!cmd) return quick(notRecognized(t, typed, line), 60);
  const rawArgs = first.slice(typed.length).trim();
  const a = parseArgs(toks.slice(1), cmd.valued ?? [], rawArgs);
  const display = PS_NAMES.find((n) => n.toLowerCase() === name) ?? typed;
  let out: Result = cmd.run({ t, h: t.h, a, name: display, ps });
  if (typeof out === "object" && !Array.isArray(out) && "exit" in out) return out;
  for (const stage of stages.slice(1)) {
    if (typeof out === "object" && !Array.isArray(out) && "rows" in out) out = pipe(out, stage);
  }
  if (typeof out === "string") return quick(out);
  if (Array.isArray(out)) return out;
  return quick(renderTable(out as Table, t.cols), 150);
}
