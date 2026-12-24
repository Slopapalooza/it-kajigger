// The Firefox section of a configuration (agent protocol 16.36), without React, so `node --test` can run its tests
// (firefoxPolicies.test.mjs). Plain syntax only: Node strips the types when it loads this file.
//
// A stored part is a list of policies by the names of Mozilla's policy list (Homepage\URL). The form offers the common
// ones by what they do (FIREFOX); each reads its own policies back, and whatever it does not recognize stays in "Other
// policies", so nothing stored is ever dropped or changed silently.

export type FirefoxValue = string | number | boolean | string[] | Record<string, unknown> | Record<string, unknown>[];
export type FirefoxPolicy = { name: string; value: FirefoxValue };

export type FirefoxKind = "text" | "list" | "bool" | "choice" | "fixed";
export type FirefoxSetting = {
  key: string; label: string; help: string; kind: FirefoxKind; group: string;
  choices?: { value: string; label: string }[];
  /** For "bool": the answer it starts with when it is switched on (No when left out). */
  startYes?: boolean;
  /** For "fixed": what switching it on does; there is nothing more to choose. */
  fixed?: string;
  placeholder?: string;
  emptyText?: string;
  /** Users may be allowed to change it. */
  changeable?: boolean;
  /** Entries are extension IDs. */
  extensions?: "install" | "block" | "allow";
};

export const FIREFOX: FirefoxSetting[] = [
  {
    key: "homepage", label: "Homepage", group: "Start pages", kind: "text", placeholder: "https://intranet.example", changeable: true,
    help: "The page the Home button opens.",
  },
  {
    key: "start_page", label: "When Firefox starts", group: "Start pages", kind: "choice", help: "What users see first when they open Firefox.",
    choices: [
      { value: "homepage", label: "Open the homepage" }, { value: "homepage-locked", label: "Open the homepage; users cannot change this" },
      { value: "previous-session", label: "Open the windows and tabs from last time" }, { value: "none", label: "Open a blank page" },
    ],
  },
  {
    key: "new_tab", label: "New tabs", group: "Start pages", kind: "choice", help: "What a new tab shows.",
    choices: [{ value: "false", label: "A blank page" }, { value: "true", label: "Firefox Home" }],
  },
  {
    key: "install_extensions", label: "Install these extensions", group: "Extensions", kind: "list", placeholder: "uBlock0@raymondhill.net", extensions: "install",
    help: "Extension IDs from addons.mozilla.org; users cannot remove or turn off these extensions. To find an ID, open about:debugging in a Firefox that has the extension. For an extension from elsewhere, add ;<https address of its .xpi file> after the ID.",
  },
  {
    key: "block_extensions", label: "Block these extensions", group: "Extensions", kind: "list", placeholder: "* (all extensions)", extensions: "block",
    help: "Extension IDs users cannot install; Firefox removes them where they are installed. Enter * to block every extension except the ones installed above or allowed below.",
  },
  {
    key: "allow_extensions", label: "Allow these extensions", group: "Extensions", kind: "list", placeholder: "uBlock0@raymondhill.net", extensions: "allow",
    help: "Extension IDs users may install even when * is blocked.",
  },
  {
    key: "save_logins", label: "Offer to save passwords", group: "Privacy and sign-in", kind: "bool",
    help: "No: Firefox does not offer to save passwords. Passwords it already saved stay.",
  },
  {
    key: "accounts_off", label: "Turn off accounts and sync", group: "Privacy and sign-in", kind: "bool", startYes: true,
    help: "Yes: users cannot sign in to a Mozilla account, so bookmarks, passwords, and history are not synced. Needs Firefox 119 or ESR 128.",
  },
  {
    key: "private_windows", label: "Private windows", group: "Privacy and sign-in", kind: "choice", help: "Needs Firefox 130 or ESR 128.3.",
    choices: [{ value: "0", label: "Available" }, { value: "1", label: "Not available" }, { value: "2", label: "Always private" }],
  },
  {
    key: "telemetry_off", label: "Turn off telemetry", group: "Privacy and sign-in", kind: "bool", startYes: true,
    help: "Yes: Firefox sends Mozilla no usage and technical data.",
  },
  {
    key: "dev_tools_off", label: "Turn off developer tools", group: "Security", kind: "bool", startYes: true,
    help: "Yes: users cannot open the developer tools.",
  },
  {
    key: "about_config_off", label: "Block about:config", group: "Security", kind: "bool", startYes: true,
    help: "Yes: users cannot open the page with Firefox's advanced settings.",
  },
  {
    key: "popups", label: "Block pop-ups", group: "Security", kind: "fixed", fixed: "Blocked for every website; users cannot turn pop-ups on.",
    help: "To let some websites open pop-ups, add the policy PopupBlocking\\Allow below with a list of their addresses.",
  },
  {
    key: "notifications", label: "Block website notifications", group: "Security", kind: "fixed",
    fixed: "Blocked for every website, also those a user allowed before; users cannot turn notifications on.",
    help: "The push notifications websites show on the desktop. To let some websites show them, leave this off and add the policies Permissions\\Notifications\\BlockNewRequests and Permissions\\Notifications\\Allow below.",
  },
];
export const FIREFOX_GROUPS = [...new Set(FIREFOX.map((x) => x.group))];

/** Settings that are one policy each: its name, and the value from the draft and back. */
const SIMPLE: Record<string, { name: string; to: (v: any) => FirefoxValue; from: (v: unknown) => unknown }> = {
  start_page: { name: "Homepage\\StartPage", to: String, from: (v) => (["homepage", "homepage-locked", "previous-session", "none"].includes(v as string) ? v : undefined) },
  new_tab: { name: "NewTabPage", to: (v) => v === "true", from: (v) => { const b = asBool(v); return b === undefined ? undefined : String(b); } },
  save_logins: { name: "OfferToSaveLogins", to: Boolean, from: asBool },
  accounts_off: { name: "DisableAccounts", to: Boolean, from: asBool },
  private_windows: { name: "PrivateBrowsingModeAvailability", to: Number, from: (v) => (v === 0 || v === 1 || v === 2 ? String(v) : undefined) },
  telemetry_off: { name: "DisableTelemetry", to: Boolean, from: asBool },
  dev_tools_off: { name: "DisableDeveloperTools", to: Boolean, from: asBool },
  about_config_off: { name: "BlockAboutConfig", to: Boolean, from: asBool },
};
/** The registry holds true and false as 1 and 0, so a part made through the API may say either. */
function asBool(v: unknown): boolean | undefined {
  return v === true || v === 1 ? true : v === false || v === 0 ? false : undefined;
}

const HOME_URL = "Homepage\\URL";
const HOME_LOCKED = "Homepage\\Locked";
const POPUPS_LOCKED = "PopupBlocking\\Locked";
const POPUPS_DEFAULT = "PopupBlocking\\Default";
const NOTIFY_BLOCK = "Permissions\\Notifications\\BlockNewRequests";
const NOTIFY_LOCKED = "Permissions\\Notifications\\Locked";
const EXTENSIONS = "ExtensionSettings";
const PREFERENCES = "Preferences";
/** Blocking new requests leaves websites a user allowed before; turning the feature off covers those too. */
const NOTIFY_PREF = "dom.webnotifications.enabled";
const NOTIFY_PREF_OFF = { Status: "locked", Value: false };

const EXTENSION_ID = /^(\{[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}\}|[a-z0-9._-]*@[a-z0-9._-]+)$/i;
const latestUrl = (id: string) => `https://addons.mozilla.org/firefox/downloads/latest/${encodeURI(id)}/latest.xpi`;
/** An "install" entry in two: the ID, and the address of its file. */
function installEntry(entry: string): { id: string; url: string } {
  const at = entry.indexOf(";");
  return at < 0 ? { id: entry, url: latestUrl(entry) } : { id: entry.slice(0, at).trim(), url: entry.slice(at + 1).trim() };
}
/** What is wrong with an entry of an extension list; null when it is fine. */
export function extensionProblem(kind: "install" | "block" | "allow", entry: string): string | null {
  const { id, url } = kind === "install" ? installEntry(entry) : { id: entry, url: "https://" };
  if (kind === "block" && id === "*") return null;
  if (!EXTENSION_ID.test(id)) return "Enter a Firefox extension ID, such as uBlock0@raymondhill.net or one in braces. IDs from the Chrome or Edge store do not work in Firefox.";
  return url.startsWith("https://") ? null : "The address after the ID must start with https://.";
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);
const sameKeys = (o: Record<string, unknown>, keys: string[]) => Object.keys(o).length === keys.length && keys.every((k) => k in o);

export type FirefoxCurated = { value: any; changeable: boolean };
export type FirefoxOtherType = "text" | "number" | "bool" | "list" | "json";
export type FirefoxOther = { uid: string; name: string; type: FirefoxOtherType; text: string; list: string[]; bool: boolean };
export type FirefoxDraft = { curated: Record<string, FirefoxCurated | undefined>; other: FirefoxOther[] };

export const blankOther = (uid: string): FirefoxOther => ({ uid, name: "", type: "bool", text: "", list: [], bool: true });

function otherOf(p: FirefoxPolicy, uid: string): FirefoxOther {
  const v = p.value;
  const o = { ...blankOther(uid), name: p.name };
  if (typeof v === "boolean") return { ...o, type: "bool", bool: v };
  if (typeof v === "number") return { ...o, type: "number", text: String(v) };
  if (typeof v === "string") return { ...o, type: "text", text: v };
  if (Array.isArray(v) && v.every((x) => typeof x === "string")) return { ...o, type: "list", list: v as string[] };
  return { ...o, type: "json", text: JSON.stringify(v, null, 2) };
}

/** Reads the three extension lists from an ExtensionSettings value; null when it holds anything else. */
function readExtensions(v: unknown): Record<string, string[]> | null {
  if (!isObject(v)) return null;
  const out: Record<string, string[]> = { install_extensions: [], block_extensions: [], allow_extensions: [] };
  for (const [id, s] of Object.entries(v)) {
    if (!isObject(s)) return null;
    if (id !== "*" && s.installation_mode === "force_installed" && sameKeys(s, ["installation_mode", "install_url"]) && typeof s.install_url === "string") {
      out.install_extensions!.push(s.install_url === latestUrl(id) ? id : `${id};${s.install_url}`);
    } else if (s.installation_mode === "blocked" && sameKeys(s, ["installation_mode"])) out.block_extensions!.push(id);
    else if (id !== "*" && s.installation_mode === "allowed" && sameKeys(s, ["installation_mode"])) out.allow_extensions!.push(id);
    else return null;
  }
  return Object.values(out).some((l) => l.length) ? out : null;
}

/** Reads stored policies into the settings the form offers; what they do not cover goes to the other policies. */
export function firefoxDraftOf(s: Record<string, any>, uid: () => string): FirefoxDraft {
  const rest = new Map<string, FirefoxPolicy>(((s.policies ?? []) as FirefoxPolicy[]).map((p) => [p.name.toLowerCase(), p]));
  const get = (name: string) => rest.get(name.toLowerCase())?.value;
  const drop = (...names: string[]) => names.forEach((n) => rest.delete(n.toLowerCase()));
  const curated: FirefoxDraft["curated"] = {};
  const set = (key: string, value: unknown, changeable = false) => { curated[key] = { value, changeable }; };

  const url = get(HOME_URL);
  if (typeof url === "string") {
    set("homepage", url, asBool(get(HOME_LOCKED)) !== true);
    drop(HOME_URL, HOME_LOCKED);
  }
  for (const [key, def] of Object.entries(SIMPLE)) {
    const v = def.from(get(def.name));
    if (v === undefined) continue;
    set(key, v);
    drop(def.name);
  }
  const lists = readExtensions(get(EXTENSIONS));
  if (lists) {
    for (const [key, list] of Object.entries(lists)) if (list.length) set(key, list);
    drop(EXTENSIONS);
  }
  if (asBool(get(POPUPS_LOCKED)) === true && get(POPUPS_DEFAULT) === undefined) {
    set("popups", true);
    drop(POPUPS_LOCKED);
  }
  const prefs = get(PREFERENCES);
  if (asBool(get(NOTIFY_BLOCK)) === true && asBool(get(NOTIFY_LOCKED)) === true && isObject(prefs)) {
    const p = prefs[NOTIFY_PREF];
    if (isObject(p) && sameKeys(p, ["Status", "Value"]) && p.Status === "locked" && asBool(p.Value) === false) {
      set("notifications", true);
      drop(NOTIFY_BLOCK, NOTIFY_LOCKED);
      const { [NOTIFY_PREF]: _off, ...others } = prefs;
      if (Object.keys(others).length) rest.set(PREFERENCES.toLowerCase(), { name: PREFERENCES, value: others });
      else drop(PREFERENCES);
    }
  }
  return { curated, other: [...rest.values()].map((p) => otherOf(p, uid())) };
}

const filled = (c: FirefoxCurated | undefined): c is FirefoxCurated =>
  !!c && c.value !== undefined && c.value !== "" && !(Array.isArray(c.value) && c.value.length === 0);

function curatedPolicies(d: FirefoxDraft): FirefoxPolicy[] {
  const out: FirefoxPolicy[] = [];
  const at = (key: string) => (filled(d.curated[key]) ? d.curated[key] : undefined);
  const home = at("homepage");
  if (home) out.push({ name: HOME_URL, value: String(home.value).trim() }, { name: HOME_LOCKED, value: !home.changeable });
  for (const [key, def] of Object.entries(SIMPLE)) {
    const c = at(key);
    if (c) out.push({ name: def.name, value: def.to(c.value) });
  }
  const ext: Record<string, unknown> = {};
  for (const id of (at("block_extensions")?.value ?? []) as string[]) ext[id] = { installation_mode: "blocked" };
  for (const id of (at("allow_extensions")?.value ?? []) as string[]) ext[id] = { installation_mode: "allowed" };
  for (const entry of (at("install_extensions")?.value ?? []) as string[]) {
    const { id, url } = installEntry(entry);
    ext[id] = { installation_mode: "force_installed", install_url: url };
  }
  if (Object.keys(ext).length) out.push({ name: EXTENSIONS, value: ext });
  if (at("popups")) out.push({ name: POPUPS_LOCKED, value: true });
  if (at("notifications")) {
    out.push({ name: NOTIFY_BLOCK, value: true }, { name: NOTIFY_LOCKED, value: true }, { name: PREFERENCES, value: { [NOTIFY_PREF]: NOTIFY_PREF_OFF } });
  }
  return out;
}

function parseJson(text: string): unknown {
  try { return JSON.parse(text); } catch { return undefined; }
}
function otherValue(o: FirefoxOther): FirefoxValue {
  if (o.type === "bool") return o.bool;
  if (o.type === "number") return Number(o.text.trim());
  if (o.type === "list") return o.list;
  if (o.type === "json") return (parseJson(o.text) ?? {}) as FirefoxValue;
  return o.text;
}
/** Firefox has one Preferences policy, so an entry for others is written together with the one that blocks notifications. */
const mergesPreferences = (d: FirefoxDraft, o: FirefoxOther) =>
  o.name.trim().toLowerCase() === PREFERENCES.toLowerCase() && o.type === "json" && filled(d.curated.notifications) && isObject(parseJson(o.text));

/** The policies a draft stores. */
export function firefoxPolicies(d: FirefoxDraft): FirefoxPolicy[] {
  const out = curatedPolicies(d);
  for (const o of d.other) {
    if (!o.name.trim()) continue;
    if (mergesPreferences(d, o)) {
      const p = out.find((x) => x.name === PREFERENCES)!;
      p.value = { ...(otherValue(o) as Record<string, unknown>), ...(p.value as Record<string, unknown>) };
    } else out.push({ name: o.name.trim(), value: otherValue(o) });
  }
  return out;
}

const NAME = /^[A-Za-z0-9]{1,100}(\\[A-Za-z0-9]{1,100}){0,3}$/;
export const firefoxNameOk = (n: string) => NAME.test(n) && n.split("\\").every((l) => /[A-Za-z]/.test(l));
/** A name as pasted from Mozilla's list, without the key every policy is under. */
export const cleanName = (n: string) => n.replace(/^\s*(HKLM\\|HKEY_LOCAL_MACHINE\\)?Software\\Policies\\Mozilla\\Firefox\\/i, "");

function jsonProblem(text: string): string | null {
  const v = parseJson(text);
  if (v === undefined) return "This is not valid JSON.";
  if (!isObject(v) && !(Array.isArray(v) && v.length > 0 && v.length <= 1000 && v.every(isObject))) return "Enter a JSON object, or a list of objects.";
  const walk = (x: unknown, depth: number): string | null => {
    if (depth > 10) return "JSON holds at most 10 levels.";
    if (typeof x === "number" && !Number.isSafeInteger(x)) return "Numbers in JSON must be whole numbers.";
    if (typeof x === "string" && x.includes("\u0000")) return "Text cannot hold a NUL character.";
    if (typeof x !== "object" || x === null) return null;
    for (const [k, y] of Object.entries(x)) {
      const p = k.includes("\u0000") ? "Text cannot hold a NUL character." : walk(y, depth + 1);
      if (p) return p;
    }
    return null;
  };
  return walk(v, 1) ?? ([...JSON.stringify(v)].length > 16384 ? "JSON is at most 16,384 characters." : null);
}

function otherProblem(o: FirefoxOther): string | null {
  if (o.type === "json") return jsonProblem(o.text);
  if (o.type === "number") return /^\d+$/.test(o.text.trim()) && Number(o.text) <= 4294967295 ? null : "Enter a whole number from 0 to 4,294,967,295.";
  if (o.type === "text") return o.text.length > 8192 ? "Text is at most 8,192 characters." : null;
  if (o.type === "list") {
    if (!o.list.length) return "Add at least one entry.";
    if (o.list.length > 1000) return "A list holds at most 1,000 entries.";
    return o.list.some((x) => x.length > 2048) ? "Each entry is at most 2,048 characters." : null;
  }
  return null;
}

/** What keeps a draft from being saved, by field: `cur-<setting>`, `oth-<uid>`, and `policies` for the whole. */
export function firefoxProblems(d: FirefoxDraft): Record<string, string> {
  const out: Record<string, string> = {};
  for (const def of FIREFOX) {
    const c = d.curated[def.key];
    if (!c) continue;
    if (def.kind === "text" && !String(c.value).trim()) out[`cur-${def.key}`] = "Enter a value, or switch the setting off.";
    if (def.kind === "list" && !c.value.length) out[`cur-${def.key}`] = "Add at least one entry, or switch the setting off.";
  }
  const lists = FIREFOX.filter((x) => x.extensions);
  const where = new Map<string, string>();
  for (const def of lists) {
    for (const entry of (d.curated[def.key]?.value ?? []) as string[]) {
      const id = (def.extensions === "install" ? installEntry(entry).id : entry).toLowerCase();
      const before = where.get(id);
      if (before) out[`cur-${def.key}`] = before === def.label ? `${id} is in this list twice.` : `${id} is also under "${before}". Keep it in one list.`;
      else where.set(id, def.label);
    }
  }
  const names = new Map<string, "curated" | "other">(curatedPolicies(d).map((p) => [p.name.toLowerCase(), "curated"]));
  for (const o of d.other) {
    const key = `oth-${o.uid}`;
    const n = o.name.trim();
    if (!firefoxNameOk(n)) { out[key] = "A policy name is letters and digits, with a backslash between levels, such as Homepage\\Additional."; continue; }
    const lower = n.toLowerCase();
    if (mergesPreferences(d, o)) {
      if (NOTIFY_PREF in (parseJson(o.text) as Record<string, unknown>)) { out[key] = `"Block website notifications" above already sets ${NOTIFY_PREF}.`; continue; }
    } else if (names.get(lower) === "curated") { out[key] = "A setting above already sets this policy."; continue; }
    if (names.get(lower) === "other") { out[key] = "This policy is in the list twice."; continue; }
    const inside = [...names.keys()].find((x) => x.startsWith(`${lower}\\`) || lower.startsWith(`${x}\\`));
    if (inside) { out[key] = `Firefox takes either ${n} or ${inside}, not both.`; continue; }
    names.set(lower, "other");
    const p = otherProblem(o);
    if (p) out[key] = p;
  }
  const count = firefoxPolicies(d).length;
  if (count === 0 && !Object.keys(out).length) out.policies = "Set at least one setting.";
  if (count > 200) out.policies = "Firefox settings hold at most 200 policies.";
  return out;
}
