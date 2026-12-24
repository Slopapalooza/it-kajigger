// Policy templates for the demo: made-up templates of a made-up vendor, so the Policy templates page and the Group
// Policy settings section work. The settings have the shape the server gives them (docs/api/rmm.md "Policy templates").
import { chooseIn, groupPolicySettings, pickSetting, type OptionValues, type PolicyHive, type PolicyOption, type PolicySetting, type PolicyState } from "@/lib/policyTemplates";
import { daysAgo, DemoError, get, notSaved, on } from "../server";

const CLIENT = "Software\\Policies\\Acme\\Client";
const VIEWER = "Software\\Policies\\Acme\\Viewer";

type Given = Partial<PolicySetting> & Pick<PolicySetting, "policy" | "title" | "explain" | "key">;
const setting = (s: Given): PolicySetting => ({
  class: "machine", category: "Acme > Acme Client", supported_on: "Acme Client 8.0 and later", refused: {}, needs_extension: false, value_name: "",
  enabled_value: null, disabled_value: null, enabled_list: [], disabled_list: [], options: [], layout: (s.options ?? []).map((o) => ({ option: o.id })), ...s,
});
const option = (o: Partial<PolicyOption> & Pick<PolicyOption, "id" | "kind" | "label" | "key">): PolicyOption => ({ value_name: o.id, required: false, default: null, ...o });
const dword = (data: number) => ({ type: "dword" as const, data });

const SETTINGS: PolicySetting[] = [
  setting({
    policy: "Acme.Policies.Client::AutoUpdate", title: "Update Acme Client automatically", category: "Acme > Acme Client > Updates", key: `${CLIENT}\\Update`, value_name: "AutoUpdate",
    disabled_value: dword(0),
    explain: "Enabled: Acme Client looks for a new version and installs it by itself, from the channel and at the interval you choose.\n\nDisabled: nobody is offered updates, and you deploy new versions yourself.\n\nNot configured: people are asked about each new version.",
    layout: [{ option: "Channel" }, { option: "Hours" }, { option: "Metered" }, { text: "A laptop that was off catches up shortly after it starts." }],
    options: [
      option({ id: "Channel", kind: "enum", label: "Channel:", key: `${CLIENT}\\Update`, required: true, default: "Stable",
        choices: [{ id: "Stable", label: "Stable", value: { type: "sz", data: "stable" } }, { id: "Early", label: "Early access", value: { type: "sz", data: "early" } }] }),
      option({ id: "Hours", kind: "decimal", label: "Hours between checks:", key: `${CLIENT}\\Update`, value_name: "CheckHours", min: 1, max: 168, default: 24 }),
      option({ id: "Metered", kind: "boolean", label: "Also download on metered connections", key: `${CLIENT}\\Update`, value_name: "AllowMetered", default: false, false_value: dword(0) }),
    ],
  }),
  setting({
    policy: "Acme.Policies.Client::Server", title: "Set the server Acme Client connects to", key: CLIENT,
    explain: "Enabled: Acme Client connects to this server and does not ask for one at the first start.\n\nDisabled or not configured: people enter the server themselves.",
    options: [
      option({ id: "Address", kind: "text", label: "Server address:", key: CLIENT, value_name: "ServerAddress", required: true, max_length: 255, suggestions: ["app.acme.example", "app-eu.acme.example"] }),
      option({ id: "Fallbacks", kind: "multi_text", label: "Other servers, tried in this order", key: CLIENT, value_name: "FallbackServers", max_strings: 5 }),
    ],
  }),
  setting({
    policy: "Acme.Policies.Client::HideTips", title: "Hide tips and offers", class: "both", key: CLIENT, value_name: "HideTips",
    explain: "Enabled: Acme Client shows no tips, surveys, or offers.\n\nDisabled or not configured: it shows them now and then.",
  }),
  setting({
    policy: "Acme.Policies.Client::SpellCheck", title: "Check spelling while typing", class: "user", key: CLIENT, value_name: "SpellCheck", disabled_value: dword(0),
    explain: "Enabled: words that may be misspelled are underlined, and people cannot change this.\n\nDisabled: spelling is not checked.\n\nNot configured: people decide in Acme Client's options.",
  }),
  setting({
    policy: "Acme.Policies.Client::Workspace", title: "Choose the folder for new documents", class: "user", key: CLIENT,
    explain: "Enabled: new documents are saved in this folder unless someone picks another one.",
    options: [option({ id: "Folder", kind: "text", label: "Folder:", key: CLIENT, value_name: "DocumentFolder", required: true, expandable: true, default: "%USERPROFILE%\\Documents" })],
  }),
  setting({
    policy: "Acme.Policies.Viewer::TrustedSites", title: "Sites whose documents open without a warning", category: "Acme > Acme Viewer", key: `${VIEWER}\\TrustedSites`,
    supported_on: "Acme Viewer 3.2 and later",
    explain: "Enabled: documents from the sites in the list open right away. Documents from other sites still show a warning first.",
    options: [option({ id: "Sites", kind: "list", label: "Sites:", key: `${VIEWER}\\TrustedSites`, value_name: "", prefix: "", additive: false })],
  }),
  setting({
    policy: "Acme.Policies.Viewer::Macros", title: "Block macros in documents", category: "Acme > Acme Viewer", key: VIEWER, value_name: "BlockMacros", supported_on: "Acme Viewer 3.0 and later",
    explain: "Enabled: macros never run in Acme Viewer.\n\nDisabled: people are asked for each document.",
  }),
  setting({
    policy: "Acme.Policies.Viewer::BrowserHandoff", title: "Open web links in Edge", category: "Acme > Acme Viewer", key: "Software\\Policies\\Microsoft\\Edge", value_name: "AcmeHandoff",
    explain: "Enabled: links in documents open in Edge.",
    refused: { machine: { type: "browser", reason: 'the "Chrome, Edge, and Brave" section of a configuration sets Software\\Policies\\Microsoft\\Edge\\AcmeHandoff' } },
  }),
];
const find = (policy: string | null) => SETTINGS.find((s) => s.policy.toLowerCase() === (policy ?? "").toLowerCase());

/** Stored settings of a group_policy part, made the way the editor makes them. */
export function demoGroupPolicy(hive: PolicyHive, picked: { policy: string; state?: PolicyState; options?: OptionValues }[]) {
  return groupPolicySettings({
    hive, skip_admins: false,
    policies: picked.map((p) => chooseIn(find(p.policy)!, pickSetting(find(p.policy)!, p.policy), { state: p.state, options: p.options })),
  });
}

const count = (ns: string) => SETTINGS.filter((s) => s.policy.startsWith(`${ns}::`)).length;
const TEMPLATES = [
  { id: 1, file_name: "Acme.admx", namespace: "Acme.Policies.Base", size: 2_310, used_by_count: 0, problems: [] },
  { id: 2, file_name: "AcmeClient.admx", namespace: "Acme.Policies.Client", size: 18_420, used_by_count: 1, problems: [] },
  { id: 3, file_name: "AcmeViewer.admx", namespace: "Acme.Policies.Viewer", size: 9_870, used_by_count: 0, problems: [{ policy: "LegacyMode", reason: "it sets no registry value" }] },
].map((t) => ({ ...t, language: "en-US", settings: count(t.namespace), imported_at: daysAgo(12), imported_by_name: "Alex Morgan" }));

export function register() {
  get("/rmm/policy-templates", ({ query }) => {
    const q = (query.get("q") ?? "").toLowerCase();
    const sort = query.get("sort") ?? "";
    const by = sort.replace(/^-/, "") as "file_name" | "settings" | "imported_at" | "";
    const rows = TEMPLATES.filter((t) => `${t.file_name} ${t.namespace}`.toLowerCase().includes(q));
    if (by) rows.sort((a, b) => (sort.startsWith("-") ? -1 : 1) * (by === "settings" ? a.settings - b.settings : a[by].localeCompare(b[by])));
    return { items: rows, total: rows.length, settings: rows.reduce((n, t) => n + t.settings, 0) };
  });
  get("/rmm/policy-templates/settings", ({ query }) => {
    const words = (query.get("q") ?? "").toLowerCase().split(/\s+/).filter(Boolean);
    const cls = query.get("class");
    const category = query.get("category") ?? "";
    const offset = Number(query.get("offset") ?? 0);
    const names = (s: PolicySetting) => [s.value_name, ...s.options.map((o) => o.value_name)].join(" ");
    const has = (text: string) => words.every((w) => text.toLowerCase().includes(w));
    const found = SETTINGS.filter((s) => (!cls || s.class === cls || s.class === "both") && (!category || s.category === category || s.category.startsWith(`${category} > `))
      && has(`${s.title} ${s.category} ${s.explain} ${names(s)}`))
      .sort((a, b) => Number(has(b.title)) - Number(has(a.title)) || a.title.localeCompare(b.title));
    const categories = new Map<string, { category: string; name: string; count: number }>();
    for (const s of found) {
      const name = s.category.slice(category ? category.length + 3 : 0).split(" > ")[0];
      if (!name) continue;
      const full = category ? `${category} > ${name}` : name;
      categories.set(full, { category: full, name, count: (categories.get(full)?.count ?? 0) + 1 });
    }
    return {
      items: found.slice(offset, offset + Number(query.get("limit") ?? 50)).map(({ policy, title, class: c, category: at, supported_on, refused }) => ({ policy, title, class: c, category: at, supported_on, refused })),
      total: found.length, categories: [...categories.values()].sort((a, b) => a.name.localeCompare(b.name)), settings: SETTINGS.length,
    };
  });
  get("/rmm/policy-templates/setting", ({ query }) => {
    const s = find(query.get("policy"));
    if (!s) throw new DemoError(404, "setting not found", "not_found");
    return s;
  });
  on("POST", "/rmm/policy-templates", () => { throw notSaved(); });
  on("DELETE", "/rmm/policy-templates/:id", () => { throw notSaved(); });
}
