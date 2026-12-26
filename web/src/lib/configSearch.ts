// What the search above a configuration's section list looks through: each section's name, its settings, and other words
// for it. Settings come from the catalogs the forms are built from; the ones named here are written as in their form.
import { BACKGROUND, EXPLORER, HARDENING, PASSWORD_FIELDS, POWER_FIELDS, RESTRICTIONS } from "./configCatalog";
import { CERT_STORES, CONFIG_TYPES, CURATED, TASKBAR, type ConfigType } from "./configurations";
import { FIREFOX } from "./firefoxPolicies";
import type { Findable, FindableSection } from "./wordMatch";

const listed = (list: { label: string; help: string }[]): Findable[] => list.map((x) => ({ label: x.label, also: x.help }));
const named = (...labels: string[]): Findable[] => labels.map((label) => ({ label }));

const SETTINGS: Partial<Record<ConfigType, Findable[]>> = {
  wifi: named("Connect automatically", "Hidden network", "RADIUS server names", "Trusted roots"),
  vpn: named("Pre-shared key", "Split tunneling", "Routes", "DNS suffix", "Remember users' sign-in"),
  firewall_rules: named("Local ports", "Remote ports", "Remote addresses", "Program"),
  browser: CURATED.map((c) => ({ label: c.label, also: [c.help, ...Object.values(c.names).flat()].join(" ") })),
  firefox: listed(FIREFOX),
  onedrive: named("Back up known folders to OneDrive", "Use Files On-Demand", "Sign users in silently"),
  office: named("Macros in files from the internet", "Other macros", "Use Protected View", "Update channel"),
  taskbar: listed(TASKBAR),
  explorer: EXPLORER.map((x) => ({ label: x.label, also: `${x.group} ${x.help}` })),
  wallpaper: named("Desktop background", "Lock screen image"),
  printers: named("Default printer"),
  domain_join: named("Join account", "OU", "Restart"),
  time: named("Time zone", "Set the time zone automatically", "Time servers"),
  power: [...named("Power plan", "Hibernation"), ...named(...POWER_FIELDS.map((f) => f.label))],
  background_activity: BACKGROUND.map((b) => ({ label: b.label, also: [b.help, ...(b.services ?? [])].join(" ") })),
  screen_lock: named("Lock after inactivity", "Last user's name on the sign-in screen", "Ctrl+Alt+Del before sign-in", "Notice before sign-in"),
  local_accounts: named("Built-in Administrator", "Guest"),
  admin_password: named("Rotate every", "Length"),
  password_policy: [...listed(PASSWORD_FIELDS), ...named("Complexity")],
  remote_desktop: named("Remote Desktop connections", "Network Level Authentication", "Open the firewall for Remote Desktop"),
  bitlocker: named("Encryption", "Encrypt used space only"),
  firewall_profiles: named("Block unexpected inbound connections", "Log dropped packets"),
  certificates: listed(CERT_STORES),
  hardening: listed(HARDENING),
  restrictions: listed(RESTRICTIONS),
};

/** Other names people know a section by. */
const ALSO: Partial<Record<ConfigType, string>> = {
  wifi: "wifi wireless wlan ssid 802.1x",
  browser: "google microsoft internet",
  mapped_drives: "network drive letter share",
  domain_join: "ad",
  device_name: "computer name hostname rename",
  time: "clock ntp",
  background_activity: "performance slow cpu disk load processes",
  screen_lock: "lockscreen timeout banner",
  admin_password: "laps",
  remote_desktop: "rdp nla",
  bitlocker: "drive encryption tpm",
  certificates: "ca tls ssl",
  restrictions: "telemetry webcam",
  features_services: "startup type disable stop",
  group_policy: "gpo admx",
  registry: "regedit hklm hkcu",
  script: "powershell",
};

export const sectionSearch = (t: ConfigType): FindableSection => ({
  label: CONFIG_TYPES[t].section, also: [CONFIG_TYPES[t].group, CONFIG_TYPES[t].blurb, ALSO[t] ?? ""].join(" "), settings: SETTINGS[t],
});
