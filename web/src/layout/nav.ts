// Sidebar structure. Paths are relative to the current scope ("/tickets" becomes "/c/12/tickets" when a client is selected).
import {
  Activity, AppWindow, BellRing, BookOpen, Boxes, Building2, Cable, CalendarClock, Cloud, Contact, CreditCard, Database, Disc3,
  Files, Globe, Headset, KeyRound, Lock, LayoutDashboard, ListChecks, ListPlus, MapPin, Monitor, Network, Package, PackageSearch, Plug, Receipt,
  RefreshCcw, Repeat, Route, Rows3, ScrollText, Server, Settings, ShieldAlert, ShieldCheck, ShoppingCart, SlidersHorizontal,
  SquareTerminal, Ticket, Timer, Truck, type LucideIcon, UserCog, Users, Waypoints, Wifi, Workflow, Zap,
} from "lucide-react";
import { FileSignature, FileText, FolderKanban, Gauge, Ghost, KeySquare, Mail, Mails, PackageCheck, ScreenShare, Signature } from "lucide-react";
import { BarChart3, BookOpenCheck, CircleFadingArrowUp, CloudDownload, DatabaseBackup, History, MessageSquareText } from "lucide-react";
import { Archive, Ban, ClipboardCheck, Hourglass, ShieldUser, UserPlus } from "lucide-react";
import { FileStack, Folder, FolderLock, LibraryBig, PackageOpen, Settings2 } from "lucide-react";

export type Counts = Record<string, number>;

export type NavLeaf = {
  label: string;
  path: string;
  icon?: LucideIcon;
  /** Key into the counts object for a badge. */
  badge?: string;
  /** Only administrators see this item. */
  admin?: boolean;
  /** The role must allow one of these permissions. */
  perm?: string | string[];
  /** More words the menu search finds this item by. */
  keywords?: string;
  /** Only the menu search lists it: a shortcut to a tab or panel inside another page. */
  searchOnly?: boolean;
  /** Only in MSP mode: single company mode hides it (billing, client management). */
  msp?: boolean;
  /** Replaces the label and keywords in single company mode ("Client portal" is the "Self-service portal"). */
  single?: { label?: string; keywords?: string };
};

export type NavHeading = { heading: string; /** The heading in single company mode. */ singleHeading?: string };

export type NavNode = NavLeaf | NavHeading | { label: string; icon: LucideIcon; id: string; children: NavLeaf[] };

export type NavSection = {
  id: string;
  label: string;
  icon: LucideIcon;
  path?: string; // a plain link when set
  badge?: string;
  /** More words the menu search finds a plain link by. */
  keywords?: string;
  /** A plain link shown in the menu only while one client is selected (the search always finds it). */
  clientOnly?: boolean;
  /** A plain link only the menu search lists (the page is opened from elsewhere, such as the account menu). */
  searchOnly?: boolean;
  admin?: boolean;
  perm?: string | string[];
  children?: NavNode[];
  /** Only in MSP mode. */
  msp?: boolean;
  /** Replaces the label, icon, and keywords in single company mode. */
  single?: { label?: string; icon?: LucideIcon; keywords?: string };
};

const nb = (app: string, model: string) => `/netbox/${app}/${model}`;

export const NAV: NavSection[] = [
  { id: "dashboard", label: "Dashboard", icon: LayoutDashboard, path: "/" },
  // Opened from the account menu (top right); listed here so menu and top-bar search find it.
  {
    id: "account", label: "My account", icon: UserCog, path: "/account", searchOnly: true,
    keywords: "profile password change password two-factor 2fa totp authenticator name email preferences my settings",
  },
  { id: "clients", label: "Clients", icon: Building2, path: "/clients", msp: true },
  {
    id: "client-settings", label: "Client settings", icon: SlidersHorizontal, path: "/settings", clientOnly: true,
    keywords: "options billing auto bill autopay invoicing hourly rate net days terms tax exempt sla device approval policies device folders netbox tenant",
    single: { label: "Company settings", keywords: "company details address sla device approval policies device folders netbox tenant" },
  },
  { id: "reports", label: "Reports", icon: BarChart3, path: "/reports", perm: "reports.view" },
  {
    id: "desk", label: "Service Desk", icon: Headset, badge: "open_tickets", perm: "tickets.view",
    children: [
      { label: "Tickets", path: "/tickets", icon: Ticket, badge: "open_tickets" },
      { label: "Projects", path: "/projects", icon: FolderKanban },
      { label: "Time", path: "/time", icon: Timer },
    ],
  },
  {
    id: "billing", label: "Billing", icon: Receipt, perm: "billing.view",
    // Single company mode keeps only purchasing (internal purchase orders).
    single: { label: "Purchasing", icon: ShoppingCart },
    children: [
      { label: "Invoices", path: "/invoices", icon: Receipt, msp: true },
      { label: "Quotes", path: "/quotes", icon: FileText, keywords: "estimates proposals", msp: true },
      { label: "Agreements", path: "/agreements", icon: FileSignature, keywords: "contracts managed services per device per contact included hours", msp: true },
      { label: "Recurring invoices", path: "/recurring-invoices", icon: Repeat, keywords: "subscriptions scheduled invoices autopay", msp: true },
      { label: "Unbilled work", path: "/unbilled", icon: Timer, keywords: "billable time materials bill everything", msp: true },
      { label: "Purchases", path: "/purchases", icon: ShoppingCart, keywords: "purchase orders po buy" },
      { label: "Payments", path: "/payments", icon: CreditCard, keywords: "received refunds", msp: true },
      { label: "Products", path: "/products", icon: Package, keywords: "catalog services parts sku", msp: true },
    ],
  },
  {
    id: "rmm", label: "RMM", icon: Monitor, badge: "open_alerts", perm: "devices.view",
    children: [
      { label: "Devices", path: "/devices", icon: Monitor, keywords: "device groups saved filters endpoints computers folders folder tree global policies all clients move device type laptop desktop server vm icon" },
      { label: "Device groups", path: "/device-groups", icon: Monitor, searchOnly: true, keywords: "saved searches filters dynamic groups" },
      { label: "Device folders", path: "/devices", icon: Monitor, searchOnly: true, keywords: "folders folder tree policies per folder move devices replace inherited" },
      { label: "Alerts", path: "/alerts", icon: BellRing, badge: "open_alerts", keywords: "alarms monitoring acknowledge resolve" },
      { label: "Alert conditions", path: "/policies", icon: BellRing, searchOnly: true, keywords: "alert rules thresholds monitors conditions severity auto resolve" },
      { label: "Patching", path: "/patching", icon: RefreshCcw, badge: "patches_failed", keywords: "updates patches windows update third-party chocolatey kb auto approve blocked approval rules failed" },
      { label: "Auto approve rules", path: "/patching?tab=auto-approve", icon: RefreshCcw, searchOnly: true, keywords: "approval rules patch auto approve automatic updates" },
      { label: "Blocked updates", path: "/patching?tab=blocked", icon: RefreshCcw, searchOnly: true, keywords: "approval rules patch block reject never install updates" },
      { label: "Antivirus", path: "/antivirus", icon: ShieldAlert, badge: "active_threats", keywords: "defender threats quarantine malware protection definitions real-time" },
      { label: "Backups", path: "/backups", icon: DatabaseBackup, keywords: "backup monitors settings email snmp sql server agent jobs webhook traps unmatched results veeam missed" },
      { label: "BitLocker", path: "/bitlocker", icon: Lock, perm: "devices.view", keywords: "bitlocker keys recovery keys key id recovery screen drive encryption disk encryption tpm" },
      { label: "BitLocker ready", path: "/bitlocker?tab=ready", icon: Lock, perm: "devices.view", searchOnly: true,
        keywords: "turn on enable bitlocker encrypt drives prerequisites not encrypted unprotected suspended resume protection offline queue" },
      { label: "Compliance", path: "/compliance", icon: ClipboardCheck, keywords: "compliant security requirements audit insurance encryption firewall antivirus updates end of support exceptions excused" },
      { label: "Software inventory", path: "/software-inventory", icon: PackageSearch, keywords: "installed applications apps programs duplicates replace with chocolatey failures uninstall more than once failed installs" },
      { label: "Remote sessions", path: "/remote-sessions", icon: ScreenShare, badge: "support_waiting", keywords: "remote control itkj remote chat file transfer support code waiting for support" },
      { label: "Guest links", path: "/guest-links", icon: UserPlus, perm: "remote.guest", keywords: "guest remote access vendor support invite link outside company" },
      { label: "Ghost Shell workspaces", path: "/ghost-workspaces", icon: Ghost, perm: "ghost.use", keywords: "ghost shell settings terminal host tools" },
      { label: "Activity", path: "/activity", icon: Activity },
    ],
  },
  {
    // JIT admin. The badge counts requests waiting for approval (GET /jit/summary, merged into the counts by AppShell).
    id: "jit", label: "Admin access", icon: ShieldUser, badge: "jit_awaiting", perm: "jit.view",
    children: [
      { label: "Requests", path: "/jit", icon: ShieldUser, badge: "jit_awaiting", keywords: "jit elevation uac prompt administrator rights approve deny queue" },
      { label: "Emergency controls", path: "/jit", icon: ShieldUser, searchOnly: true, perm: "jit.security",
        keywords: "jit emergency stop halt pause suspend technician block digest" },
      { label: "Admin sessions", path: "/jit/leases", icon: Hourglass, badge: "jit_cleanup", keywords: "jit leases active access revoke renew cleanup temporary account technician mode end not confirmed" },
      { label: "Rules", path: "/jit/rules", icon: ListChecks, keywords: "jit policy automatic approval simulation publish review" },
      { label: "Catalog", path: "/jit/catalog", icon: Package, keywords: "jit tasks approved applications installers software dns diagnostics technician mode palette" },
      { label: "Blocklist", path: "/jit/blocklist", icon: Ban, keywords: "jit deny elevation block execution lolbins profiles exceptions waivers waive guardrail" },
      { label: "Device support", path: "/jit/capabilities", icon: Gauge, keywords: "jit capabilities windows build agent version methods supported devices credential provider not uac prompt technician sign-in needs an update" },
      { label: "Audit", path: "/jit/audit", icon: ScrollText, keywords: "jit events hash chain" },
      { label: "Settings", path: "/jit/settings", icon: SlidersHorizontal, keywords: "jit defaults guardrails safety limits branding time limits admin session length technician mode qr sign-in hotkey texts messages users see uac prompts windows elevation offline rules windows build virustotal" },
      { label: "Admin access signing keys", path: "/jit/settings?tab=keys", icon: KeySquare, admin: true, searchOnly: true, keywords: "jit signing keys policy grant approval key rotate replace retire key rotation" },
    ],
  },
  {
    id: "automation", label: "Automation", icon: Workflow, perm: "devices.view",
    children: [
      { label: "Scripts", path: "/scripts", icon: SquareTerminal },
      { label: "File library", path: "/file-library", icon: FileStack,
        keywords: "files installers tools configuration upload versions sha-256 virustotal send to devices library file variable msi exe zip" },
      { label: "Configurations", path: "/configurations", icon: Settings2,
        keywords: "wi-fi wifi wireless ssid network password browser chrome edge brave firefox homepage extensions taskbar start menu search widgets task view copilot windows settings push deploy group policy gpo registry" },
      { label: "Policies", path: "/policies", icon: SlidersHorizontal,
        keywords: "monitoring conditions thresholds patching antivirus defender asr lockdown isolation remote access ghost shell admin access jit turn on tray agent desktop previews third-party updates software files library configurations" },
      { label: "Scheduled tasks", path: "/tasks", icon: CalendarClock },
      { label: "Custom fields", path: "/custom-fields", icon: ListPlus, keywords: "device client ticket contact fields required" },
      { label: "Jobs", path: "/jobs", icon: ListChecks },
    ],
  },
  {
    id: "docs", label: "Documentation", icon: BookOpen, badge: "expiring", perm: ["docs.view", "credentials.view", "clients.export"],
    children: [
      { label: "Knowledge base", path: "/documents", icon: BookOpen, perm: "docs.view" },
      { label: "Credentials", path: "/credentials", icon: KeyRound, perm: "credentials.view",
        keywords: "passwords logins usernames secrets vault totp otp 2fa one-time codes password manager import" },
      { label: "Domains", path: "/domains", icon: Globe, perm: "docs.view" },
      { label: "Certificates", path: "/certificates", icon: ShieldCheck, perm: "docs.view" },
      { label: "Software and licenses", path: "/licenses", icon: Disc3, perm: "docs.view" },
      { label: "Files", path: "/files", icon: Files, perm: "docs.view" },
      { label: "Client export", path: "/client-export", icon: PackageOpen, perm: "clients.export", msp: true,
        keywords: "hand off handoff offboarding leave leaving move moving another provider download everything keepass vault zip markdown" },
      { heading: "People" },
      { label: "Customer contacts", path: "/contacts", icon: Contact, perm: "docs.view", keywords: "people users",
        single: { label: "People", keywords: "contacts employees staff users" } },
      { label: "Customer vendors", path: "/vendors", icon: Truck, perm: "docs.view", keywords: "suppliers isp software hardware",
        single: { label: "Vendors" } },
    ],
  },
  {
    id: "infra", label: "Infrastructure", icon: Boxes, perm: "netbox.view",
    children: [
      {
        id: "nb-org", label: "Sites", icon: MapPin,
        children: [
          { label: "Sites", path: nb("dcim", "sites") },
          { label: "Locations", path: nb("dcim", "locations") },
        ],
      },
      {
        id: "nb-racks", label: "Racks", icon: Rows3,
        children: [
          { label: "Racks", path: nb("dcim", "racks") },
          { label: "Reservations", path: nb("dcim", "rack-reservations") },
        ],
      },
      {
        id: "nb-devices", label: "Devices", icon: Server,
        children: [
          { label: "Devices", path: nb("dcim", "devices") },
          { label: "Interfaces", path: nb("dcim", "interfaces") },
          { label: "Modules", path: nb("dcim", "modules") },
          { label: "Inventory items", path: nb("dcim", "inventory-items") },
          { label: "Device types", path: nb("dcim", "device-types") },
          { label: "Manufacturers", path: nb("dcim", "manufacturers") },
        ],
      },
      {
        id: "nb-virt", label: "Virtualization", icon: Cloud,
        children: [
          { label: "Virtual machines", path: nb("virtualization", "virtual-machines") },
          { label: "Clusters", path: nb("virtualization", "clusters") },
          { label: "VM interfaces", path: nb("virtualization", "interfaces") },
          { label: "Virtual disks", path: nb("virtualization", "virtual-disks") },
        ],
      },
      {
        id: "nb-power", label: "Power", icon: Zap,
        children: [
          { label: "Power feeds", path: nb("dcim", "power-feeds") },
          { label: "Power panels", path: nb("dcim", "power-panels") },
        ],
      },
    ],
  },
  {
    id: "net", label: "Networking", icon: Network, perm: "netbox.view",
    children: [
      {
        id: "nb-conn", label: "Connections", icon: Cable,
        children: [
          { label: "Cables", path: nb("dcim", "cables") },
          { label: "Wireless links", path: nb("wireless", "wireless-links") },
        ],
      },
      {
        id: "nb-wifi", label: "Wireless", icon: Wifi,
        children: [
          { label: "Wireless LANs", path: nb("wireless", "wireless-lans") },
          { label: "Wireless LAN groups", path: nb("wireless", "wireless-lan-groups") },
        ],
      },
      {
        id: "nb-ipam", label: "IPAM", icon: Database,
        children: [
          { label: "IP addresses", path: nb("ipam", "ip-addresses") },
          { label: "Prefixes", path: nb("ipam", "prefixes") },
          { label: "IP ranges", path: nb("ipam", "ip-ranges") },
          { label: "VLANs", path: nb("ipam", "vlans") },
          { label: "VLAN groups", path: nb("ipam", "vlan-groups") },
          { label: "VRFs", path: nb("ipam", "vrfs") },
          { label: "ASNs", path: nb("ipam", "asns") },
          { label: "Services", path: nb("ipam", "services") },
        ],
      },
      {
        id: "nb-vpn", label: "VPN", icon: Waypoints,
        children: [
          { label: "Tunnels", path: nb("vpn", "tunnels") },
          { label: "L2VPNs", path: nb("vpn", "l2vpns") },
        ],
      },
      {
        id: "nb-circuits", label: "Circuits", icon: Route,
        children: [
          { label: "Circuits", path: nb("circuits", "circuits") },
          { label: "Providers", path: nb("circuits", "providers") },
        ],
      },
      { label: "All NetBox objects", path: "/netbox", icon: AppWindow },
    ],
  },
  {
    id: "admin", label: "Administration", icon: Settings,
    children: [
      { heading: "Access" },
      { label: "Technicians", path: "/admin/users", icon: Users, admin: true, keywords: "users staff accounts client access password two-factor 2fa totp reset disable sign-in" },
      { label: "Roles", path: "/admin/roles", icon: ShieldCheck, admin: true, keywords: "permissions read-only access rights" },
      { label: "Single sign-on", path: "/admin/sso", icon: KeyRound, admin: true, keywords: "sso oidc entra okta login" },
      { label: "API keys", path: "/admin/api-keys", icon: KeySquare, admin: true, keywords: "api tokens integrations automation rest" },
      { heading: "Devices" },
      { label: "Remote access", path: "/admin/remote-access", icon: ScreenShare, admin: true, keywords: "itkj remote control relay rendezvous server key" },
      { label: "Code signing", path: "/admin/code-signing", icon: Signature, admin: true, keywords: "certificates authenticode timestamp azure artifact signing trusted signing publishers" },
      { label: "Agent updates", path: "/admin/agent-updates", icon: CircleFadingArrowUp, perm: "devices.view",
        keywords: "rollout pilot version automatic agent updates agent builds old builds keep builds cleanup delete superseded failed updates update automatically build files tray history upload" },
      // Enrollment tokens are retiring (install commands use deployment IDs); listed so old ones can still be revoked.
      { label: "Enrollment tokens", path: "/admin/installers", icon: KeyRound, perm: "devices.view", searchOnly: true,
        keywords: "agent installers install tokens revoke old installer deployment enrollment commands" },
      { label: "Chocolatey packages", path: "/admin/packages", icon: PackageCheck, admin: true,
        keywords: "software catalog choco install chocolatey for business c4b license package sources repository feed community internal" },
      { label: "Policy templates", path: "/admin/policy-templates", icon: LibraryBig, admin: true,
        keywords: "group policy gpo admx adml administrative templates policydefinitions import settings configurations" },
      { label: "Backup monitoring", path: "/admin/backups", icon: DatabaseBackup, admin: true, keywords: "backups snmp traps trap receiver email address monitor defaults alert severity tickets shared backup new time zone" },
      // The kill switches live on the workspaces page (one place to change them); this is the Administration way in.
      { label: "Ghost Shell", path: "/ghost-workspaces", icon: Ghost, admin: true, keywords: "kill switch host tools terminal ghost shell settings" },
      { heading: "Service desk" },
      { label: "Ticket email", path: "/admin/ticket-email", icon: Mail, admin: true, keywords: "mailbox imap graph notifications signature sender watchers" },
      { label: "Client portal", path: "/admin/portal", icon: Globe, admin: true, keywords: "customer self-service welcome",
        single: { label: "Self-service portal", keywords: "employee portal self-service welcome tickets articles" } },
      { label: "SLAs", path: "/admin/sla", icon: Gauge, admin: true,
        keywords: "service level business hours calendars holidays timezone time zone priority response resolution escalation targets" },
      { label: "Work types", path: "/admin/work-types", icon: Timer, admin: true, keywords: "rates time billing labor" },
      { label: "Canned replies", path: "/admin/canned-replies", icon: MessageSquareText, perm: "tickets.edit",
        keywords: "templates reply templates canned responses saved replies snippets macros placeholders" },
      { label: "Ticket and contact fields", path: "/custom-fields?entity=ticket", icon: ListPlus, admin: true, keywords: "custom fields required ticket contact" },
      { label: "Ticket auto-close", path: "/admin/settings?tab=tickets", icon: Ticket, admin: true, searchOnly: true, keywords: "auto close resolved tickets settings" },
      { label: "Ticket categories", path: "/admin/settings?tab=tickets", icon: Ticket, admin: true, searchOnly: true, keywords: "tickets categories category types lookup list settings" },
      { label: "Working day", path: "/admin/settings?tab=tickets", icon: Timer, admin: true, searchOnly: true, keywords: "working day work day hours utilization time tracking report tickets settings" },
      { label: "Signing out after inactivity", path: "/admin/settings?tab=sign-in", icon: Timer, admin: true, searchOnly: true, keywords: "session timeout logout log out sign out idle inactivity hours stay signed in" },
      { heading: "Billing", singleHeading: "Purchasing" },
      { label: "Receivables settings", path: "/admin/billing/receivables", icon: CreditCard, admin: true, msp: true,
        keywords: "ar accounts receivable billing settings invoices quotes invoice number numbering prefix footer currency net days payment terms hourly rate time increment rounding labor tax rates markup materials stripe online payments card fee surcharge processing fee ach bank payments invoice email quote email wording template" },
      { label: "Tax rates", path: "/products?tab=tax-rates", icon: Receipt, perm: "billing.view", keywords: "sales tax vat gst billing settings", msp: true },
      { label: "Payables settings", path: "/admin/billing/payables", icon: ShoppingCart, admin: true,
        keywords: "ap accounts payable billing settings purchases purchase orders po prefix numbering payment methods company cards bank accounts paid with vendors", single: { label: "Purchase settings" } },
      { label: "Vendors", path: "/admin/vendors", icon: Truck, perm: "docs.view", keywords: "suppliers distributors registrars",
        single: { label: "Suppliers", keywords: "vendors suppliers distributors registrars purchasing" } },
      { label: "Accounting", path: "/admin/accounting", icon: BookOpenCheck, admin: true, keywords: "quickbooks desktop online xero qbo qbd web connector sync mapping chart of accounts income items tax codes customers bookkeeping", msp: true },
      { heading: "System" },
      { label: "Server health", path: "/admin/server-health", icon: Server, admin: true,
        keywords: "health status cpu load memory ram disk space free disk full storage volume uptime database size postgres connections data folder docker container performance slow" },
      { label: "NetBox integration", path: "/admin/netbox", icon: Plug, admin: true, keywords: "ipam dcim tenants tenant mapping link sync import export api token infrastructure" },
      { label: "Alert notifications", path: "/admin/notifications", icon: BellRing, admin: true, keywords: "alerts email teams slack webhook channels" },
      { label: "Settings", path: "/admin/settings", icon: Settings, admin: true,
        keywords: "company support phone address tray time zone timezone logo branding mode single company msp managed service provider clients device folders" },
      { label: "Operating mode (MSP or single company)", path: "/admin/settings?tab=mode", icon: Building2, admin: true, searchOnly: true,
        keywords: "mode single company internal it msp managed service provider clients billing turn off hide operating" },
      { label: "Default device folders", path: "/admin/settings?tab=device-folders", icon: Folder, admin: true, searchOnly: true,
        keywords: "device folders template default folder structure new clients policies auto place enroll class workstations servers" },
      { label: "IT folder", path: "/admin/settings?tab=it-folder", icon: FolderLock, admin: true, searchOnly: true,
        keywords: "it folder library folder programdata itkj locked folder tools logs file library devices path" },
      { label: "VirusTotal", path: "/admin/settings?tab=virustotal", icon: ShieldUser, admin: true, searchOnly: true,
        keywords: "virustotal reputation hash lookup api key admin access jit malware" },
      { label: "Company logo", path: "/admin/settings?tab=company", icon: Settings, admin: true, searchOnly: true, keywords: "logo branding image brand company settings" },
      { label: "Outgoing email (SMTP)", path: "/admin/settings?tab=email", icon: Mail, admin: true, searchOnly: true, keywords: "smtp mail email server sender settings" },
      // Ticket, invoice, quote, portal, and alert email: not only the service desk's, so it sits with the system settings.
      { label: "Email templates", path: "/admin/email-templates", icon: Mails, admin: true,
        keywords: "email wording subject body message notification invoice quote receipt portal invitation sign-in link alert customize text" },
      { label: "Certificates on internal hosts", path: "/admin/settings?tab=documentation", icon: Lock, admin: true, searchOnly: true,
        keywords: "certificate check fetch read internal private network address lan intranet ssl tls documentation" },
      { label: "Data retention", path: "/admin/settings?tab=retention", icon: History, admin: true, searchOnly: true,
        keywords: "retention purge history cleanup delete old records keep metrics activity jobs alerts backups desktop previews email log audit log storage database size" },
      { label: "HTTPS", path: "/admin/https", icon: Lock, admin: true,
        keywords: "https ssl tls certificate lets encrypt acme cloudflare dns domain host name server address hsts secure padlock" },
      { label: "Server updates", path: "/admin/updates", icon: CloudDownload, admin: true, keywords: "upgrade version release maintenance mode backup github channel beta" },
      { label: "Server backups", path: "/admin/server-backups", icon: Archive, admin: true,
        keywords: "backup back up now database pg_dump schedule daily weekly monthly retention pin test restore master key disaster recovery" },
      { label: "Audit log", path: "/admin/audit", icon: ScrollText },
    ],
  },
];

/**
 * The menu for an operating mode. MSP mode is NAV as written; single company mode drops MSP-only entries (and
 * sections or headings left empty) and applies each entry's single company label.
 */
export function navFor(single: boolean): NavSection[] {
  if (!single) return NAV;
  const leaf = (l: NavLeaf): NavLeaf => ({ ...l, ...l.single });
  const sections: NavSection[] = [];
  for (const s of NAV) {
    if (s.msp) continue;
    const children = s.children?.flatMap((n): NavNode[] => {
      if ("heading" in n) return [{ heading: n.singleHeading ?? n.heading }];
      if ("children" in n) {
        const kept = n.children.filter((c) => !c.msp).map(leaf);
        return kept.length ? [{ ...n, children: kept }] : [];
      }
      return n.msp ? [] : [leaf(n)];
    });
    // Headings with nothing under them go; so does a section left with no entries.
    const pruned = children?.filter((n, i) => !("heading" in n) || (i + 1 < children.length && !("heading" in children[i + 1])));
    if (pruned && !pruned.length) continue;
    sections.push({ ...s, ...s.single, children: pruned });
  }
  return sections;
}
