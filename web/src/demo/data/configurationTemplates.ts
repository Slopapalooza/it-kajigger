// The starting points for a new configuration, as GET /rmm/configuration-templates answers them
// (server/internal/rmm/configurations_templates.go).

import type { ConfigTemplate } from "@/lib/configurations";

export const configurationTemplates: ConfigTemplate[] = [
  {
    id: "workstation-security", name: "Workstation security", device_class: "workstation",
    description: "BitLocker, Windows Firewall, screen lock, passwords and lockout, and the common ways into a Windows PC closed.",
    notes: [
      "BitLocker turns on by itself on every device that is ready for it. Its recovery key is stored here first.",
      "Turning off SMB1 stops scan-to-folder on old copiers that only speak SMB1.",
      "The password and lockout rules are for local accounts. A device that joined a domain keeps its domain's rules.",
    ],
    parts: [
      { type: "bitlocker", label: "BitLocker", settings: {"method": "XtsAes256", "used_space_only": true} },
      { type: "firewall_profiles", label: "Windows Firewall", settings: {"block_inbound": true, "profiles": ["domain", "private", "public"]} },
      { type: "hardening", label: "Security hardening", settings: {"autorun_off": true, "llmnr_off": true, "netbios_off": true, "remote_assistance_off": true, "smb1_off": true, "wdigest_off": true} },
      { type: "screen_lock", label: "Screen lock and sign-in", settings: {"inactivity_lock_minutes": 15} },
      { type: "password_policy", label: "Password policy", settings: {"complexity": true, "history": 24, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15, "lockout_threshold": 10, "min_length": 14, "on_domain": "skip"} },
      { type: "local_accounts", label: "Local accounts", settings: {"guest": {"disabled": true}} },
    ],
  },
  {
    id: "server-security", name: "Server security", device_class: "server",
    description: "Windows Firewall on, old protocols off, Remote Desktop only with Network Level Authentication, and PowerShell logging.",
    notes: [
      "SMB signing is required. Old NAS devices, copiers, and programs that cannot sign stop reaching the server's shares.",
      "Inbound connections without a firewall rule are blocked. Check that every service on the server has its rule first.",
      "PowerShell logging makes script contents readable to the server's administrators, with any password in them.",
      "BitLocker is not included: servers often need a restart plan and a key at the console. Add it where it fits.",
    ],
    parts: [
      { type: "firewall_profiles", label: "Windows Firewall", settings: {"block_inbound": true, "profiles": ["domain", "private", "public"]} },
      { type: "hardening", label: "Security hardening", settings: {"autorun_off": true, "llmnr_off": true, "ps_script_block_logging": true, "remote_assistance_off": true, "smb1_off": true, "smb_signing_required": true, "wdigest_off": true} },
      { type: "remote_desktop", label: "Remote Desktop", settings: {"nla_required": true} },
      { type: "password_policy", label: "Password policy", settings: {"complexity": true, "history": 24, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15, "lockout_threshold": 10, "min_length": 14, "on_domain": "skip"} },
      { type: "local_accounts", label: "Local accounts", settings: {"guest": {"disabled": true}} },
    ],
  },
  {
    id: "browser-office-security", name: "Browser and Office security", device_class: "workstation",
    description: "Dangerous sites and downloads blocked, no website notifications, and no macros in files from the internet.",
    notes: [
      "Users can no longer allow notifications from any website, web versions of chat and calendar apps included.",
      "Office files with macros from the internet or email open without them. Unblock a file in its properties to use its macros.",
    ],
    parts: [
      { type: "browser", label: "Chrome and Edge", settings: {"browsers": ["chrome", "edge"], "policies": [{"browsers": ["chrome"], "level": "mandatory", "name": "SafeBrowsingProtectionLevel", "value": 1}, {"browsers": ["edge"], "level": "mandatory", "name": "SmartScreenEnabled", "value": true}, {"browsers": ["edge"], "level": "mandatory", "name": "PreventSmartScreenPromptOverride", "value": true}, {"level": "mandatory", "name": "DownloadRestrictions", "value": 1}, {"level": "mandatory", "name": "DefaultNotificationsSetting", "value": 2}]} },
      { type: "office", label: "Office security", settings: {"apps": ["word", "excel", "powerpoint"], "block_internet_macros": true, "protected_view": {"attachments": true, "internet_files": true, "unsafe_locations": true}, "skip_admins": false, "vba_warnings": "disable_with_notification"} },
    ],
  },
  {
    id: "clean-desktop", name: "Clean desktop", device_class: "workstation",
    description: "A quieter taskbar and File Explorer, file name extensions shown, and Windows' own ads and suggestions off.",
    notes: [
      "The taskbar and File Explorer settings are set once per user, who can change them afterward.",
      "Windows honors turning off consumer features only on Enterprise and Education.",
    ],
    parts: [
      { type: "taskbar", label: "Taskbar and Start", settings: {"skip_admins": false, "values": {"search": {"mode": "once", "value": "icon"}, "task_view": {"mode": "once", "value": false}, "widgets": {"mode": "once", "value": false}}} },
      { type: "explorer", label: "File Explorer", settings: {"skip_admins": false, "values": {"file_extensions": {"mode": "once", "value": true}, "launch_to": {"mode": "once", "value": "this_pc"}}} },
      { type: "restrictions", label: "Restrictions and privacy", settings: {"activity_history": "off", "advertising_id": "off", "consumer_features": "off"} },
    ],
  },
];
