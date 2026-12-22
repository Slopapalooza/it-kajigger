package rmm

// Starting points for a new configuration: sets of parts a technician reviews and changes before saving. They are copied
// into the new configuration, so a later change to a starting point changes nothing that exists. Each one passes the
// same checks as a request (configurations_templates_test.go).

import (
	"encoding/json"
	"net/http"

	"kajigger/internal/httpx"
)

type cfgTemplatePart struct {
	Type     string          `json:"type"`
	Label    string          `json:"label"`
	Settings json.RawMessage `json:"settings"`
}

type cfgTemplate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	DeviceClass string `json:"device_class"`
	// Notes are what to know before using it: what may stop working, and what each point needs.
	Notes []string          `json:"notes"`
	Parts []cfgTemplatePart `json:"parts"`
}

func tplPart(typ, settings string) cfgTemplatePart {
	return cfgTemplatePart{Type: typ, Settings: json.RawMessage(settings)}
}

var cfgTemplates = []cfgTemplate{
	{
		ID: "workstation-security", Name: "Workstation security", DeviceClass: "workstation",
		Description: "BitLocker, Windows Firewall, screen lock, passwords and lockout, and the common ways into a Windows PC closed.",
		Notes: []string{
			"BitLocker turns on by itself on every device that is ready for it. Its recovery key is stored here first.",
			"Turning off SMB1 stops scan-to-folder on old copiers that only speak SMB1.",
			"The password and lockout rules are for local accounts. A device that joined a domain keeps its domain's rules.",
		},
		Parts: []cfgTemplatePart{
			tplPart("bitlocker", `{"method": "XtsAes256", "used_space_only": true}`),
			tplPart("firewall_profiles", `{"profiles": ["domain", "private", "public"], "block_inbound": true}`),
			tplPart("hardening", `{"smb1_off": true, "llmnr_off": true, "netbios_off": true, "wdigest_off": true, "autorun_off": true, "remote_assistance_off": true}`),
			tplPart("screen_lock", `{"inactivity_lock_minutes": 15}`),
			tplPart("password_policy", `{"min_length": 14, "complexity": true, "history": 24, "lockout_threshold": 10, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15}`),
			tplPart("local_accounts", `{"guest": {"disabled": true}}`),
		},
	},
	{
		ID: "server-security", Name: "Server security", DeviceClass: "server",
		Description: "Windows Firewall on, old protocols off, Remote Desktop only with Network Level Authentication, and PowerShell logging.",
		Notes: []string{
			"SMB signing is required. Old NAS devices, copiers, and programs that cannot sign stop reaching the server's shares.",
			"Inbound connections without a firewall rule are blocked. Check that every service on the server has its rule first.",
			"PowerShell logging makes script contents readable to the server's administrators, with any password in them.",
			"BitLocker is not included: servers often need a restart plan and a key at the console. Add it where it fits.",
		},
		Parts: []cfgTemplatePart{
			tplPart("firewall_profiles", `{"profiles": ["domain", "private", "public"], "block_inbound": true}`),
			tplPart("hardening", `{"smb1_off": true, "smb_signing_required": true, "llmnr_off": true, "wdigest_off": true, "autorun_off": true, "remote_assistance_off": true, "ps_script_block_logging": true}`),
			tplPart("remote_desktop", `{"nla_required": true}`),
			tplPart("password_policy", `{"min_length": 14, "complexity": true, "history": 24, "lockout_threshold": 10, "lockout_duration_minutes": 15, "lockout_reset_minutes": 15}`),
			tplPart("local_accounts", `{"guest": {"disabled": true}}`),
		},
	},
	{
		ID: "browser-office-security", Name: "Browser and Office security", DeviceClass: "workstation",
		Description: "Dangerous sites and downloads blocked, no website notifications, and no macros in files from the internet.",
		Notes: []string{
			"Users can no longer allow notifications from any website, web versions of chat and calendar apps included.",
			"Office files with macros from the internet or email open without them. Unblock a file in its properties to use its macros.",
		},
		Parts: []cfgTemplatePart{
			tplPart("browser", `{"browsers": ["chrome", "edge"], "policies": [
				{"name": "SafeBrowsingProtectionLevel", "value": 1, "browsers": ["chrome"]},
				{"name": "SmartScreenEnabled", "value": true, "browsers": ["edge"]},
				{"name": "PreventSmartScreenPromptOverride", "value": true, "browsers": ["edge"]},
				{"name": "DownloadRestrictions", "value": 1},
				{"name": "DefaultNotificationsSetting", "value": 2}]}`),
			tplPart("office", `{"block_internet_macros": true, "vba_warnings": "disable_with_notification",
				"protected_view": {"internet_files": true, "attachments": true, "unsafe_locations": true}}`),
		},
	},
	{
		ID: "clean-desktop", Name: "Clean desktop", DeviceClass: "workstation",
		Description: "A quieter taskbar and File Explorer, file name extensions shown, and Windows' own ads and suggestions off.",
		Notes: []string{
			"The taskbar and File Explorer settings are set once per user, who can change them afterward.",
			"Windows honors turning off consumer features only on Enterprise and Education.",
		},
		Parts: []cfgTemplatePart{
			tplPart("taskbar", `{"values": {"search": {"value": "icon"}, "task_view": {"value": false}, "widgets": {"value": false}}}`),
			tplPart("explorer", `{"values": {"file_extensions": {"value": true}, "launch_to": {"value": "this_pc"}}}`),
			tplPart("restrictions", `{"consumer_features": "off", "advertising_id": "off", "activity_history": "off"}`),
		},
	},
}

// GET /rmm/configuration-templates
func (m *module) listConfigurationTemplates(w http.ResponseWriter, _ *http.Request) error {
	items := make([]cfgTemplate, len(cfgTemplates))
	for i, t := range cfgTemplates {
		parts := make([]cfgTemplatePart, len(t.Parts))
		for j, p := range t.Parts {
			// As a saved part has them: defaults filled in.
			settings, err := normalizeSettings(cfgTypes[p.Type], p.Settings)
			if err != nil {
				return err
			}
			b, err := json.Marshal(settings)
			if err != nil {
				return err
			}
			parts[j] = cfgTemplatePart{Type: p.Type, Label: partLabel(p.Type, settings), Settings: b}
		}
		t.Parts = parts
		items[i] = t
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}
