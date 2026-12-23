package rmm

import (
	"bytes"
	"encoding/json"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// asrRule is one Microsoft Defender attack surface reduction rule. The list follows Microsoft's ASR rules
// reference (learn.microsoft.com/defender-endpoint/attack-surface-reduction-rules-reference).
type asrRule struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Category    string `json:"category"`
	// Standard marks Microsoft's "standard protection" rules: low-noise rules it recommends enabling everywhere.
	Standard bool `json:"standard"`
	// WarnSupported is false for the rules where Defender does not offer warn mode.
	WarnSupported bool `json:"warn_supported"`
	// Note is a caution shown beside the rule.
	Note string `json:"note,omitempty"`
}

var asrCatalog = []asrRule{
	{"56a863a9-875e-4185-98a7-b882c64b5ce5", "Block abuse of exploited vulnerable signed drivers",
		"Stops applications from writing a vulnerable signed driver to disk, a common way to gain kernel access.", "System", true, true, ""},
	{"9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "Block credential stealing from the Windows local security authority subsystem",
		"Blocks untrusted processes from reading credentials out of lsass.exe.", "Credentials", true, false,
		"Not needed when LSA protection with Credential Guard is enabled."},
	{"e6db77e5-3df2-4cf1-b95a-636979351e5b", "Block persistence through WMI event subscription",
		"Prevents malware from using WMI event subscriptions to stay on a device.", "System", true, true,
		"Not supported on Windows Server 2016 and 2012 R2."},
	{"7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "Block Adobe Reader from creating child processes",
		"Stops Adobe Reader from launching other processes, a route used by malicious PDFs.", "Applications", false, true, ""},
	{"d4f940ab-401b-4efc-aadc-ad5f3c50688a", "Block all Office applications from creating child processes",
		"Stops Word, Excel, PowerPoint, OneNote, and Access from launching other processes.", "Office", false, true,
		"Some line-of-business add-ins launch helper processes; try audit mode first."},
	{"be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "Block executable content from email client and webmail",
		"Blocks executables and scripts opened from Outlook and common webmail sites.", "Email", false, true, ""},
	{"01443614-cd74-433a-b99e-2ecdc07bfc25", "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
		"Blocks executables that Microsoft's cloud has rarely or never seen. Requires cloud-delivered protection.", "Executables", false, true,
		"Can block in-house or newly compiled software; try audit mode first."},
	{"5beb7efe-fd9a-4556-801d-275e5ffc04cc", "Block execution of potentially obfuscated scripts",
		"Detects and blocks scripts that look deliberately obfuscated.", "Scripts", false, true, ""},
	{"d3e037e1-3eb8-44c8-a917-57927947596d", "Block JavaScript or VBScript from launching downloaded executable content",
		"Stops scripts from launching executables downloaded from the internet.", "Scripts", false, true,
		"Not supported on Windows Server 2016 and 2012 R2."},
	{"3b576869-a4ec-4529-8536-b80a7769e899", "Block Office applications from creating executable content",
		"Stops Office applications from writing executable files to disk.", "Office", false, true, ""},
	{"75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "Block Office applications from injecting code into other processes",
		"Blocks code injection from Office applications into other processes.", "Office", false, false, ""},
	{"26190899-1602-49e8-8b27-eb1d0a1ce869", "Block Office communication application from creating child processes",
		"Stops Outlook from launching other processes.", "Office", false, true, ""},
	{"d1e49aac-8f56-4280-b9ba-993a6d77406c", "Block process creations originating from PSExec and WMI commands",
		"Blocks processes started through PsExec or WMI, which attackers use to move between machines.", "Remote execution", false, true,
		"Breaks management tools that rely on WMI or PsExec, including Configuration Manager; try audit mode first."},
	{"33ddedf1-c6e0-47cb-833e-de6133960387", "Block rebooting machine in Safe Mode",
		"Prevents commands that restart Windows into Safe Mode, where security products do not run.", "System", false, true, ""},
	{"b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "Block untrusted and unsigned processes that run from USB",
		"Blocks unsigned or untrusted executables launched from removable drives.", "Devices", false, true, ""},
	{"c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "Block use of copied or impersonated system tools",
		"Blocks executables that are copies or imitations of Windows system tools.", "System", false, true, ""},
	{"a8f5898e-1dc8-49a9-9878-85004b8a61e6", "Block Webshell creation for Servers",
		"Blocks web shell script creation on servers.", "Servers", false, true,
		"Applies to servers (Exchange role on Windows Server 2016 and 2019)."},
	{"92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "Block Win32 API calls from Office macros",
		"Stops VBA macros from calling Win32 APIs.", "Office", false, true, ""},
	{"c1db55ab-c21a-4637-bb3f-a12568109d35", "Use advanced protection against ransomware",
		"Uses cloud heuristics to block files that resemble ransomware. Requires cloud-delivered protection.", "Ransomware", false, true, ""},
}

var (
	guidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	asrModes = map[string]bool{"block": true, "audit": true, "warn": true, "off": true}
	asrByID  = func() map[string]asrRule {
		m := make(map[string]asrRule, len(asrCatalog))
		for _, r := range asrCatalog {
			m[r.ID] = r
		}
		return m
	}()
)

// validateASR checks an asr_rules map: lowercase GUID keys, known modes, and no warn mode where Defender
// does not support it. GUIDs outside the catalog are allowed because Microsoft adds rules over time.
func validateASR(rules map[string]string) error {
	for id, mode := range rules {
		if !guidRe.MatchString(id) {
			return httpx.BadRequest("attack surface reduction rule ids must be lowercase GUIDs: " + id)
		}
		if !asrModes[mode] {
			return httpx.BadRequest("attack surface reduction rule mode must be block, audit, warn, or off")
		}
		if r, ok := asrByID[id]; ok && mode == "warn" && !r.WarnSupported {
			return httpx.BadRequest("warn mode is not available for the rule \"" + r.Name + "\"")
		}
	}
	return nil
}

// GET /rmm/asr-rules: the rule catalog for the policy editor and the device Antivirus tab.
func (m *module) listASRRules(w http.ResponseWriter, r *http.Request) error {
	httpx.OK(w, httpx.List{Items: asrCatalog, Total: int64(len(asrCatalog))})
	return nil
}

// allowedOverrideSections are the policy sections a device may override on its own.
var allowedOverrideSections = map[string]bool{"antivirus": true, "lockdown": true, "tray": true, "agent": true, "patching": true, "third_party": true, "agent_update": true,
	"configurations": true}

// validateOverrides checks a device's policy_overrides document.
func (m *module) validateOverrides(o map[string]any) error {
	for k := range o {
		if !allowedOverrideSections[k] {
			names := make([]string, 0, len(allowedOverrideSections))
			for n := range allowedOverrideSections {
				names = append(names, n)
			}
			sort.Strings(names)
			return httpx.BadRequest("devices can override only these policy sections: " + strings.Join(names, ", "))
		}
	}
	return m.validatePolicyConfig(o)
}

// checkOverridePermission lets devices.manage change a device's ASR rule and agent update overrides (what the
// device page edits). Anything else a device can override (Defender exclusions and settings, the lockdown allow list,
// tray, agent settings such as recovery key escrow, patching) weakens or redirects protection the policies set, so
// changing it needs the policy permission, automation.edit. Unchanged parts sent back with the whole object pass.
func (m *module) checkOverridePermission(r *http.Request, deviceID int64, next map[string]any) error {
	u := auth.From(r.Context())
	if u == nil || u.Can("automation.edit") {
		return nil
	}
	var raw []byte
	if err := m.a.DB.QueryRow(r.Context(), `select coalesce(policy_overrides, '{}'::jsonb) from devices where id = $1`, deviceID).Scan(&raw); err != nil {
		return err
	}
	var cur map[string]any
	_ = json.Unmarshal(raw, &cur)
	before, _ := json.Marshal(guardedOverrides(cur))
	after, _ := json.Marshal(guardedOverrides(next))
	if !bytes.Equal(before, after) {
		return httpx.Forbidden("overriding this device's antivirus, lockdown, tray, agent, or patching settings needs the Edit automation permission; " +
			"ASR rules and agent updates can be changed with Manage devices")
	}
	return nil
}

// guardedOverrides is the part of a device's overrides that needs automation.edit to change.
func guardedOverrides(o map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range o {
		switch k {
		case "agent_update":
			continue
		case "antivirus":
			if av, ok := v.(map[string]any); ok {
				rest := map[string]any{}
				for ak, av := range av {
					if ak != "asr_rules" {
						rest[ak] = av
					}
				}
				v = rest
			}
		}
		out[k] = v
	}
	return pruneEmpty(out)
}

// pruneEmpty drops empty objects so clearing the last override leaves no hollow sections behind.
func pruneEmpty(m map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range m {
		if child, ok := v.(map[string]any); ok {
			child = pruneEmpty(child)
			if len(child) == 0 {
				continue
			}
			v = child
		}
		out[k] = v
	}
	return out
}
