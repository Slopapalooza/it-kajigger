package rmm

// Stage 2 configuration types (docs/agent-protocol.md sections 16.5 to 16.17): time, registry values, check-and-fix
// scripts, power, screen lock, wallpaper, local accounts, File Explorer, security hardening, restrictions, password
// policy, and Windows features and services. In these types an absent or null optional field means "leave it alone",
// unknown fields are refused, and at least one optional field must be set. None has a secret. The agent checks the
// same rules again.

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func init() {
	for _, t := range []*cfgType{
		{Name: "time", Label: "Time and time zone", Scope: "machine", normalize: normalizeTime, keys: timeKeys},
		{Name: "registry", Label: "Registry values", Multiple: true, normalize: normalizeRegistry, keys: registryKeys,
			scopeOf: func(s map[string]any) string {
				return map[bool]string{true: "user", false: "machine"}[s["hive"] == "user"]
			}},
		{Name: "script", Label: "Check and fix script", Multiple: true, normalize: normalizeScript, keys: func(map[string]any) []string { return nil },
			scopeOf: func(s map[string]any) string {
				return map[bool]string{true: "user", false: "machine"}[s["run_as"] == "user"]
			}},
		{Name: "power", Label: "Power", Scope: "machine", normalize: normalizePower, keys: powerKeys},
		{Name: "screen_lock", Label: "Screen lock and sign-in", Scope: "machine", normalize: normalizeScreenLock, keys: screenLockKeys},
		{Name: "wallpaper", Label: "Desktop and lock screen", normalize: normalizeWallpaper, keys: wallpaperKeys,
			scopeOf: func(s map[string]any) string {
				return map[bool]string{true: "user", false: "machine"}[s["desktop"] != nil]
			}},
		{Name: "local_accounts", Label: "Local accounts", Scope: "machine", normalize: normalizeLocalAccounts, keys: localAccountsKeys},
		{Name: "explorer", Label: "File Explorer", Scope: "user", normalize: normalizeExplorer, keys: explorerKeys},
		{Name: "hardening", Label: "Security hardening", Scope: "machine", normalize: normalizeHardening, keys: hardeningKeys},
		{Name: "restrictions", Label: "Restrictions and privacy", Scope: "machine", normalize: normalizeRestrictions, keys: restrictionsKeys},
		{Name: "password_policy", Label: "Password policy", Scope: "machine", normalize: normalizePasswordPolicy, keys: passwordPolicyKeys},
		{Name: "features_services", Label: "Features and services", Scope: "machine", normalize: normalizeFeaturesServices, keys: featuresServicesKeys},
	} {
		t.Stage = 2
		cfgTypes[t.Name] = t
	}
}

// ---------------------------------------------------------------- shared helpers

// atLeastOne refuses a stage 2 part that sets nothing.
func atLeastOne(out map[string]any) error {
	if len(out) == 0 {
		return settingErr("settings", "set at least one setting")
	}
	return nil
}

func oneOf(field string, v *string, allowed ...string) (string, error) {
	if v == nil || !slices.Contains(allowed, *v) {
		return "", settingErr(field, "must be %s", cfgOrList(allowed))
	}
	return *v, nil
}

func cfgOrList(items []string) string {
	switch len(items) {
	case 1:
		return items[0]
	case 2:
		return items[0] + " or " + items[1]
	}
	return strings.Join(items[:len(items)-1], ", ") + ", or " + items[len(items)-1]
}

func intIn(field string, v *int, lo, hi int) (int, error) {
	if v == nil || *v < lo || *v > hi {
		return 0, settingErr(field, "a whole number from %d to %d", lo, hi)
	}
	return *v, nil
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

// userValue is a value of a user-scope type: { value, mode } (16.4, 16.5).
type userValue struct {
	Value json.RawMessage `json:"value"`
	Mode  string          `json:"mode"`
}

// normalizeUserValues checks a values map of a user-scope type: table gives each key's choices (nil = true/false).
// A null entry is left out (left alone).
func normalizeUserValues(values map[string]*userValue, table map[string][]string) (map[string]any, error) {
	out := map[string]any{}
	for k, v := range values {
		field := "settings.values." + k
		allowed, known := table[k]
		if !known {
			return nil, settingErr(field, "unknown setting")
		}
		if v == nil {
			continue
		}
		mode := v.Mode
		if mode == "" {
			mode = "once"
		}
		if mode != "once" && mode != "enforce" {
			return nil, settingErr(field+".mode", "must be once or enforce")
		}
		raw := strings.TrimSpace(string(v.Value))
		var val any
		if allowed == nil {
			var b bool
			if raw == "" || raw == "null" || json.Unmarshal(v.Value, &b) != nil {
				return nil, settingErr(field+".value", "must be true or false")
			}
			val = b
		} else {
			var s string
			if json.Unmarshal(v.Value, &s) != nil || !slices.Contains(allowed, s) {
				return nil, settingErr(field+".value", "must be %s", cfgOrList(allowed))
			}
			val = s
		}
		out[k] = map[string]any{"value": val, "mode": mode}
	}
	if len(out) == 0 {
		return nil, settingErr("settings.values", "set at least one value")
	}
	return out, nil
}

// prefixedKeys turns the keys of a settings object into conflict keys.
func prefixedKeys(prefix string, m map[string]any, except ...string) []string {
	var out []string
	for k := range m {
		if !slices.Contains(except, k) {
			out = append(out, prefix+k)
		}
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- time (16.6)

var tzIDPattern = regexp.MustCompile(`^[A-Za-z0-9 .+\-()]{1,128}$`)

// validHost: a DNS host name (at most 253 characters, RFC 1123 labels) or an IPv4 or IPv6 address.
func validHost(s string) bool {
	if net.ParseIP(s) != nil {
		return true
	}
	if s == "" || len(s) > 253 {
		return false
	}
	for _, label := range strings.Split(s, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

func normalizeTime(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		TimeZone          *string `json:"time_zone"`
		AutomaticTimeZone *bool   `json:"automatic_time_zone"`
		NTP               *struct {
			Servers         []string `json:"servers"`
			IntervalMinutes *int     `json:"interval_minutes"`
			OnDomain        *string  `json:"on_domain"`
		} `json:"ntp"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if in.TimeZone != nil {
		if !tzIDPattern.MatchString(*in.TimeZone) || !windowsTimeZones[*in.TimeZone] {
			return nil, settingErr("settings.time_zone", "%q is not a Windows time zone ID", *in.TimeZone)
		}
		out["time_zone"] = *in.TimeZone
	}
	if in.AutomaticTimeZone != nil {
		if *in.AutomaticTimeZone && in.TimeZone != nil {
			return nil, settingErr("settings.automatic_time_zone", "cannot be true together with time_zone")
		}
		out["automatic_time_zone"] = *in.AutomaticTimeZone
	}
	if in.NTP != nil {
		n := len(in.NTP.Servers)
		if n < 1 || n > 5 {
			return nil, settingErr("settings.ntp.servers", "1 to 5 servers")
		}
		seen := map[string]bool{}
		for i, s := range in.NTP.Servers {
			if !validHost(s) {
				return nil, settingErr(fmt.Sprintf("settings.ntp.servers[%d]", i), "a host name or an IP address")
			}
			if seen[strings.ToLower(s)] {
				return nil, settingErr(fmt.Sprintf("settings.ntp.servers[%d]", i), "%s is listed twice", s)
			}
			seen[strings.ToLower(s)] = true
		}
		interval := 60
		if in.NTP.IntervalMinutes != nil {
			v, err := intIn("settings.ntp.interval_minutes", in.NTP.IntervalMinutes, 15, 1440)
			if err != nil {
				return nil, err
			}
			interval = v
		}
		onDomain := "skip"
		if in.NTP.OnDomain != nil {
			v, err := oneOf("settings.ntp.on_domain", in.NTP.OnDomain, "skip", "force")
			if err != nil {
				return nil, err
			}
			onDomain = v
		}
		out["ntp"] = map[string]any{"servers": in.NTP.Servers, "interval_minutes": interval, "on_domain": onDomain}
	}
	return out, atLeastOne(out)
}

func timeKeys(s map[string]any) []string {
	var out []string
	if s["time_zone"] != nil || s["automatic_time_zone"] != nil {
		out = append(out, "time:time_zone")
	}
	if s["ntp"] != nil {
		out = append(out, "time:ntp")
	}
	return out
}

// ---------------------------------------------------------------- registry (16.7)

var cfgRegistryTypes = []string{"sz", "expand_sz", "dword", "qword", "multi_sz", "binary"}

func normalizeRegistry(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Hive       *string `json:"hive"`
		SkipAdmins *bool   `json:"skip_admins"`
		Values     []struct {
			Path   *string         `json:"path"`
			Name   *string         `json:"name"`
			Action *string         `json:"action"`
			Type   *string         `json:"type"`
			Data   json.RawMessage `json:"data"`
			Mode   *string         `json:"mode"`
		} `json:"values"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	hive, err := oneOf("settings.hive", in.Hive, "machine", "user")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"hive": hive}
	if in.SkipAdmins != nil {
		if hive != "user" {
			return nil, settingErr("settings.skip_admins", "only with hive user")
		}
		out["skip_admins"] = *in.SkipAdmins
	} else if hive == "user" {
		out["skip_admins"] = false
	}
	if len(in.Values) < 1 || len(in.Values) > 100 {
		return nil, settingErr("settings.values", "1 to 100 values")
	}
	seen := map[string]int{}
	values := make([]any, 0, len(in.Values))
	for i, v := range in.Values {
		at := fmt.Sprintf("settings.values[%d]", i)
		if v.Path == nil {
			return nil, settingErr(at+".path", "required")
		}
		if err := checkRegistryPath(hive, *v.Path); err != nil {
			return nil, settingErr(at+".path", "%s", err.Error())
		}
		if v.Name == nil {
			return nil, settingErr(at+".name", `required ("" for the key's default value)`)
		}
		if runeLen(*v.Name) > 255 || strings.ContainsRune(*v.Name, 0) {
			return nil, settingErr(at+".name", "at most 255 characters, no NUL")
		}
		if why := registryRefusal(hive, *v.Path, *v.Name); why != "" {
			return nil, settingErr(at, "%s", why)
		}
		place := strings.ToLower(*v.Path) + "|" + strings.ToLower(*v.Name)
		if j, dup := seen[place]; dup {
			return nil, settingErr(at, "the same value as settings.values[%d]", j)
		}
		seen[place] = i
		entry := map[string]any{"path": *v.Path, "name": *v.Name}
		action := "set"
		if v.Action != nil {
			if action, err = oneOf(at+".action", v.Action, "set", "delete"); err != nil {
				return nil, err
			}
		}
		entry["action"] = action
		hasData := len(v.Data) > 0 && strings.TrimSpace(string(v.Data)) != "null"
		if action == "delete" {
			if v.Type != nil || hasData {
				return nil, settingErr(at, "a value to delete takes no type or data")
			}
		} else {
			typ, err := oneOf(at+".type", v.Type, cfgRegistryTypes...)
			if err != nil {
				return nil, err
			}
			if !hasData {
				return nil, settingErr(at+".data", "required")
			}
			data, err := registryData(typ, v.Data)
			if err != nil {
				return nil, settingErr(at+".data", "%s", err.Error())
			}
			entry["type"], entry["data"] = typ, data
		}
		if v.Mode != nil {
			if hive != "user" {
				return nil, settingErr(at+".mode", "only with hive user (machine values are always enforced)")
			}
			mode, err := oneOf(at+".mode", v.Mode, "once", "enforce")
			if err != nil {
				return nil, err
			}
			entry["mode"] = mode
		} else if hive == "user" {
			entry["mode"] = "once"
		}
		values = append(values, entry)
	}
	out["values"] = values
	return out, nil
}

// registryData checks a value's data for its type and returns it in its stored shape.
func registryData(typ string, raw json.RawMessage) (any, error) {
	text := func(max int) (string, error) {
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return "", fmt.Errorf("must be text")
		}
		if runeLen(s) > max || strings.ContainsRune(s, 0) {
			return "", fmt.Errorf("at most %d characters, no NUL", max)
		}
		return s, nil
	}
	switch typ {
	case "sz", "expand_sz":
		return text(16384)
	case "dword":
		var n json.Number
		if json.Unmarshal(raw, &n) != nil {
			return nil, fmt.Errorf("a whole number from 0 to 4294967295")
		}
		v, err := strconv.ParseUint(n.String(), 10, 32)
		if err != nil {
			return nil, fmt.Errorf("a whole number from 0 to 4294967295")
		}
		return v, nil
	case "qword":
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, fmt.Errorf(`decimal text from "0" to "18446744073709551615"`)
		}
		v, err := strconv.ParseUint(s, 10, 64)
		if err != nil || s == "" || s[0] == '+' {
			return nil, fmt.Errorf(`decimal text from "0" to "18446744073709551615"`)
		}
		return strconv.FormatUint(v, 10), nil
	case "multi_sz":
		var list []string
		if json.Unmarshal(raw, &list) != nil || list == nil {
			return nil, fmt.Errorf("a list of texts")
		}
		if len(list) > 1000 {
			return nil, fmt.Errorf("at most 1,000 texts")
		}
		for i, s := range list {
			if s == "" || runeLen(s) > 16384 || strings.ContainsRune(s, 0) {
				return nil, fmt.Errorf("[%d]: 1 to 16,384 characters, no NUL", i)
			}
		}
		return list, nil
	case "binary":
		var s string
		if json.Unmarshal(raw, &s) != nil || len(s)%2 != 0 || len(s) > 4096 {
			return nil, fmt.Errorf("hex text of even length, at most 4,096 digits")
		}
		if _, err := hex.DecodeString(s); err != nil {
			return nil, fmt.Errorf("hex text of even length, at most 4,096 digits")
		}
		return strings.ToLower(s), nil
	}
	return nil, fmt.Errorf("unknown type")
}

// checkRegistryPath checks a key path below its hive (16.7).
func checkRegistryPath(hive, path string) error {
	if path == "" || utf8.RuneCountInString(path) > 512 {
		return fmt.Errorf("1 to 512 characters")
	}
	segs := strings.Split(path, `\`)
	if len(segs) > 32 {
		return fmt.Errorf("at most 32 key names")
	}
	for _, s := range segs {
		if s == "" {
			return fmt.Errorf(`no empty key names (no leading, trailing, or double \)`)
		}
		if runeLen(s) > 255 || hasControl(s) || strings.Contains(s, "|") || s == "." || s == ".." {
			return fmt.Errorf(`%q is not a key name (1 to 255 characters, no control characters or |, not . or ..)`, s)
		}
	}
	if hive == "machine" {
		lower := strings.ToLower(path)
		if !strings.EqualFold(segs[0], "SOFTWARE") && !(strings.HasPrefix(lower, `system\currentcontrolset\`) && len(segs) > 2) {
			return fmt.Errorf(`must start with SOFTWARE\ or SYSTEM\CurrentControlSet\`)
		}
	}
	return nil
}

// regRule is a registry place: a key and everything below it (value ""), or one value. A "*" key name matches any, and
// a key name ending in "*" any name that starts with the rest.
type regRule struct {
	hive, path, value string
	key               bool
	why               string // for the never-written list
	owner             string // for typed places: the type that owns it
}

// regPlaceSegs lowercases a path and drops WOW6432Node, so a 32-bit twin matches the 64-bit place.
func regPlaceSegs(path string) []string {
	var out []string
	for _, s := range strings.Split(strings.ToLower(path), `\`) {
		if s != "wow6432node" {
			out = append(out, s)
		}
	}
	return out
}

func (r *regRule) matches(hive string, segs []string, name string) bool {
	if r.hive != hive {
		return false
	}
	pat := strings.Split(r.path, `\`)
	if r.key {
		if len(segs) < len(pat) {
			return false
		}
	} else if len(segs) != len(pat) || name != r.value {
		return false
	}
	for i, p := range pat {
		switch {
		case p == "*":
		case len(p) > 1 && strings.HasSuffix(p, "*"): // a name prefix, as ##* for MountPoints2\##server#share
			if !strings.HasPrefix(segs[i], p[:len(p)-1]) {
				return false
			}
		case p != segs[i]:
			return false
		}
	}
	return true
}

func regKey(hive, path, why string) regRule {
	return regRule{hive: hive, path: strings.ToLower(path), key: true, why: why}
}

func regValues(hive, path, why string, names ...string) []regRule {
	out := make([]regRule, 0, len(names))
	for _, n := range names {
		out = append(out, regRule{hive: hive, path: strings.ToLower(path), value: strings.ToLower(n), why: why})
	}
	return out
}

// registryDenied is the list of places a registry part never writes (16.7), apart from the ITKJ rule.
var registryDenied = func() []regRule {
	const jitWhy = "the JIT module's credential and elevation providers"
	out := []regRule{
		regKey("machine", `SOFTWARE\Classes\CLSID\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}`, jitWhy),
		regKey("machine", `SOFTWARE\Classes\CLSID\{e88e057a-1439-488b-be14-c3708acfcdef}`, jitWhy),
		regKey("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{648cd6f3-87e8-46e0-837c-79732ec4e3b4}`, jitWhy),
		regKey("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers\{e88e057a-1439-488b-be14-c3708acfcdef}`, jitWhy),
		regKey("machine", `SYSTEM\CurrentControlSet\Control\Lsa`, "authentication packages load code into LSASS"),
		regKey("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify`, "code that runs at every sign-in"),
		regKey("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon\GPExtensions`, "code that runs at every sign-in"),
		regKey("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options`, "a Debugger value there hijacks any program by name"),
		regKey("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit`, "a Debugger value there hijacks any program by name"),
		regKey("machine", `SYSTEM\CurrentControlSet\Control\Session Manager\AppCertDlls`, "DLLs loaded into every process"),
		regKey("machine", `SOFTWARE\Policies\Microsoft\Windows Defender`, "the antivirus section manages Defender"),
		regKey("machine", `SOFTWARE\Microsoft\Windows Defender`, "the antivirus section manages Defender"),
		regKey("machine", `SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy`, "lockdown and the firewall section manage it"),
		regKey("machine", `SOFTWARE\Policies\Microsoft\WindowsFirewall`, "Group Policy's firewall store, which can defeat lockdown"),
		regKey("user", `Software\Classes`, "a link into the user's classes hive"),
	}
	out = append(out, regValues("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`, "code that runs at every sign-in",
		"Userinit", "Shell", "AppSetup", "Taskman", "VmApplet")...)
	out = append(out, regValues("machine", `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows`, "DLLs loaded into every process",
		"AppInit_DLLs", "LoadAppInit_DLLs")...)
	out = append(out, regValues("machine", `SYSTEM\CurrentControlSet\Control\SecurityProviders`, "the providers it names are loaded into LSASS",
		"SecurityProviders")...)
	return out
}()

// registryTyped is every registry place a typed configuration writes (16.5 "Typed places"), with its owner.
var registryTyped = func() []regRule {
	var out []regRule
	own := func(owner string, rules ...regRule) {
		for _, r := range rules {
			r.owner = owner
			out = append(out, r)
		}
	}
	vals := func(hive, path string, names ...string) []regRule { return regValues(hive, path, "", names...) }
	key := func(hive, path string) regRule { return regKey(hive, path, "") }
	const svc = `SYSTEM\CurrentControlSet\Services\`
	own("time", vals("machine", svc+`tzautoupdate`, "Start")...)
	own("time", vals("machine", svc+`W32Time\Parameters`, "NtpServer", "Type")...)
	own("time", vals("machine", svc+`W32Time\TimeProviders\NtpClient`, "SpecialPollInterval")...)
	own("time", vals("machine", svc+`W32Time`, "Start")...)
	// Every other service's start type belongs to features_services.
	own("features_services", vals("machine", svc+`*`, "Start", "DelayedAutostart")...)
	own("browser", key("machine", `SOFTWARE\Policies\Google\Chrome`), key("machine", `SOFTWARE\Policies\Microsoft\Edge`),
		key("machine", `SOFTWARE\Policies\BraveSoftware\Brave`))
	own("firefox", key("machine", `SOFTWARE\Policies\Mozilla\Firefox`))
	const cv = `Software\Microsoft\Windows\CurrentVersion\`
	own("taskbar", vals("user", cv+`Explorer\Advanced`, "TaskbarAl", "ShowTaskViewButton", "TaskbarDa", "ShowCopilotButton", "Start_TrackDocs")...)
	own("taskbar", vals("user", cv+`Search`, "SearchboxTaskbarMode")...)
	const polSys = `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`
	own("screen_lock", vals("machine", polSys, "InactivityTimeoutSecs", "LegalNoticeCaption", "LegalNoticeText", "DontDisplayLastUserName", "DisableCAD")...)
	own("wallpaper", vals("user", `Control Panel\Desktop`, "Wallpaper", "WallpaperStyle", "TileWallpaper")...)
	own("wallpaper", vals("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\PersonalizationCSP`, "LockScreenImagePath", "LockScreenImageUrl", "LockScreenImageStatus")...)
	own("explorer", vals("user", cv+`Explorer\Advanced`, "HideFileExt", "Hidden", "ShowSuperHidden", "UseCompactMode", "AutoCheckSelect",
		"NavPaneExpandToCurrentFolder", "LaunchTo")...)
	own("explorer", vals("user", cv+`Explorer\CabinetState`, "FullPath")...)
	own("explorer", vals("user", cv+`Explorer`, "ShowRecent", "ShowFrequent")...)
	own("explorer", vals("user", cv+`Explorer\HideDesktopIcons\NewStartPanel`, "{20D04FE0-3AEA-1069-A2D8-08002B30309D}",
		"{645FF040-5081-101B-9F08-00AA002F954E}", "{59031a47-3f72-44a7-89c5-5595fe6b30ee}", "{F02C1A0D-BE21-4350-88B0-7367FC96EF3C}")...)
	own("hardening", vals("machine", svc+`LanmanWorkstation\Parameters`, "RequireSecuritySignature", "EnableSecuritySignature")...)
	own("hardening", vals("machine", svc+`LanmanServer\Parameters`, "RequireSecuritySignature", "EnableSecuritySignature")...)
	own("hardening", vals("machine", `SOFTWARE\Policies\Microsoft\Windows NT\DNSClient`, "EnableMulticast")...)
	own("hardening", vals("machine", svc+`NetBT\Parameters\Interfaces\*`, "NetbiosOptions")...)
	own("hardening", vals("machine", `SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest`, "UseLogonCredential")...)
	own("hardening", vals("machine", `SYSTEM\CurrentControlSet\Control\Lsa`, "RunAsPPL")...)
	own("hardening", vals("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer`, "NoDriveTypeAutoRun", "NoAutorun")...)
	own("hardening", vals("machine", `SOFTWARE\Policies\Microsoft\Windows\Explorer`, "NoAutoplayfornonVolume")...)
	own("hardening", vals("machine", `SOFTWARE\Microsoft\Windows Script Host\Settings`, "Enabled")...)
	for _, ps := range []string{`SOFTWARE\Policies\Microsoft\Windows\PowerShell`, `SOFTWARE\Policies\Microsoft\PowerShellCore`} {
		own("hardening", vals("machine", ps+`\ScriptBlockLogging`, "EnableScriptBlockLogging")...)
		own("hardening", vals("machine", ps+`\ModuleLogging`, "EnableModuleLogging")...)
		own("hardening", key("machine", ps+`\ModuleLogging\ModuleNames`))
	}
	own("hardening", vals("machine", `SYSTEM\CurrentControlSet\Control\Remote Assistance`, "fAllowToGetHelp", "fAllowFullControl")...)
	const pol = `SOFTWARE\Policies\Microsoft\Windows\`
	own("restrictions", key("machine", pol+`RemovableStorageDevices`))
	own("restrictions", vals("machine", `SOFTWARE\Policies\Microsoft\Camera`, "AllowCamera")...)
	own("restrictions", vals("machine", polSys, "NoConnectedUser")...)
	own("restrictions", vals("machine", pol+`CloudContent`, "DisableWindowsConsumerFeatures", "DisableSoftLanding", "DisableCloudOptimizedContent")...)
	own("restrictions", vals("machine", pol+`DataCollection`, "AllowTelemetry")...)
	own("restrictions", vals("machine", pol+`AdvertisingInfo`, "DisabledByGroupPolicy")...)
	own("restrictions", vals("machine", pol+`System`, "EnableActivityFeed", "PublishUserActivities", "UploadUserActivities")...)
	own("restrictions", vals("machine", pol+`LocationAndSensors`, "DisableLocation")...)
	return out
}()

// registryRefusal says why a registry part may not write a value ("" when it may): IT-Kajigger's own places and the
// services features_services never manages come first, then typed places (each belongs to its type), then the rest
// of the never-written list (16.7).
func registryRefusal(hive, path, name string) string {
	segs := regPlaceSegs(path)
	lname := strings.ToLower(name)
	place := path
	if name != "" {
		place += `\` + name
	}
	for _, s := range segs {
		if strings.HasPrefix(s, "itkj") {
			return place + " is never written by a configuration: it is IT-Kajigger's own"
		}
	}
	if strings.HasPrefix(lname, "itkj") {
		return place + " is never written by a configuration: it is IT-Kajigger's own"
	}
	for i := range registryDeniedServices {
		if r := &registryDeniedServices[i]; r.matches(hive, segs, lname) {
			return fmt.Sprintf("%s is never written by a configuration (%s)", place, r.why)
		}
	}
	for i := range registryTyped {
		if r := &registryTyped[i]; r.matches(hive, segs, lname) {
			return fmt.Sprintf("use the %s type for %s", r.owner, place)
		}
	}
	for i := range registryDenied {
		if r := &registryDenied[i]; r.matches(hive, segs, lname) {
			return fmt.Sprintf("%s is never written by a configuration (%s)", place, r.why)
		}
	}
	return ""
}

func registryKeys(s map[string]any) []string {
	hive := "hklm"
	if s["hive"] == "user" {
		hive = "hku"
	}
	var out []string
	for _, v := range anyList(s["values"]) {
		vm, _ := v.(map[string]any)
		path, _ := vm["path"].(string)
		name, _ := vm["name"].(string)
		out = append(out, strings.ToLower("registry:"+hive+":"+path+"|"+name))
	}
	return out
}

// ---------------------------------------------------------------- script (16.8)

// cfgScriptMax is the most characters a check-and-fix script may have.
const cfgScriptMax = 65536

func normalizeScript(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		RunAs          *string `json:"run_as"`
		Language       *string `json:"language"`
		Check          *string `json:"check"`
		TimeoutSeconds *int    `json:"timeout_seconds"`
		SkipAdmins     *bool   `json:"skip_admins"`
		Detect         *string `json:"detect"`
		Fix            *string `json:"fix"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	runAs, err := oneOf("settings.run_as", in.RunAs, "system", "user")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"run_as": runAs, "language": "powershell", "check": "hourly", "timeout_seconds": 300}
	if in.Language != nil {
		if out["language"], err = oneOf("settings.language", in.Language, "powershell"); err != nil {
			return nil, err
		}
	}
	if in.Check != nil {
		if out["check"], err = oneOf("settings.check", in.Check, "hourly", "daily"); err != nil {
			return nil, err
		}
	}
	if in.TimeoutSeconds != nil {
		if out["timeout_seconds"], err = intIn("settings.timeout_seconds", in.TimeoutSeconds, 10, 3600); err != nil {
			return nil, err
		}
	}
	if in.SkipAdmins != nil {
		if runAs != "user" {
			return nil, settingErr("settings.skip_admins", "only with run_as user")
		}
		out["skip_admins"] = *in.SkipAdmins
	} else if runAs == "user" {
		out["skip_admins"] = false
	}
	if in.Detect == nil || *in.Detect == "" || runeLen(*in.Detect) > cfgScriptMax {
		return nil, settingErr("settings.detect", "the detection script: 1 to 65,536 characters")
	}
	out["detect"] = *in.Detect
	if in.Fix != nil {
		if *in.Fix == "" || runeLen(*in.Fix) > cfgScriptMax {
			return nil, settingErr("settings.fix", "the fix script: 1 to 65,536 characters, or absent")
		}
		out["fix"] = *in.Fix
	}
	return out, nil
}

// ---------------------------------------------------------------- power (16.9)

var powerActions = []string{"nothing", "sleep", "hibernate", "shut_down"}

func normalizePower(raw json.RawMessage) (map[string]any, error) {
	type side struct {
		SleepMinutes     *int    `json:"sleep_minutes"`
		DisplayMinutes   *int    `json:"display_minutes"`
		HibernateMinutes *int    `json:"hibernate_minutes"`
		Lid              *string `json:"lid"`
		PowerButton      *string `json:"power_button"`
	}
	var in struct {
		Plan      *string `json:"plan"`
		AC        *side   `json:"ac"`
		DC        *side   `json:"dc"`
		Hibernate *bool   `json:"hibernate"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if in.Plan != nil {
		v, err := oneOf("settings.plan", in.Plan, "balanced", "high_performance", "power_saver")
		if err != nil {
			return nil, err
		}
		out["plan"] = v
	}
	for name, sd := range map[string]*side{"ac": in.AC, "dc": in.DC} {
		if sd == nil {
			continue
		}
		m := map[string]any{}
		for field, v := range map[string]*int{"sleep_minutes": sd.SleepMinutes, "display_minutes": sd.DisplayMinutes, "hibernate_minutes": sd.HibernateMinutes} {
			if v != nil {
				n, err := intIn("settings."+name+"."+field, v, 0, 1440)
				if err != nil {
					return nil, err
				}
				m[field] = n
			}
		}
		for field, v := range map[string]*string{"lid": sd.Lid, "power_button": sd.PowerButton} {
			if v != nil {
				s, err := oneOf("settings."+name+"."+field, v, powerActions...)
				if err != nil {
					return nil, err
				}
				m[field] = s
			}
		}
		if len(m) > 0 {
			out[name] = m
		}
	}
	if in.Hibernate != nil {
		out["hibernate"] = *in.Hibernate
	}
	return out, atLeastOne(out)
}

func powerKeys(s map[string]any) []string {
	var out []string
	for _, k := range []string{"plan", "hibernate"} {
		if s[k] != nil {
			out = append(out, "power:"+k)
		}
	}
	for _, sd := range []string{"ac", "dc"} {
		m, _ := s[sd].(map[string]any)
		out = append(out, prefixedKeys("power:"+sd+".", m)...)
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- screen_lock (16.10)

func normalizeScreenLock(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		InactivityLockMinutes *int `json:"inactivity_lock_minutes"`
		Banner                *struct {
			Title *string `json:"title"`
			Text  *string `json:"text"`
		} `json:"banner"`
		HideLastUser      *bool `json:"hide_last_user"`
		RequireCtrlAltDel *bool `json:"require_ctrl_alt_del"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if in.InactivityLockMinutes != nil {
		v, err := intIn("settings.inactivity_lock_minutes", in.InactivityLockMinutes, 1, 9999)
		if err != nil {
			return nil, err
		}
		out["inactivity_lock_minutes"] = v
	}
	if in.Banner != nil {
		b := in.Banner
		if b.Title == nil || *b.Title == "" || runeLen(*b.Title) > 200 || strings.ContainsRune(*b.Title, 0) {
			return nil, settingErr("settings.banner.title", "1 to 200 characters, no NUL")
		}
		if b.Text == nil || *b.Text == "" || runeLen(*b.Text) > 4000 || strings.ContainsRune(*b.Text, 0) {
			return nil, settingErr("settings.banner.text", "1 to 4,000 characters, no NUL")
		}
		out["banner"] = map[string]any{"title": *b.Title, "text": *b.Text}
	}
	if in.HideLastUser != nil {
		out["hide_last_user"] = *in.HideLastUser
	}
	if in.RequireCtrlAltDel != nil {
		out["require_ctrl_alt_del"] = *in.RequireCtrlAltDel
	}
	return out, atLeastOne(out)
}

func screenLockKeys(s map[string]any) []string {
	names := map[string]string{"inactivity_lock_minutes": "inactivity", "banner": "banner", "hide_last_user": "hide_last_user",
		"require_ctrl_alt_del": "ctrl_alt_del"}
	var out []string
	for field, key := range names {
		if s[field] != nil {
			out = append(out, "screen_lock:"+key)
		}
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- wallpaper (16.11)

// wallpaperMaxSize is the largest image a wallpaper part may name.
const wallpaperMaxSize = 50 << 20

var wallpaperExts = []string{".jpg", ".jpeg", ".png", ".bmp"}

// wallpaperFile names a library file. The other fields are the agent's shape (the server fills them in when it builds
// the policy); a part sent back as it was read is accepted, and only file_id is kept.
type wallpaperFile struct {
	FileID    int64   `json:"file_id"`
	VersionID *int64  `json:"version_id"`
	Name      *string `json:"name"`
	SHA256    *string `json:"sha256"`
	Size      *int64  `json:"size"`
}

func normalizeWallpaper(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Desktop *struct {
			File  *wallpaperFile `json:"file"`
			Style *string        `json:"style"`
			Mode  *string        `json:"mode"`
		} `json:"desktop"`
		LockScreen *struct {
			File *wallpaperFile `json:"file"`
		} `json:"lock_screen"`
		SkipAdmins *bool `json:"skip_admins"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if d := in.Desktop; d != nil {
		if d.File == nil || d.File.FileID <= 0 {
			return nil, settingErr("settings.desktop.file", "choose a file from the file library")
		}
		style, mode := "fill", "once"
		var err error
		if d.Style != nil {
			if style, err = oneOf("settings.desktop.style", d.Style, "fill", "fit", "stretch", "tile", "center", "span"); err != nil {
				return nil, err
			}
		}
		if d.Mode != nil {
			if mode, err = oneOf("settings.desktop.mode", d.Mode, "once", "enforce"); err != nil {
				return nil, err
			}
		}
		out["desktop"] = map[string]any{"file": map[string]any{"file_id": d.File.FileID}, "style": style, "mode": mode}
		out["skip_admins"] = boolOr(in.SkipAdmins, false)
	} else if in.SkipAdmins != nil {
		return nil, settingErr("settings.skip_admins", "only with desktop")
	}
	if l := in.LockScreen; l != nil {
		if l.File == nil || l.File.FileID <= 0 {
			return nil, settingErr("settings.lock_screen.file", "choose a file from the file library")
		}
		out["lock_screen"] = map[string]any{"file": map[string]any{"file_id": l.File.FileID}}
	}
	return out, atLeastOne(out)
}

func wallpaperKeys(s map[string]any) []string {
	var out []string
	for _, k := range []string{"desktop", "lock_screen"} {
		if s[k] != nil {
			out = append(out, "wallpaper:"+k)
		}
	}
	return out
}

// wallpaperFileRef is where a wallpaper part names a library file.
type wallpaperFileRef struct {
	Field  string // "desktop" or "lock_screen"
	FileID int64
}

// wallpaperFiles lists the library files a wallpaper part's settings name.
func wallpaperFiles(s map[string]any) []wallpaperFileRef {
	var out []wallpaperFileRef
	for _, k := range []string{"desktop", "lock_screen"} {
		m, _ := s[k].(map[string]any)
		f, _ := m["file"].(map[string]any)
		if id := numInt64(f["file_id"]); id > 0 {
			out = append(out, wallpaperFileRef{Field: k, FileID: id})
		}
	}
	return out
}

// numInt64 reads a stored number (json.Number, float64, or int64).
func numInt64(v any) int64 {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return i
	case float64:
		return int64(n)
	case int64:
		return n
	case int32:
		return int64(n)
	case int:
		return int64(n)
	}
	return 0
}

// wallpaperFileProblem says why a library file cannot be a wallpaper ("" when it can).
func wallpaperFileProblem(fileName string, size int64) string {
	ext := strings.ToLower(fileName)
	if i := strings.LastIndex(ext, "."); i >= 0 {
		ext = ext[i:]
	}
	if !slices.Contains(wallpaperExts, ext) {
		return fmt.Sprintf("%s is not an image (.jpg, .jpeg, .png, or .bmp)", fileName)
	}
	if size > wallpaperMaxSize {
		return fmt.Sprintf("%s is larger than 50 MiB", fileName)
	}
	return ""
}

// ---------------------------------------------------------------- local_accounts (16.12)

func normalizeLocalAccounts(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Administrator *struct {
			RenameTo *string `json:"rename_to"`
			Disabled *bool   `json:"disabled"`
		} `json:"administrator"`
		Guest *struct {
			Disabled *bool `json:"disabled"`
		} `json:"guest"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if a := in.Administrator; a != nil {
		m := map[string]any{}
		if a.RenameTo != nil {
			name := *a.RenameTo
			if name == "" || runeLen(name) > 20 || hasControl(name) || strings.ContainsAny(name, `"/\[]:;|=,+*?<>@`) ||
				strings.Trim(name, ". ") == "" || strings.EqualFold(name, "Administrator") || strings.EqualFold(name, "Guest") {
				return nil, settingErr("settings.administrator.rename_to",
					`1 to 20 characters, none of "/\[]:;|=,+*?<>@, not only dots and spaces, not Administrator or Guest`)
			}
			m["rename_to"] = name
		}
		if a.Disabled != nil {
			m["disabled"] = *a.Disabled
		}
		if len(m) > 0 {
			out["administrator"] = m
		}
	}
	if g := in.Guest; g != nil && g.Disabled != nil {
		out["guest"] = map[string]any{"disabled": *g.Disabled}
	}
	return out, atLeastOne(out)
}

func localAccountsKeys(s map[string]any) []string {
	var out []string
	if a, _ := s["administrator"].(map[string]any); a != nil {
		if a["rename_to"] != nil {
			out = append(out, "accounts:administrator.name")
		}
		if a["disabled"] != nil {
			out = append(out, "accounts:administrator.disabled")
		}
	}
	if s["guest"] != nil {
		out = append(out, "accounts:guest.disabled")
	}
	return out
}

// ---------------------------------------------------------------- explorer (16.13)

var explorerValues = map[string][]string{
	"file_extensions": nil, "hidden_files": nil, "protected_os_files": nil, "full_path_in_title": nil, "compact_view": nil,
	"item_check_boxes": nil, "expand_to_open_folder": nil, "show_recent": nil, "show_frequent": nil,
	"launch_to":            {"this_pc", "home", "downloads"},
	"classic_context_menu": nil, "nav_home": nil, "nav_gallery": nil, "nav_onedrive": nil, "nav_network": nil, "nav_libraries": nil,
	"desktop_this_pc": nil, "desktop_recycle_bin": nil, "desktop_user_files": nil, "desktop_network": nil,
}

func normalizeExplorer(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		SkipAdmins *bool                 `json:"skip_admins"`
		Values     map[string]*userValue `json:"values"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	values, err := normalizeUserValues(in.Values, explorerValues)
	if err != nil {
		return nil, err
	}
	return map[string]any{"skip_admins": boolOr(in.SkipAdmins, false), "values": values}, nil
}

func explorerKeys(s map[string]any) []string {
	values, _ := s["values"].(map[string]any)
	return prefixedKeys("explorer:", values)
}

// ---------------------------------------------------------------- hardening (16.14)

var hardeningSwitches = []string{"smb1_off", "smb_signing_required", "llmnr_off", "netbios_off", "wdigest_off", "lsa_protection",
	"autorun_off", "wsh_off", "ps_script_block_logging", "ps_module_logging", "remote_assistance_off"}

func normalizeHardening(raw json.RawMessage) (map[string]any, error) {
	var in map[string]*bool
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, v := range in {
		if !slices.Contains(hardeningSwitches, k) {
			return nil, settingErr("settings."+k, "unknown field")
		}
		if v == nil {
			continue
		}
		if k == "wdigest_off" && !*v {
			return nil, settingErr("settings.wdigest_off", "only true (turning it off would make passwords readable from memory)")
		}
		out[k] = *v
	}
	return out, atLeastOne(out)
}

func hardeningKeys(s map[string]any) []string {
	var out []string
	for k := range s {
		switch k {
		case "smb1_off":
			out = append(out, "feature:smb1protocol") // shared with features_services
		case "netbios_off":
			out = append(out, "hardening:netbios") // one key for every adapter (16.14)
		default:
			out = append(out, "hardening:"+k)
		}
	}
	slices.Sort(out)
	return out
}

// ---------------------------------------------------------------- restrictions (16.15)

var restrictionChoices = map[string][]string{
	"removable_storage":  {"allowed", "read_only", "blocked"},
	"camera":             {"allowed", "blocked"},
	"microsoft_accounts": {"allowed", "no_add", "blocked"},
	"consumer_features":  {"off"},
	"diagnostic_data":    {"security", "required", "optional"},
	"advertising_id":     {"off"},
	"activity_history":   {"off"},
	"location":           {"off", "allowed"},
}

func normalizeRestrictions(raw json.RawMessage) (map[string]any, error) {
	var in map[string]*string
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, v := range in {
		allowed, known := restrictionChoices[k]
		if !known {
			return nil, settingErr("settings."+k, "unknown field")
		}
		if v == nil {
			continue
		}
		s, err := oneOf("settings."+k, v, allowed...)
		if err != nil {
			return nil, err
		}
		out[k] = s
	}
	return out, atLeastOne(out)
}

func restrictionsKeys(s map[string]any) []string { return prefixedKeys("restrictions:", s) }

// ---------------------------------------------------------------- password_policy (16.16)

var passwordRanges = map[string][2]int{
	"min_length": {0, 14}, "max_age_days": {0, 999}, "min_age_days": {0, 998}, "history": {0, 24},
	"lockout_threshold": {0, 999}, "lockout_duration_minutes": {0, 99999}, "lockout_reset_minutes": {1, 99999},
}

func normalizePasswordPolicy(raw json.RawMessage) (map[string]any, error) {
	var in map[string]json.RawMessage
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	nums := map[string]int{}
	for k, v := range in {
		if strings.TrimSpace(string(v)) == "null" {
			if _, ok := passwordRanges[k]; !ok && k != "complexity" && k != "on_domain" {
				return nil, settingErr("settings."+k, "unknown field")
			}
			continue
		}
		switch {
		case k == "complexity":
			var b bool
			if json.Unmarshal(v, &b) != nil {
				return nil, settingErr("settings.complexity", "must be true or false")
			}
			out[k] = b
		case k == "on_domain":
			var s string
			_ = json.Unmarshal(v, &s)
			if _, err := oneOf("settings.on_domain", &s, "skip", "force"); err != nil {
				return nil, err
			}
		default:
			rng, ok := passwordRanges[k]
			if !ok {
				return nil, settingErr("settings."+k, "unknown field")
			}
			var n int
			if json.Unmarshal(v, &n) != nil {
				return nil, settingErr("settings."+k, "a whole number from %d to %d", rng[0], rng[1])
			}
			if _, err := intIn("settings."+k, &n, rng[0], rng[1]); err != nil {
				return nil, err
			}
			nums[k] = n
			out[k] = n
		}
	}
	if err := atLeastOne(out); err != nil {
		return nil, err
	}
	if max, ok := nums["max_age_days"]; ok && max != 0 {
		if min, ok := nums["min_age_days"]; ok && min >= max {
			return nil, settingErr("settings.min_age_days", "must be below max_age_days")
		}
	}
	if th, ok := nums["lockout_threshold"]; ok && th != 0 {
		if d, ok := nums["lockout_duration_minutes"]; ok && d < 1 {
			return nil, settingErr("settings.lockout_duration_minutes", "at least 1 when a lockout threshold is set")
		}
	}
	if d, ok := nums["lockout_duration_minutes"]; ok && d != 0 {
		if r, ok := nums["lockout_reset_minutes"]; ok && d < r {
			return nil, settingErr("settings.lockout_duration_minutes", "must be at least lockout_reset_minutes (or 0)")
		}
	}
	onDomain := "skip"
	if raw, ok := in["on_domain"]; ok && strings.TrimSpace(string(raw)) != "null" {
		_ = json.Unmarshal(raw, &onDomain)
	}
	out["on_domain"] = onDomain
	return out, nil
}

func passwordPolicyKeys(s map[string]any) []string { return prefixedKeys("password:", s, "on_domain") }

// ---------------------------------------------------------------- features_services (16.17)

var featureNamePattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// deniedFeatures are the features a configuration never manages (16.17), in lowercase.
var deniedFeatures = []string{"microsoftwindowspowershell", "microsoftwindowspowershellroot", "powershellroot", "powershell"}

// deniedServices are the services a configuration never manages (16.17), in lowercase, with why.
var deniedServices = func() map[string]string {
	out := map[string]string{}
	for why, names := range map[string][]string{
		"Windows needs it, or the agent cannot sign users in, inventory, or run its tasks without it": {"RpcSs", "RpcEptMapper", "DcomLaunch",
			"PlugPlay", "Power", "BrokerInfrastructure", "SystemEventsBroker", "CoreMessagingRegistrar", "LSM", "SamSs", "ProfSvc", "EventLog",
			"Winmgmt", "Schedule", "gpsvc"},
		"turning it off can cut the agent off from the server": {"Dhcp", "Dnscache", "nsi", "NlaSvc", "netprofm", "WinHttpAutoProxySvc",
			"Wlansvc", "WwanSvc", "BFE", "mpssvc", "CryptSvc", "KeyIso"},
		"elevation (the JIT module's native route), connection management, or user sign-in needs it": {"Appinfo", "Wcmsvc", "UserManager"},
		"patching and software installs need it":                                                     {"wuauserv", "UsoSvc", "BITS", "TrustedInstaller", "msiserver"},
		"the antivirus section manages it":                                                           {"WinDefend", "WdNisSvc", "Sense", "SecurityHealthService", "wscsvc"},
		"the time type manages it":                                                                   {"W32Time", "tzautoupdate"},
	} {
		for _, n := range names {
			out[strings.ToLower(n)] = why
		}
	}
	return out
}()

// registryDeniedServices: a registry part writes nothing under a service that features_services may not manage
// either (16.7), so it cannot get around that list.
var registryDeniedServices = func() []regRule {
	var out []regRule
	for name, why := range deniedServices {
		out = append(out, regKey("machine", `SYSTEM\CurrentControlSet\Services\`+name, "the service "+name+": "+why))
	}
	return out
}()

func normalizeFeaturesServices(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Features []struct {
			Name  *string `json:"name"`
			State *string `json:"state"`
		} `json:"features"`
		Services []struct {
			Name    *string `json:"name"`
			Startup *string `json:"startup"`
			Status  *string `json:"status"`
		} `json:"services"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Features) > 50 {
		return nil, settingErr("settings.features", "at most 50 features")
	}
	if len(in.Services) > 100 {
		return nil, settingErr("settings.services", "at most 100 services")
	}
	if len(in.Features)+len(in.Services) == 0 {
		return nil, settingErr("settings", "set at least one feature or service")
	}
	out := map[string]any{}
	seen := map[string]bool{}
	features := []any{}
	for i, f := range in.Features {
		at := fmt.Sprintf("settings.features[%d]", i)
		if f.Name == nil || !featureNamePattern.MatchString(*f.Name) {
			return nil, settingErr(at+".name", "1 to 128 letters, digits, -, _, or .")
		}
		lower := strings.ToLower(*f.Name)
		if strings.HasPrefix(lower, "windows-defender") {
			return nil, settingErr(at+".name", "%s is never managed by a configuration (the antivirus section manages it)", *f.Name)
		}
		if slices.Contains(deniedFeatures, lower) {
			return nil, settingErr(at+".name", "%s is never managed by a configuration (the agent's scripts need it)", *f.Name)
		}
		if seen[lower] {
			return nil, settingErr(at+".name", "%s is listed twice", *f.Name)
		}
		seen[lower] = true
		state, err := oneOf(at+".state", f.State, "enabled", "disabled")
		if err != nil {
			return nil, err
		}
		features = append(features, map[string]any{"name": *f.Name, "state": state})
	}
	seen = map[string]bool{}
	services := []any{}
	for i, s := range in.Services {
		at := fmt.Sprintf("settings.services[%d]", i)
		if s.Name == nil || *s.Name == "" || runeLen(*s.Name) > 256 || strings.ContainsAny(*s.Name, `\/`) {
			return nil, settingErr(at+".name", `the service's key name: 1 to 256 characters, no \ or /`)
		}
		lower := strings.ToLower(*s.Name)
		if strings.HasPrefix(lower, "itkj") {
			return nil, settingErr(at+".name", "%s is never managed by a configuration: it is IT-Kajigger's own", *s.Name)
		}
		if why, denied := deniedServices[lower]; denied {
			return nil, settingErr(at+".name", "%s is never managed by a configuration (%s)", *s.Name, why)
		}
		if seen[lower] {
			return nil, settingErr(at+".name", "%s is listed twice", *s.Name)
		}
		seen[lower] = true
		startup, err := oneOf(at+".startup", s.Startup, "automatic", "automatic_delayed", "manual", "disabled")
		if err != nil {
			return nil, err
		}
		entry := map[string]any{"name": *s.Name, "startup": startup}
		if s.Status != nil {
			if entry["status"], err = oneOf(at+".status", s.Status, "running", "stopped"); err != nil {
				return nil, err
			}
		}
		services = append(services, entry)
	}
	if len(features) > 0 {
		out["features"] = features
	}
	if len(services) > 0 {
		out["services"] = services
	}
	return out, nil
}

func featuresServicesKeys(s map[string]any) []string {
	var out []string
	for _, f := range anyList(s["features"]) {
		fm, _ := f.(map[string]any)
		name, _ := fm["name"].(string)
		out = append(out, "feature:"+strings.ToLower(name))
	}
	for _, sv := range anyList(s["services"]) {
		sm, _ := sv.(map[string]any)
		name, _ := sm["name"].(string)
		out = append(out, "service:"+strings.ToLower(name))
	}
	return out
}
