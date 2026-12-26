package rmm

// Configuration types (docs/agent-protocol.md sections 16.2 to 16.4; stage 2 in configurations_types2.go, stage 3 in
// configurations_types3.go): what each
// type's settings and secrets look like, how they are checked and normalized, and which conflict keys each one claims.
// The agent checks the same rules again.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// configMinAgent is the first agent version with configurations (capability "configurations" and the three types).
const configMinAgent = "0.1.44"

// configStage2MinAgent and configStage3MinAgent are the first agent versions assumed to apply the stage 2 and stage 3
// types while their device is offline (a connected agent says per type, with its config.<type> capabilities). All three
// stages ship in the same agent release.
const (
	configStage2MinAgent = configMinAgent
	configStage3MinAgent = configMinAgent
)

// cfgType describes one part type of a configuration bundle.
type cfgType struct {
	Name     string
	Label    string
	Scope    string   // machine | user, when scopeOf does not decide it from the settings
	Secrets  []string // the secret fields the type has
	Multiple bool     // a bundle may hold several parts of the type (Wi-Fi networks); others at most one
	Stage    int      // 2 or 3 for the stage 2 (16.5) and stage 3 (16.18) types: offline devices need that stage's agent
	minAgent string   // the agent version offline devices need, when it is later than the stage's
	// keysPerPart: the keys hold the part's id (cfgPartToken), so parts never conflict with each other (firewall_rules).
	keysPerPart bool
	// serverSide: this server applies the part itself and no item is sent (bitlocker, 16.40).
	serverSide bool
	// sendAs is the type devices get the part as, when it differs: a group_policy part is sent as registry (16.39), so it
	// needs that type's capability. agentSettings then turns the stored settings into that type's.
	sendAs        string
	agentSettings func(settings map[string]any) map[string]any
	// scopeOf decides the scope from the settings, for types whose scope depends on them (registry hive, script run_as).
	scopeOf func(settings map[string]any) string
	// normalize checks settings and returns them in their stored shape (defaults filled in, unknown fields refused).
	normalize func(raw json.RawMessage) (map[string]any, error)
	// keys lists the conflict keys a configuration with these (normalized) settings claims, in their given case.
	keys func(settings map[string]any) []string
	// checkSecrets checks the secrets the settings need, given the values that will be stored.
	checkSecrets func(settings map[string]any, secrets map[string]string) error
}

var cfgTypes = map[string]*cfgType{
	"wifi": {Name: "wifi", Label: "Wi-Fi network", Scope: "machine", Secrets: []string{"password"}, Multiple: true,
		normalize: normalizeWifi, keys: wifiKeys, checkSecrets: checkWifiSecrets},
	"browser": {Name: "browser", Label: "Chrome, Edge, and Brave", Scope: "machine",
		normalize: normalizeBrowser, keys: browserKeys},
	"taskbar": {Name: "taskbar", Label: "Taskbar and Start", Scope: "user",
		normalize: normalizeTaskbar, keys: taskbarKeys},
}

// cfgTypeNames is the types in a stable order (for messages).
func cfgTypeNames() []string {
	names := make([]string, 0, len(cfgTypes))
	for n := range cfgTypes {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// settingError is a refused setting: field names the setting ("settings.ssid").
type settingError struct{ field, msg string }

func (e *settingError) Error() string { return e.field + ": " + e.msg }

func settingErr(field, format string, args ...any) error {
	return &settingError{field: field, msg: fmt.Sprintf(format, args...)}
}

// decodeStrict decodes raw into v, refusing unknown fields and trailing data; numbers stay json.Number.
func decodeStrict(raw json.RawMessage, v any) error {
	if len(bytes.TrimSpace(raw)) == 0 || string(bytes.TrimSpace(raw)) == "null" {
		return settingErr("settings", "required")
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	if err := dec.Decode(v); err != nil {
		return settingErr("settings", "%s", strings.TrimPrefix(err.Error(), "json: "))
	}
	if dec.More() {
		return settingErr("settings", "unexpected data after the object")
	}
	return nil
}

// hasControl reports whether s has a control character (C0, DEL, or C1).
func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- wifi (16.2)

var wifiSecurity = []string{"wpa2_personal", "wpa3_personal", "open", "wpa2_enterprise", "wpa3_enterprise"}

// wifiEnterprise reports whether settings are an enterprise network (16.26): no secret, and config.wifi_enterprise.
func wifiEnterprise(s map[string]any) bool {
	return s["security"] == "wpa2_enterprise" || s["security"] == "wpa3_enterprise"
}

func normalizeWifi(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		SSID        *string    `json:"ssid"`
		Security    *string    `json:"security"`
		AutoConnect *bool      `json:"auto_connect"`
		Hidden      *bool      `json:"hidden"`
		EAP         *wifiEAPIn `json:"eap"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if in.SSID == nil || *in.SSID == "" {
		return nil, settingErr("settings.ssid", "required")
	}
	ssid := *in.SSID
	if len(ssid) > 32 {
		return nil, settingErr("settings.ssid", "at most 32 bytes")
	}
	if !utf8.ValidString(ssid) || hasControl(ssid) {
		return nil, settingErr("settings.ssid", "no control characters")
	}
	if in.Security == nil || !slices.Contains(wifiSecurity, *in.Security) {
		return nil, settingErr("settings.security", "must be %s", cfgOrList(wifiSecurity))
	}
	out := map[string]any{"ssid": ssid, "security": *in.Security, "auto_connect": boolOr(in.AutoConnect, true),
		"hidden": boolOr(in.Hidden, false)}
	if wifiEnterprise(out) {
		if in.EAP == nil {
			return nil, settingErr("settings.eap", "required with %s", *in.Security)
		}
		eap, err := normalizeWifiEAP(in.EAP)
		if err != nil {
			return nil, err
		}
		out["eap"] = eap
	} else if in.EAP != nil {
		return nil, settingErr("settings.eap", "only with wpa2_enterprise or wpa3_enterprise")
	}
	return out, nil
}

func wifiKeys(s map[string]any) []string {
	ssid, _ := s["ssid"].(string)
	return []string{"wifi:" + strings.ToLower(ssid)}
}

var hex64 = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)

// validWifiPassword: 8 to 63 printable ASCII characters, or exactly 64 hex digits.
func validWifiPassword(p string) bool {
	if hex64.MatchString(p) {
		return true
	}
	if len(p) < 8 || len(p) > 63 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return false
		}
	}
	return true
}

func checkWifiSecrets(s map[string]any, secrets map[string]string) error {
	if s["security"] == "open" || wifiEnterprise(s) {
		return nil
	}
	p, ok := secrets["password"]
	if !ok || p == "" {
		return settingErr("secrets.password", "required for a network that is not open")
	}
	if !validWifiPassword(p) {
		return settingErr("secrets.password", "must be 8 to 63 printable ASCII characters, or 64 hex digits")
	}
	return nil
}

// ---------------------------------------------------------------- browser (16.3)

// cfgBrowsers is the browsers a browser part can be for, in the order labels name them. They take the same policies.
var cfgBrowsers = []struct{ name, label string }{{"chrome", "Chrome"}, {"edge", "Edge"}, {"brave", "Brave"}}

func cfgBrowserKnown(name string) bool {
	for _, b := range cfgBrowsers {
		if b.name == name {
			return true
		}
	}
	return false
}

// browserLabel names the browsers a part is for: "Chrome and Edge".
func browserLabel(s map[string]any) string {
	chosen := anyStrings(s["browsers"])
	var names []string
	for _, b := range cfgBrowsers {
		if slices.Contains(chosen, b.name) {
			names = append(names, b.label)
		}
	}
	switch len(names) {
	case 0:
		return cfgTypes["browser"].Label
	case 1:
		return names[0]
	case 2:
		return names[0] + " and " + names[1]
	}
	return strings.Join(names[:len(names)-1], ", ") + ", and " + names[len(names)-1]
}

var browserPolicyName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]{0,99}$`)

func normalizeBrowser(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Browsers []string `json:"browsers"`
		Policies []struct {
			Name     string          `json:"name"`
			Value    json.RawMessage `json:"value"`
			Level    string          `json:"level"`
			Browsers *[]string       `json:"browsers"`
		} `json:"policies"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Browsers) == 0 {
		return nil, settingErr("settings.browsers", "choose at least one browser")
	}
	browsers := []string{}
	for _, b := range in.Browsers {
		if !cfgBrowserKnown(b) {
			return nil, settingErr("settings.browsers", "must be chrome, edge, or brave")
		}
		if slices.Contains(browsers, b) {
			return nil, settingErr("settings.browsers", "%s is listed twice", b)
		}
		browsers = append(browsers, b)
	}
	if len(in.Policies) == 0 {
		return nil, settingErr("settings.policies", "add at least one policy")
	}
	if len(in.Policies) > 200 {
		return nil, settingErr("settings.policies", "at most 200 policies")
	}
	seen := map[string]bool{}
	policies := make([]any, 0, len(in.Policies))
	for i, p := range in.Policies {
		field := fmt.Sprintf("settings.policies[%d]", i)
		if !browserPolicyName.MatchString(p.Name) {
			return nil, settingErr(field+".name", "must be a policy name: a letter, then letters and digits, at most 100")
		}
		// A list policy named Recommended would be the browser's Recommended subkey, which holds every recommended policy.
		if strings.EqualFold(p.Name, "Recommended") {
			return nil, settingErr(field+".name", "%q is reserved", "Recommended")
		}
		// Absent: every browser of the configuration. Given: some of them, for a policy whose name differs between
		// browsers (InPrivateModeAvailability in Edge, IncognitoModeAvailability in Chrome).
		applies := browsers
		if p.Browsers != nil {
			if len(*p.Browsers) == 0 {
				return nil, settingErr(field+".browsers", "choose at least one browser, or leave it out for all")
			}
			applies = nil
			for _, b := range *p.Browsers {
				if !slices.Contains(browsers, b) {
					return nil, settingErr(field+".browsers", "%s is not one of this configuration's browsers", b)
				}
				if slices.Contains(applies, b) {
					return nil, settingErr(field+".browsers", "%s is listed twice", b)
				}
				applies = append(applies, b)
			}
		}
		for _, b := range applies {
			k := b + ":" + strings.ToLower(p.Name)
			if seen[k] {
				return nil, settingErr(field+".name", "%s is listed twice for %s", p.Name, b)
			}
			seen[k] = true
		}
		level := p.Level
		if level == "" {
			level = "mandatory"
		}
		if level != "mandatory" && level != "recommended" {
			return nil, settingErr(field+".level", "must be mandatory or recommended")
		}
		v, err := browserValue(p.Value)
		if err != nil {
			return nil, settingErr(field+".value", "%s", err.Error())
		}
		entry := map[string]any{"name": p.Name, "value": v, "level": level}
		if p.Browsers != nil {
			entry["browsers"] = applies
		}
		policies = append(policies, entry)
	}
	return map[string]any{"browsers": browsers, "policies": policies}, nil
}

// browserValue checks a policy value: text, a whole number from 0 to 4,294,967,295, true/false, or a list of texts.
func browserValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if len(bytes.TrimSpace(raw)) == 0 || dec.Decode(&v) != nil || v == nil {
		return nil, fmt.Errorf("required")
	}
	switch x := v.(type) {
	case string:
		if utf8.RuneCountInString(x) > 8192 {
			return nil, fmt.Errorf("at most 8,192 characters")
		}
		if strings.ContainsRune(x, 0) {
			return nil, fmt.Errorf("no NUL characters")
		}
		return x, nil
	case bool:
		return x, nil
	case json.Number:
		n, err := x.Int64()
		if err != nil || n < 0 || n > 4294967295 || strings.ContainsAny(x.String(), ".eE") {
			return nil, fmt.Errorf("a number must be a whole number from 0 to 4,294,967,295")
		}
		return n, nil
	case []any:
		if len(x) == 0 || len(x) > 1000 {
			return nil, fmt.Errorf("a list needs 1 to 1,000 entries")
		}
		out := make([]any, 0, len(x))
		for _, it := range x {
			s, ok := it.(string)
			if !ok {
				return nil, fmt.Errorf("a list may hold only text")
			}
			if utf8.RuneCountInString(s) > 2048 {
				return nil, fmt.Errorf("each list entry at most 2,048 characters")
			}
			if strings.ContainsRune(s, 0) {
				return nil, fmt.Errorf("no NUL characters")
			}
			out = append(out, s)
		}
		return out, nil
	}
	return nil, fmt.Errorf("must be text, a whole number, true or false, or a list of texts (give dictionary policies as JSON text)")
}

// browserKeys lists browser:name for each policy and browser it applies to, browser by browser.
func browserKeys(s map[string]any) []string {
	var out []string
	for _, b := range anyStrings(s["browsers"]) {
		for _, p := range anyList(s["policies"]) {
			pm, _ := p.(map[string]any)
			name, _ := pm["name"].(string)
			if only, given := pm["browsers"]; given && !slices.Contains(anyStrings(only), b) {
				continue
			}
			out = append(out, b+":"+name)
		}
	}
	return out
}

// ---------------------------------------------------------------- taskbar (16.4)

// taskbarValues are the taskbar keys and the values each takes (nil = true/false).
var taskbarValues = map[string][]string{
	"start_alignment":    {"left", "center"},
	"search":             {"hidden", "icon", "box", "icon_label"},
	"task_view":          nil,
	"widgets":            nil,
	"copilot":            nil,
	"start_recent_files": nil,
}

func normalizeTaskbar(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		SkipAdmins *bool `json:"skip_admins"`
		Values     map[string]struct {
			Value json.RawMessage `json:"value"`
			Mode  string          `json:"mode"`
		} `json:"values"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Values) == 0 {
		return nil, settingErr("settings.values", "set at least one value")
	}
	values := map[string]any{}
	for k, v := range in.Values {
		field := "settings.values." + k
		allowed, known := taskbarValues[k]
		if !known {
			return nil, settingErr(field, "unknown setting")
		}
		mode := v.Mode
		if mode == "" {
			mode = "once"
		}
		if mode != "once" && mode != "enforce" {
			return nil, settingErr(field+".mode", "must be once or enforce")
		}
		var val any
		if allowed == nil {
			var b bool
			if json.Unmarshal(v.Value, &b) != nil || len(bytes.TrimSpace(v.Value)) == 0 || string(bytes.TrimSpace(v.Value)) == "null" {
				return nil, settingErr(field+".value", "must be true or false")
			}
			val = b
		} else {
			var s string
			if json.Unmarshal(v.Value, &s) != nil || !slices.Contains(allowed, s) {
				return nil, settingErr(field+".value", "must be %s", strings.Join(allowed, ", "))
			}
			val = s
		}
		values[k] = map[string]any{"value": val, "mode": mode}
	}
	return map[string]any{"skip_admins": boolOr(in.SkipAdmins, false), "values": values}, nil
}

func taskbarKeys(s map[string]any) []string {
	values, _ := s["values"].(map[string]any)
	out := make([]string, 0, len(values))
	for k := range values {
		out = append(out, "taskbar:"+k)
	}
	sort.Strings(out)
	return out
}

// ---------------------------------------------------------------- helpers

func anyList(v any) []any {
	l, _ := v.([]any)
	return l
}

func anyStrings(v any) []string {
	switch x := v.(type) {
	case []string:
		return x
	case []any:
		out := make([]string, 0, len(x))
		for _, it := range x {
			if s, ok := it.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// normalizeSettings checks settings for a type and returns them in their stored shape, round-tripped through JSON so
// they compare and hash the same way stored settings do.
func normalizeSettings(t *cfgType, raw json.RawMessage) (map[string]any, error) {
	s, err := t.normalize(raw)
	if err != nil {
		return nil, err
	}
	b, err := json.Marshal(s)
	if err != nil {
		return nil, err
	}
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	if err := dec.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// partLabel names a part for people: a Wi-Fi network by its SSID, a VPN connection by its name, browser policies by
// their browsers, any other part by its type's label.
func partLabel(typ string, settings map[string]any) string {
	if typ == "browser" {
		return browserLabel(settings)
	}
	field := map[string]string{"wifi": "ssid", "vpn": "name"}[typ]
	if field != "" {
		if v, _ := settings[field].(string); v != "" {
			return v
		}
	}
	if t := cfgTypes[typ]; t != nil {
		return t.Label
	}
	return typ
}

// partScope is a part's scope: fixed per type, or decided by its settings.
func partScope(typ string, settings map[string]any) string {
	t := cfgTypes[typ]
	if t == nil {
		return ""
	}
	if t.scopeOf != nil {
		return t.scopeOf(settings)
	}
	return t.Scope
}

// minAgentFor is the agent version an offline device needs for a capability: a type, or wifi_enterprise.
func minAgentFor(capability string) string {
	if capability == "wifi_enterprise" {
		return configStage3MinAgent
	}
	if t := cfgTypes[capability]; t != nil {
		if t.minAgent != "" {
			return t.minAgent
		}
		switch t.Stage {
		case 2:
			return configStage2MinAgent
		case 3:
			return configStage3MinAgent
		}
	}
	return configMinAgent
}

// sentType is the type devices get a part as.
func sentType(typ string) string {
	if t := cfgTypes[typ]; t != nil && t.sendAs != "" {
		return t.sendAs
	}
	return typ
}

// partCaps lists the capabilities (config.<name>) an agent needs for a part: its type, and wifi_enterprise for an
// enterprise network (16.18), which earlier agents would refuse.
func partCaps(typ string, settings map[string]any) []string {
	if typ == "wifi" && wifiEnterprise(settings) {
		return []string{"wifi", "wifi_enterprise"}
	}
	return []string{sentType(typ)}
}

// partSupported reports whether every capability a part needs is there.
func partSupported(typeOK func(string) bool, typ string, settings map[string]any) bool {
	for _, c := range partCaps(typ, settings) {
		if !typeOK(c) {
			return false
		}
	}
	return true
}

// partMinAgent is the agent version an offline device needs for a part.
func partMinAgent(typ string, settings map[string]any) string {
	v := configMinAgent
	for _, c := range partCaps(typ, settings) {
		if m := minAgentFor(c); cmpVersion(m, v) > 0 {
			v = m
		}
	}
	return v
}

// partSecretsNeeded lists the secrets a part's settings use: its type's, except for an open or enterprise Wi-Fi
// network and a VPN connection that is not L2TP, which have none.
func partSecretsNeeded(typ string, settings map[string]any) []string {
	t := cfgTypes[typ]
	if t == nil {
		return nil
	}
	switch {
	case typ == "wifi" && (settings["security"] == "open" || wifiEnterprise(settings)):
		return []string{}
	case typ == "vpn" && settings["tunnel"] != "l2tp":
		return []string{}
	}
	return slices.Clone(t.Secrets)
}

// cfgPartToken stands for the part's id in the keys of keysPerPart types.
const cfgPartToken = "{part}"

// conflictKeys lists the conflict keys of stored settings. For keysPerPart types they hold cfgPartToken; partKeys
// fills in the part's id.
func conflictKeys(typ string, settings map[string]any) []string {
	t := cfgTypes[typ]
	if t == nil {
		return nil
	}
	return t.keys(settings)
}

// partKeys lists a stored part's conflict keys, with its id in place of cfgPartToken.
func partKeys(id int64, typ string, settings map[string]any) []string {
	keys := conflictKeys(typ, settings)
	if t := cfgTypes[typ]; t != nil && t.keysPerPart {
		for i, k := range keys {
			keys[i] = strings.Replace(k, cfgPartToken, strconv.FormatInt(id, 10), 1)
		}
	}
	return keys
}
