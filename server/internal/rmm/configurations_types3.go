package rmm

// Stage 3 configuration types (docs/agent-protocol.md sections 16.18 to 16.31): domain join, device naming, local
// administrator password rotation, local groups, mapped drives, printers, certificates, enterprise Wi-Fi (in wifi,
// configurations_types.go), firewall rules, VPN connections, OneDrive, Remote Desktop, and Office security settings.
// As in stage 2, an absent optional field means "leave it alone" and unknown fields are refused. The agent checks the
// same rules again.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

func init() {
	for _, t := range []*cfgType{
		{Name: "domain_join", Label: "Domain join", Scope: "machine", Secrets: []string{"password"}, normalize: normalizeDomainJoin,
			keys: fixedKeys("domain:join"), checkSecrets: checkDomainJoinSecrets},
		{Name: "device_name", Label: "Device name", Scope: "machine", normalize: normalizeDeviceName, keys: fixedKeys("device:name")},
		{Name: "admin_password", Label: "Local administrator password", Scope: "machine", normalize: normalizeAdminPassword, keys: adminPasswordKeys},
		{Name: "local_groups", Label: "Local groups", Scope: "machine", Multiple: true, normalize: normalizeLocalGroups, keys: localGroupsKeys},
		{Name: "mapped_drives", Label: "Mapped drives", Scope: "user", Multiple: true, normalize: normalizeMappedDrives, keys: mappedDrivesKeys},
		{Name: "printers", Label: "Printers", Scope: "machine", Multiple: true, normalize: normalizePrinters, keys: printersKeys},
		{Name: "certificates", Label: "Certificates", Scope: "machine", Multiple: true, normalize: normalizeCertificates, keys: certificatesKeys},
		{Name: "firewall_rules", Label: "Firewall rules", Scope: "machine", Multiple: true, keysPerPart: true, normalize: normalizeFirewallRules,
			keys: firewallRulesKeys},
		{Name: "vpn", Label: "VPN connection", Scope: "machine", Multiple: true, Secrets: []string{"psk"}, normalize: normalizeVPN, keys: vpnKeys,
			checkSecrets: checkVPNSecrets},
		{Name: "onedrive", Label: "OneDrive", Scope: "machine", normalize: normalizeOneDrive, keys: oneDriveKeys},
		{Name: "remote_desktop", Label: "Remote Desktop", Scope: "machine", normalize: normalizeRemoteDesktop, keys: remoteDesktopKeys},
		{Name: "office", Label: "Office security", normalize: normalizeOffice, keys: officeKeys,
			scopeOf: func(s map[string]any) string {
				for _, k := range officeUserSettings {
					if s[k] != nil {
						return "user"
					}
				}
				return "machine"
			}},
		{Name: "firefox", Label: "Firefox", Scope: "machine", normalize: normalizeFirefox, keys: firefoxKeys},
	} {
		t.Stage = 3
		cfgTypes[t.Name] = t
	}
	registryDenied = append(registryDenied, stage3Denied()...)
	registryTyped = append(registryTyped, stage3Typed()...)
}

// ---------------------------------------------------------------- shared helpers

func fixedKeys(keys ...string) func(map[string]any) []string {
	return func(map[string]any) []string { return slices.Clone(keys) }
}

// cfgText checks optional free text: 1 to max characters, no control characters.
func cfgText(field string, v *string, max int) (string, error) {
	if v == nil || *v == "" || runeLen(*v) > max || hasControl(*v) {
		return "", settingErr(field, "1 to %d characters, no control characters", max)
	}
	return *v, nil
}

var dnsLabelPattern = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validHostName: a DNS host name (letters, digits, "-", and "."; at most 253 characters), not an address.
func validHostName(s string) bool {
	if s == "" || len(s) > 253 || net.ParseIP(s) != nil {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !dnsLabelPattern.MatchString(l) {
			return false
		}
	}
	return true
}

// validServer: a host name or an IPv4 address (16.23, 16.24).
func validServer(s string) bool {
	if ip := net.ParseIP(s); ip != nil {
		return ip.To4() != nil && !strings.Contains(s, ":")
	}
	return validHostName(s)
}

// validDomainName: a DNS domain of at least two labels, 3 to 253 characters (16.19).
func validDomainName(s string) bool {
	return len(s) >= 3 && validHostName(s) && strings.Contains(s, ".") && !allDigitsAndDots(s)
}

func allDigitsAndDots(s string) bool {
	return strings.Trim(s, "0123456789.") == ""
}

// ---------------------------------------------------------------- restart (16.18)

type cfgRestartIn struct {
	Mode    *string `json:"mode"`
	Time    *string `json:"time"`
	Message *string `json:"message"`
}

const cfgRestartMessage = "IT is restarting this computer to finish setting it up."

var hhmmPattern = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)

// normalizeRestart checks the shared restart setting of domain_join and device_name; absent is { mode: none }. A time
// given with another mode than at_time is dropped.
func normalizeRestart(in *cfgRestartIn) (map[string]any, error) {
	out := map[string]any{"mode": "none", "message": cfgRestartMessage}
	if in == nil {
		return out, nil
	}
	if in.Mode != nil {
		mode, err := oneOf("settings.restart.mode", in.Mode, "none", "when_idle", "at_time")
		if err != nil {
			return nil, err
		}
		out["mode"] = mode
	}
	if out["mode"] == "at_time" {
		if in.Time == nil || !hhmmPattern.MatchString(*in.Time) {
			return nil, settingErr("settings.restart.time", "required with at_time: HH:MM, 24-hour, the device's local time")
		}
		out["time"] = *in.Time
	}
	if in.Message != nil {
		msg, err := cfgText("settings.restart.message", in.Message, 200)
		if err != nil {
			return nil, err
		}
		out["message"] = msg
	}
	return out, nil
}

// ---------------------------------------------------------------- domain_join (16.19)

func normalizeDomainJoin(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Domain               *string       `json:"domain"`
		Username             *string       `json:"username"`
		OU                   *string       `json:"ou"`
		ReuseExistingAccount *bool         `json:"reuse_existing_account"`
		Restart              *cfgRestartIn `json:"restart"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if in.Domain == nil || !validDomainName(*in.Domain) {
		return nil, settingErr("settings.domain", "the domain's DNS name: at least two labels of letters, digits, and hyphens (corp.example)")
	}
	domain := *in.Domain
	if in.Username == nil || !validJoinAccount(*in.Username) {
		return nil, settingErr("settings.username", `the join account as NETBIOS\name or name@dns.domain, at most 256 characters`)
	}
	out := map[string]any{"domain": domain, "username": *in.Username, "reuse_existing_account": boolOr(in.ReuseExistingAccount, false)}
	if in.OU != nil {
		if !validOU(*in.OU, domain) {
			return nil, settingErr("settings.ou", "the distinguished name of an OU in %s: starting OU= or CN= and ending %s, at most 1,024 characters",
				domain, dcSuffix(domain))
		}
		out["ou"] = *in.OU
	}
	restart, err := normalizeRestart(in.Restart)
	if err != nil {
		return nil, err
	}
	out["restart"] = restart
	return out, nil
}

func validJoinAccount(s string) bool {
	if s == "" || runeLen(s) > 256 || hasControl(s) {
		return false
	}
	if i := strings.IndexByte(s, '\\'); i >= 0 {
		return i > 0 && i < len(s)-1 && !strings.ContainsAny(s[i+1:], `\@`) && !strings.Contains(s[:i], "@")
	}
	i := strings.LastIndexByte(s, '@')
	return i > 0 && validDomainName(s[i+1:]) && !strings.Contains(s[:i], "@")
}

// dcSuffix is a domain's DC= parts: corp.example is DC=corp,DC=example.
func dcSuffix(domain string) string {
	return "DC=" + strings.Join(strings.Split(domain, "."), ",DC=")
}

// validOU: starts OU= or CN= and ends with the DC= parts of domain (case and spaces around , and = ignored).
func validOU(ou, domain string) bool {
	if ou == "" || runeLen(ou) > 1024 || hasControl(ou) {
		return false
	}
	var parts []string
	for _, p := range strings.Split(ou, ",") {
		k, v, ok := strings.Cut(p, "=")
		if !ok || strings.TrimSpace(v) == "" {
			return false
		}
		parts = append(parts, strings.ToLower(strings.TrimSpace(k))+"="+strings.ToLower(strings.TrimSpace(v)))
	}
	labels := strings.Split(strings.ToLower(domain), ".")
	if len(parts) <= len(labels) || !(strings.HasPrefix(parts[0], "ou=") || strings.HasPrefix(parts[0], "cn=")) {
		return false
	}
	tail := parts[len(parts)-len(labels):]
	for i, l := range labels {
		if tail[i] != "dc="+l {
			return false
		}
	}
	return true
}

func checkDomainJoinSecrets(_ map[string]any, secrets map[string]string) error {
	p, ok := secrets["password"]
	if !ok || p == "" {
		return settingErr("secrets.password", "required: the join account's password")
	}
	if runeLen(p) > 256 || strings.ContainsRune(p, 0) {
		return settingErr("secrets.password", "at most 256 characters, no NUL")
	}
	return nil
}

// ---------------------------------------------------------------- device_name (16.20)

var namePlaceholders = []string{"0", "NONE", "DEFAULT STRING", "TO BE FILLED BY O.E.M.", "NOT SPECIFIED", "NO ASSET TAG",
	"SYSTEM SERIAL NUMBER", "CHASSIS SERIAL NUMBER"}

// namePattern is a parsed device_name pattern.
type namePattern struct {
	literal int // characters of literal text
	random4 int // {random4} tokens
	tokens  int
	client  bool
	device  bool // {type}
	first   byte // the pattern's first and last characters ('{' or '}' at a token)
	last    byte
}

// parseNamePattern checks a pattern: literal letters, digits, and "-", and the tokens of 16.20 (case ignored).
func parseNamePattern(p string) (namePattern, error) {
	var np namePattern
	if p == "" || len(p) > 64 {
		return np, fmt.Errorf("1 to 64 characters")
	}
	np.first, np.last = p[0], p[len(p)-1]
	for i := 0; i < len(p); {
		c := p[i]
		if c == '{' {
			end := strings.IndexByte(p[i:], '}')
			if end < 0 {
				return np, fmt.Errorf("a { without its }")
			}
			tok := strings.ToLower(p[i+1 : i+end])
			switch {
			case tok == "serial", tok == "asset":
			case tok == "client":
				np.client = true
			case tok == "type":
				np.device = true
			case strings.HasPrefix(tok, "type:"):
				digits := tok[len("type:"):]
				if n, err := strconv.Atoi(digits); !asciiDigits(digits, 1) || err != nil || n < 1 || n > maxTypeWord {
					return np, fmt.Errorf("{type:N} takes N from 1 to %d", maxTypeWord)
				}
				np.device = true
			case tok == "random4":
				np.random4++
			case strings.HasPrefix(tok, "serial:"):
				// Digits only (Atoi would take +5); a leading zero is allowed, as the agent reads it.
				digits := tok[len("serial:"):]
				n, err := strconv.Atoi(digits)
				if !asciiDigits(digits, 4) || err != nil || n < 1 || n > 15 {
					return np, fmt.Errorf("{serial:N} takes N from 1 to 15")
				}
			default:
				return np, fmt.Errorf("unknown token {%s}: use {type}, {type:N}, {serial}, {serial:N}, {client}, {asset}, or {random4}", p[i+1:i+end])
			}
			np.tokens++
			i += end + 1
			continue
		}
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return np, fmt.Errorf("literal text takes only letters, digits, and -")
		}
		np.literal++
		i++
	}
	return np, nil
}

func normalizeDeviceName(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Pattern *string       `json:"pattern"`
		Restart *cfgRestartIn `json:"restart"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		if strings.Contains(err.Error(), `"client_code"`) {
			return nil, settingErr("settings.client_code", "is added by the server from the client's abbreviation; leave it out")
		}
		return nil, err
	}
	if in.Pattern == nil {
		return nil, settingErr("settings.pattern", "required")
	}
	np, err := parseNamePattern(*in.Pattern)
	if err != nil {
		return nil, settingErr("settings.pattern", "%s", err.Error())
	}
	if np.first == '-' || np.last == '-' {
		return nil, settingErr("settings.pattern", "a name never starts or ends with -")
	}
	if np.literal+4*np.random4 > 15 {
		return nil, settingErr("settings.pattern", "the name would be longer than 15 characters (the NetBIOS limit)")
	}
	if np.tokens == 0 && allDigitsAndDots(*in.Pattern) {
		return nil, settingErr("settings.pattern", "a name is never only digits")
	}
	restart, err := normalizeRestart(in.Restart)
	if err != nil {
		return nil, err
	}
	return map[string]any{"pattern": *in.Pattern, "restart": restart}, nil
}

// clientCode turns a client's abbreviation into device_name's client_code: uppercase, letters, digits, and "-" only
// ("" when nothing is left).
func clientCode(abbreviation string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(abbreviation) {
		if r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// patternUsesClient reports whether a stored device_name pattern has {client}.
func patternUsesClient(s map[string]any) bool {
	p, _ := s["pattern"].(string)
	np, err := parseNamePattern(p)
	return err == nil && np.client
}

// maxTypeWord is the length of the longest word for a device's type (DESKTOP).
const maxTypeWord = 7

var typeToken = regexp.MustCompile(`(?i)\{type(?::([1-7]))?\}`)

// patternUsesType reports whether a stored device_name pattern has {type} or {type:N}.
func patternUsesType(pattern string) bool { return typeToken.MatchString(pattern) }

// fillDeviceType puts a device's type (devices.TypeSQL) into a pattern: {type} is its word (LAPTOP, DESKTOP, TABLET, SERVER,
// or VM), {type:N} the word's first N letters. The agent gets the finished text, so every agent that sets names takes it.
func fillDeviceType(pattern, deviceType string) string {
	word := strings.ToUpper(deviceType)
	return typeToken.ReplaceAllStringFunc(pattern, func(tok string) string {
		if n, err := strconv.Atoi(typeToken.FindStringSubmatch(tok)[1]); err == nil && n < len(word) {
			return word[:n]
		}
		return word
	})
}

// ---------------------------------------------------------------- admin_password (16.21)

// validLocalAccountName is local_accounts.rename_to's rule (16.12).
func validLocalAccountName(name string) bool {
	return name != "" && runeLen(name) <= 20 && !hasControl(name) && !strings.ContainsAny(name, `"/\[]:;|=,+*?<>@`) &&
		strings.Trim(name, ". ") != "" && !strings.EqualFold(name, "Administrator") && !strings.EqualFold(name, "Guest")
}

func normalizeAdminPassword(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Account          *string `json:"account"`
		Name             *string `json:"name"`
		TakeOverExisting *bool   `json:"take_over_existing"`
		EveryDays        *int    `json:"every_days"`
		Length           *int    `json:"length"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	account, err := oneOf("settings.account", in.Account, "builtin", "named")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"account": account}
	if account == "named" {
		if in.Name == nil || !validLocalAccountName(*in.Name) || strings.HasPrefix(strings.ToLower(*in.Name), "itkjjit_") {
			return nil, settingErr("settings.name", `1 to 20 characters, none of "/\[]:;|=,+*?<>@, not only dots and spaces, `+
				"not Administrator or Guest, not starting itkjjit_")
		}
		out["name"] = *in.Name
		out["take_over_existing"] = boolOr(in.TakeOverExisting, false)
	} else {
		if in.Name != nil {
			return nil, settingErr("settings.name", "only with account named; the built-in Administrator is found by its RID")
		}
		if in.TakeOverExisting != nil && *in.TakeOverExisting {
			return nil, settingErr("settings.take_over_existing", "only with account named")
		}
	}
	every, length := 30, 24
	if in.EveryDays != nil {
		if every, err = intIn("settings.every_days", in.EveryDays, 1, 365); err != nil {
			return nil, err
		}
	}
	if in.Length != nil {
		if length, err = intIn("settings.length", in.Length, 16, 64); err != nil {
			return nil, err
		}
	}
	out["every_days"], out["length"] = every, length
	return out, nil
}

func adminPasswordKeys(s map[string]any) []string {
	if s["account"] == "named" {
		name, _ := s["name"].(string)
		return []string{"accounts:" + strings.ToLower(name) + ".password"}
	}
	return []string{"accounts:administrator.password"}
}

// adminPasswordAlphabet is every character a generated password may hold (16.21).
const adminPasswordAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@_"

// validAdminPassword checks an escrowed password against the generation rules: 16 to 64 characters of the alphabet.
func validAdminPassword(p string) bool {
	if len(p) < 16 || len(p) > 64 {
		return false
	}
	for i := 0; i < len(p); i++ {
		if strings.IndexByte(adminPasswordAlphabet, p[i]) < 0 {
			return false
		}
	}
	return true
}

// ---------------------------------------------------------------- local_groups (16.22)

var builtinGroups = map[string]string{
	"administrators": "S-1-5-32-544", "users": "S-1-5-32-545", "guests": "S-1-5-32-546", "power_users": "S-1-5-32-547",
	"backup_operators": "S-1-5-32-551", "remote_desktop_users": "S-1-5-32-555", "network_configuration_operators": "S-1-5-32-556",
	"performance_monitor_users": "S-1-5-32-558", "performance_log_users": "S-1-5-32-559", "distributed_com_users": "S-1-5-32-562",
	"event_log_readers": "S-1-5-32-573", "hyper_v_administrators": "S-1-5-32-578", "remote_management_users": "S-1-5-32-580",
}

var (
	builtinGroupSID = regexp.MustCompile(`(?i)^S-1-5-32-[0-9]{1,10}$`)
	memberSID       = regexp.MustCompile(`(?i)^S-1-[0-9]+(-[0-9]+){1,14}$`)
)

// groupID is how a group is compared and keyed, as the agent does (16.22): a built-in group's SID (by one of the names
// of the table, exactly, or by its SID), or another local group's name, in lowercase.
func groupID(group string) (string, error) {
	if sid, ok := builtinGroups[group]; ok {
		return strings.ToLower(sid), nil
	}
	if builtinGroupSID.MatchString(group) {
		return strings.ToLower(group), nil
	}
	if strings.HasPrefix(strings.ToUpper(group), "S-1-") {
		return "", fmt.Errorf("a group SID must be a built-in group's, S-1-5-32-<rid>")
	}
	if group == "" || runeLen(group) > 256 || hasControl(group) || strings.ContainsAny(group, `"/\[]:;|=,+*?<>`) {
		return "", fmt.Errorf(`one of the built-in names, a built-in group's SID, or a local group's name (at most 256 characters, none of "/\[]:;|=,+*?<>)`)
	}
	return strings.ToLower(group), nil
}

// validMember: a SID, or DOMAIN\name, AzureAD\user@example.com, or .\name; at most 256 characters.
func validMember(m string) bool {
	if m == "" || runeLen(m) > 256 || hasControl(m) {
		return false
	}
	if memberSID.MatchString(m) {
		return true
	}
	i := strings.IndexByte(m, '\\')
	return i > 0 && i < len(m)-1 && !strings.Contains(m[i+1:], `\`)
}

// memberNeverRemoved says why a member may never be removed from a group (16.22), for the cases the server can tell
// from the text alone; the agent checks the rest by SID.
func memberNeverRemoved(gid, member string) string {
	lm := strings.ToLower(member)
	if strings.HasPrefix(lm, "s-1-5-21-") && strings.HasSuffix(lm, "-500") {
		return "the built-in Administrator is never removed from a group"
	}
	if i := strings.IndexByte(lm, '\\'); i >= 0 && strings.HasPrefix(lm[i+1:], "itkjjit_") {
		return "the JIT module's temporary accounts are never removed"
	}
	if gid == "s-1-5-32-545" && (lm == "s-1-5-4" || lm == "s-1-5-11") {
		return "Interactive and Authenticated Users are never removed from Users: sign-in depends on them"
	}
	return ""
}

func normalizeLocalGroups(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Groups []struct {
			Group  *string  `json:"group"`
			Add    []string `json:"add"`
			Remove []string `json:"remove"`
		} `json:"groups"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Groups) == 0 || len(in.Groups) > 20 {
		return nil, settingErr("settings.groups", "1 to 20 groups")
	}
	seen := map[string]int{}
	groups := make([]any, 0, len(in.Groups))
	for i, g := range in.Groups {
		field := fmt.Sprintf("settings.groups[%d]", i)
		if g.Group == nil {
			return nil, settingErr(field+".group", "required")
		}
		gid, err := groupID(*g.Group)
		if err != nil {
			return nil, settingErr(field+".group", "%s", err.Error())
		}
		if j, dup := seen[gid]; dup {
			return nil, settingErr(field+".group", "the same group as groups[%d]; list each group once", j)
		}
		seen[gid] = i
		if len(g.Add) > 50 || len(g.Remove) > 50 || len(g.Add)+len(g.Remove) == 0 {
			return nil, settingErr(field, "add and remove take 0 to 50 members each, at least one in all")
		}
		members := map[string]string{}
		for _, list := range []struct {
			name    string
			members []string
		}{{"add", g.Add}, {"remove", g.Remove}} {
			for k, mb := range list.members {
				at := fmt.Sprintf("%s.%s[%d]", field, list.name, k)
				if !validMember(mb) {
					return nil, settingErr(at, `a SID, or DOMAIN\name, AzureAD\user@example.com, or .\name; at most 256 characters`)
				}
				lm := strings.ToLower(mb)
				if prev, dup := members[lm]; dup {
					if prev == list.name {
						return nil, settingErr(at, "%s is listed twice", mb)
					}
					return nil, settingErr(at, "%s is in both add and remove", mb)
				}
				members[lm] = list.name
				if list.name == "remove" {
					if why := memberNeverRemoved(gid, mb); why != "" {
						return nil, settingErr(at, "%s", why)
					}
				}
			}
		}
		groups = append(groups, map[string]any{"group": *g.Group, "add": emptyIfNil(g.Add), "remove": emptyIfNil(g.Remove)})
	}
	return map[string]any{"groups": groups}, nil
}

func localGroupsKeys(s map[string]any) []string {
	var out []string
	for _, g := range anyList(s["groups"]) {
		gm, _ := g.(map[string]any)
		name, _ := gm["group"].(string)
		gid, err := groupID(name)
		if err != nil {
			continue
		}
		for _, list := range []string{"add", "remove"} {
			for _, mb := range anyStrings(gm[list]) {
				out = append(out, strings.ToLower("group:"+gid+":"+mb))
			}
		}
	}
	return out
}

// ---------------------------------------------------------------- mapped_drives (16.23)

// uncSegmentBad are the characters a share or folder name never holds.
const uncSegmentBad = `\/:*?"<>|`

// checkUNC checks \\server\share[\folder...] (16.23, 16.24): at most 260 characters, no WebDAV (@), at most maxSegs
// names (0: any), each name after the server 1 to segMax characters without segBad. It returns the names.
func checkUNC(path string, maxSegs int, segBad string, segMax int) ([]string, error) {
	if len(path) > 260 || !strings.HasPrefix(path, `\\`) || hasControl(path) {
		return nil, fmt.Errorf(`a UNC path \\server\share, at most 260 characters`)
	}
	if strings.Contains(path, "@") {
		return nil, fmt.Errorf("no @ (WebDAV paths are not offered)")
	}
	segs := strings.Split(path[2:], `\`)
	if len(segs) < 2 || (maxSegs > 0 && len(segs) > maxSegs) {
		return nil, fmt.Errorf(`a UNC path \\server\share`)
	}
	if !validServer(segs[0]) {
		return nil, fmt.Errorf("the server must be a host name or an IPv4 address")
	}
	for _, seg := range segs[1:] {
		if seg == "" || runeLen(seg) > segMax || strings.ContainsAny(seg, segBad) || seg == "." || seg == ".." {
			return nil, fmt.Errorf("each name after the server takes 1 to %d characters, none of %s, and is not . or ..", segMax, segBad)
		}
	}
	return segs, nil
}

func normalizeMappedDrives(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		SkipAdmins *bool `json:"skip_admins"`
		Drives     []struct {
			Letter             *string `json:"letter"`
			Path               *string `json:"path"`
			Label              *string `json:"label"`
			ReplaceUserMapping *bool   `json:"replace_user_mapping"`
			Mode               *string `json:"mode"`
		} `json:"drives"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Drives) == 0 || len(in.Drives) > 20 {
		return nil, settingErr("settings.drives", "1 to 20 drives")
	}
	seen := map[string]bool{}
	drives := make([]any, 0, len(in.Drives))
	for i, d := range in.Drives {
		field := fmt.Sprintf("settings.drives[%d]", i)
		if d.Letter == nil || len(*d.Letter) != 1 || strings.ToUpper(*d.Letter) < "D" || strings.ToUpper(*d.Letter) > "Z" {
			return nil, settingErr(field+".letter", "a letter from D to Z")
		}
		letter := strings.ToUpper(*d.Letter)
		if seen[letter] {
			return nil, settingErr(field+".letter", "%s: is listed twice", letter)
		}
		seen[letter] = true
		if d.Path == nil {
			return nil, settingErr(field+".path", "required")
		}
		segs, err := checkUNC(*d.Path, 0, uncSegmentBad, 80)
		if err != nil {
			return nil, settingErr(field+".path", "%s", err.Error())
		}
		if strings.Contains(strings.ToUpper(segs[1]), "%USERNAME%") {
			return nil, settingErr(field+".path", "%%USERNAME%% may appear only in the folders below the share")
		}
		entry := map[string]any{"letter": letter, "path": *d.Path, "replace_user_mapping": boolOr(d.ReplaceUserMapping, false), "mode": "once"}
		if d.Label != nil {
			if entry["label"], err = cfgText(field+".label", d.Label, 32); err != nil {
				return nil, err
			}
		}
		if d.Mode != nil {
			if entry["mode"], err = oneOf(field+".mode", d.Mode, "once", "enforce"); err != nil {
				return nil, err
			}
		}
		drives = append(drives, entry)
	}
	return map[string]any{"skip_admins": boolOr(in.SkipAdmins, false), "drives": drives}, nil
}

func mappedDrivesKeys(s map[string]any) []string {
	var out []string
	for _, d := range anyList(s["drives"]) {
		dm, _ := d.(map[string]any)
		letter, _ := dm["letter"].(string)
		out = append(out, "drive:"+strings.ToLower(letter))
	}
	return out
}

// ---------------------------------------------------------------- printers (16.24)

var lprQueuePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,32}$`)
var ippQueuePattern = regexp.MustCompile(`^[A-Za-z0-9_.-]+(/[A-Za-z0-9_.-]+)*$`)

// printerNameBad are the characters a printer's name may not hold: \ , and ! break the connection name, and the
// printer cmdlets read * ? [ ] as wildcards (16.24).
const printerNameBad = `\,!*?[]`

func normalizePrinters(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Shared []struct {
			Path *string `json:"path"`
		} `json:"shared"`
		TCPIP []struct {
			Name     *string `json:"name"`
			Address  *string `json:"address"`
			Protocol *string `json:"protocol"`
			Port     *int    `json:"port"`
			Queue    *string `json:"queue"`
			TLS      *bool   `json:"tls"`
			Driver   *string `json:"driver"`
			Location *string `json:"location"`
			Comment  *string `json:"comment"`
		} `json:"tcpip"`
		DefaultPrinter *struct {
			Printer    *string `json:"printer"`
			SkipAdmins *bool   `json:"skip_admins"`
		} `json:"default_printer"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Shared) > 20 || len(in.TCPIP) > 20 {
		return nil, settingErr("settings", "at most 20 shared and 20 TCP/IP printers")
	}
	if len(in.Shared)+len(in.TCPIP) == 0 {
		return nil, settingErr("settings", "add a shared or a TCP/IP printer")
	}
	names := map[string]bool{}
	shared := make([]any, 0, len(in.Shared))
	for i, p := range in.Shared {
		field := fmt.Sprintf("settings.shared[%d].path", i)
		if p.Path == nil {
			return nil, settingErr(field, "required")
		}
		if _, err := checkUNC(*p.Path, 2, printerNameBad, 80); err != nil {
			return nil, settingErr(field, `\\server\printer: the printer's name 1 to 80 characters, none of `+printerNameBad)
		}
		if names[strings.ToLower(*p.Path)] {
			return nil, settingErr(field, "%s is listed twice", *p.Path)
		}
		names[strings.ToLower(*p.Path)] = true
		shared = append(shared, map[string]any{"path": *p.Path})
	}
	tcpip := make([]any, 0, len(in.TCPIP))
	for i, p := range in.TCPIP {
		field := fmt.Sprintf("settings.tcpip[%d]", i)
		name, err := cfgText(field+".name", p.Name, 100)
		if err != nil || strings.ContainsAny(name, printerNameBad) {
			return nil, settingErr(field+".name", "1 to 100 characters, none of "+printerNameBad+" and no control characters")
		}
		if names[strings.ToLower(name)] {
			return nil, settingErr(field+".name", "%s is listed twice", name)
		}
		names[strings.ToLower(name)] = true
		if p.Address == nil || !validServer(*p.Address) {
			return nil, settingErr(field+".address", "a host name or an IPv4 address")
		}
		protocol, err := oneOf(field+".protocol", p.Protocol, "raw", "lpr", "ipp")
		if err != nil {
			return nil, err
		}
		tls := boolOr(p.TLS, false)
		if tls && protocol != "ipp" {
			return nil, settingErr(field+".tls", "only with ipp")
		}
		port := map[string]int{"raw": 9100, "lpr": 515, "ipp": 631}[protocol]
		if protocol == "ipp" && tls {
			port = 443
		}
		if p.Port != nil {
			if port, err = intIn(field+".port", p.Port, 1, 65535); err != nil {
				return nil, err
			}
		}
		entry := map[string]any{"name": name, "address": *p.Address, "protocol": protocol, "port": port}
		switch protocol {
		case "raw":
			if p.Queue != nil {
				return nil, settingErr(field+".queue", "only with lpr or ipp")
			}
		case "lpr":
			if p.Queue == nil || !lprQueuePattern.MatchString(*p.Queue) {
				return nil, settingErr(field+".queue", "required with lpr: 1 to 32 letters, digits, _, and -")
			}
			entry["queue"] = *p.Queue
		case "ipp":
			entry["queue"], entry["tls"] = "ipp/print", tls
			if p.Queue != nil {
				if len(*p.Queue) > 128 || !ippQueuePattern.MatchString(*p.Queue) {
					return nil, settingErr(field+".queue", "the printer's path on the device, at most 128 letters, digits, _, -, ., and /")
				}
				entry["queue"] = *p.Queue
			}
		}
		if protocol == "ipp" {
			if p.Driver != nil {
				return nil, settingErr(field+".driver", "IPP printers use Windows' IPP class driver")
			}
		} else {
			entry["driver"] = "pcl6"
			if p.Driver != nil {
				if entry["driver"], err = oneOf(field+".driver", p.Driver, "pcl6", "postscript"); err != nil {
					return nil, err
				}
			}
		}
		for _, f := range []struct {
			name string
			v    *string
		}{{"location", p.Location}, {"comment", p.Comment}} {
			if f.v != nil {
				if runeLen(*f.v) > 256 || hasControl(*f.v) {
					return nil, settingErr(field+"."+f.name, "at most 256 characters, no control characters")
				}
				entry[f.name] = *f.v
			}
		}
		tcpip = append(tcpip, entry)
	}
	out := map[string]any{"shared": shared, "tcpip": tcpip}
	if d := in.DefaultPrinter; d != nil {
		if d.Printer == nil || !names[strings.ToLower(*d.Printer)] {
			return nil, settingErr("settings.default_printer.printer", "must name one of this part's printers (a TCP/IP printer's name or a shared printer's path)")
		}
		out["default_printer"] = map[string]any{"printer": *d.Printer, "skip_admins": boolOr(d.SkipAdmins, false)}
	}
	return out, nil
}

func printersKeys(s map[string]any) []string {
	var out []string
	for _, p := range anyList(s["shared"]) {
		pm, _ := p.(map[string]any)
		path, _ := pm["path"].(string)
		out = append(out, "printer:"+strings.ToLower(path))
	}
	for _, p := range anyList(s["tcpip"]) {
		pm, _ := p.(map[string]any)
		name, _ := pm["name"].(string)
		out = append(out, "printer:"+strings.ToLower(name))
	}
	if s["default_printer"] != nil {
		out = append(out, "printer:default")
	}
	return out
}

// ---------------------------------------------------------------- certificates (16.25)

var certStores = []string{"root", "ca", "trusted_publisher"}

// cfgCert is a parsed certificate of a certificates part.
type cfgCert struct {
	cert       *x509.Certificate
	thumbprint string // SHA-1 of the DER, lowercase hex
	selfIssued bool   // issuer equals subject (the agent's test for ca, 16.25)
	selfSigned bool   // self-issued, and its signature verifies with its own key in an algorithm the agent checks
}

// rootSignatureAlgorithms are the self-signatures the agent can verify (16.25): RSA PKCS #1 with SHA-256, -384, or -512
// (keys of 2,048 to 8,192 bits), or ECDSA with SHA-256 or -384 on P-256 or P-384.
var rootSignatureAlgorithms = map[x509.SignatureAlgorithm]bool{x509.SHA256WithRSA: true, x509.SHA384WithRSA: true, x509.SHA512WithRSA: true,
	x509.ECDSAWithSHA256: true, x509.ECDSAWithSHA384: true}

// rootSignatureCheckable reports whether the agent can verify a root's self-signature.
func rootSignatureCheckable(cert *x509.Certificate) bool {
	if !rootSignatureAlgorithms[cert.SignatureAlgorithm] {
		return false
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return k.N.BitLen() <= 8192
	case *ecdsa.PublicKey:
		n := k.Curve.Params().Name
		return n == "P-256" || n == "P-384"
	}
	return false
}

// parseCertData reads one certificate given as PEM (one CERTIFICATE block) or as the base64 of its DER.
func parseCertData(data string) (*cfgCert, error) {
	if data == "" || len(data) > 16384 {
		return nil, fmt.Errorf("one certificate, at most 16,384 characters")
	}
	var der []byte
	if strings.Contains(data, "-----BEGIN") {
		rest := []byte(data)
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if strings.Contains(block.Type, "PRIVATE KEY") {
				return nil, fmt.Errorf("no private keys: give the certificate alone")
			}
			if block.Type != "CERTIFICATE" {
				return nil, fmt.Errorf("a PEM %s block is not a certificate", block.Type)
			}
			if der != nil {
				return nil, fmt.Errorf("one certificate per entry")
			}
			der = block.Bytes
		}
		if der == nil || strings.TrimSpace(string(rest)) != "" {
			return nil, fmt.Errorf("PEM with one CERTIFICATE block")
		}
	} else {
		b, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(data), ""))
		if err != nil {
			return nil, fmt.Errorf("PEM with one CERTIFICATE block, or the base64 of the certificate's DER")
		}
		der = b
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("not an X.509 certificate (a PFX, which holds a private key, is refused)")
	}
	sum := sha1.Sum(cert.Raw)
	c := &cfgCert{cert: cert, thumbprint: hex.EncodeToString(sum[:])}
	c.selfIssued = string(cert.RawIssuer) == string(cert.RawSubject)
	c.selfSigned = c.selfIssued && rootSignatureCheckable(cert) &&
		cert.CheckSignature(cert.SignatureAlgorithm, cert.RawTBSCertificate, cert.Signature) == nil
	return c, nil
}

// checkCert applies the rules of 16.25 for a store.
func checkCert(c *cfgCert, store string, now time.Time) error {
	cert := c.cert
	if now.After(cert.NotAfter) {
		return fmt.Errorf("expired on %s", cert.NotAfter.UTC().Format("2006-01-02"))
	}
	switch k := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		if k.N.BitLen() < 2048 {
			return fmt.Errorf("an RSA key of %d bits; at least 2,048", k.N.BitLen())
		}
	case *ecdsa.PublicKey:
		if k.Curve.Params().BitSize < 256 {
			return fmt.Errorf("an EC key of %d bits; at least 256", k.Curve.Params().BitSize)
		}
	default:
		return fmt.Errorf("the key must be RSA (at least 2,048 bits) or EC (at least 256)")
	}
	isCA := cert.BasicConstraintsValid && cert.IsCA
	switch store {
	case "root":
		if !c.selfIssued {
			return fmt.Errorf("not self-signed; a root certificate is its own issuer (put an intermediate in ca)")
		}
		if !rootSignatureCheckable(cert) {
			return fmt.Errorf("its signature algorithm (%s) cannot be checked by the agent: a root must be signed with RSA "+
				"(SHA-256, -384, or -512, a key of at most 8,192 bits) or ECDSA on P-256 or P-384 (SHA-256 or -384)", cert.SignatureAlgorithm)
		}
		if !c.selfSigned {
			return fmt.Errorf("its signature does not verify with its own key, so it is not self-signed")
		}
		if cert.BasicConstraintsValid && !cert.IsCA {
			return fmt.Errorf("its basic constraints say it is not a CA")
		}
	case "ca":
		if !isCA {
			return fmt.Errorf("not a CA (its basic constraints must say CA)")
		}
		if c.selfIssued {
			return fmt.Errorf("a self-signed certificate belongs in root")
		}
	case "trusted_publisher":
		if isCA {
			return fmt.Errorf("a CA certificate does not belong in trusted_publisher")
		}
	}
	return nil
}

// certNow is the clock the expiry check uses (tests set it).
var certNow = time.Now

func normalizeCertificates(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Certificates []struct {
			Store *string `json:"store"`
			Name  *string `json:"name"`
			Data  *string `json:"data"`
		} `json:"certificates"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Certificates) == 0 || len(in.Certificates) > 20 {
		return nil, settingErr("settings.certificates", "1 to 20 certificates")
	}
	seen := map[string]int{}
	certs := make([]any, 0, len(in.Certificates))
	for i, c := range in.Certificates {
		field := fmt.Sprintf("settings.certificates[%d]", i)
		store, err := oneOf(field+".store", c.Store, certStores...)
		if err != nil {
			return nil, err
		}
		if c.Data == nil {
			return nil, settingErr(field+".data", "required")
		}
		parsed, err := parseCertData(*c.Data)
		if err != nil {
			return nil, settingErr(field+".data", "%s", err.Error())
		}
		if err := checkCert(parsed, store, certNow()); err != nil {
			return nil, settingErr(field+".data", "%s", err.Error())
		}
		if j, dup := seen[parsed.thumbprint]; dup {
			return nil, settingErr(field+".data", "the same certificate as certificates[%d]", j)
		}
		seen[parsed.thumbprint] = i
		entry := map[string]any{"store": store, "data": *c.Data}
		if c.Name != nil {
			if entry["name"], err = cfgText(field+".name", c.Name, 100); err != nil {
				return nil, err
			}
		}
		certs = append(certs, entry)
	}
	return map[string]any{"certificates": certs}, nil
}

// storedCerts parses a stored part's certificates (entries that no longer parse are left out).
func storedCerts(s map[string]any) []struct {
	store string
	c     *cfgCert
} {
	var out []struct {
		store string
		c     *cfgCert
	}
	for _, e := range anyList(s["certificates"]) {
		em, _ := e.(map[string]any)
		store, _ := em["store"].(string)
		data, _ := em["data"].(string)
		if c, err := parseCertData(data); err == nil {
			out = append(out, struct {
				store string
				c     *cfgCert
			}{store, c})
		}
	}
	return out
}

func certificatesKeys(s map[string]any) []string {
	var out []string
	for _, e := range storedCerts(s) {
		out = append(out, "cert:"+e.store+":"+e.c.thumbprint)
	}
	return out
}

// certificateDetails is what the API shows of a stored part's certificates: thumbprint, subject, issuer, validity.
func certificateDetails(s map[string]any) []map[string]any {
	out := []map[string]any{}
	now := certNow()
	for _, e := range storedCerts(s) {
		c := e.c.cert
		out = append(out, map[string]any{"store": e.store, "thumbprint": e.c.thumbprint, "subject": c.Subject.String(),
			"issuer": c.Issuer.String(), "not_before": c.NotBefore.UTC(), "not_after": c.NotAfter.UTC(), "self_signed": e.c.selfSigned,
			"expired": now.After(c.NotAfter), "not_yet_valid": now.Before(c.NotBefore)})
	}
	return out
}

// ---------------------------------------------------------------- wifi enterprise (16.26)

type wifiEAPIn struct {
	Method                *string  `json:"method"`
	Authentication        *string  `json:"authentication"`
	Credentials           *string  `json:"credentials"`
	ServerNames           []string `json:"server_names"`
	TrustedRootThumbprint []string `json:"trusted_root_thumbprints"`
	// RootsOnDevices (server only, never sent to agents): the technician says the trusted roots are on the devices
	// already, so they need not be in a certificates part of the bundle.
	RootsOnDevices *bool `json:"roots_on_devices"`
}

var thumbprintPattern = regexp.MustCompile(`^[0-9A-Fa-f]{40}$`)

func normalizeWifiEAP(in *wifiEAPIn) (map[string]any, error) {
	method, err := oneOf("settings.eap.method", in.Method, "peap_mschapv2")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"method": method, "authentication": "user", "credentials": "windows_sign_in"}
	if in.Authentication != nil {
		if out["authentication"], err = oneOf("settings.eap.authentication", in.Authentication, "user", "machine", "machine_or_user"); err != nil {
			return nil, err
		}
	}
	if in.Credentials != nil {
		if out["credentials"], err = oneOf("settings.eap.credentials", in.Credentials, "windows_sign_in", "prompt"); err != nil {
			return nil, err
		}
	}
	if len(in.ServerNames) == 0 || len(in.ServerNames) > 10 {
		return nil, settingErr("settings.eap.server_names", "1 to 10 host names of the RADIUS server")
	}
	for i, n := range in.ServerNames {
		if !validHostName(n) {
			return nil, settingErr(fmt.Sprintf("settings.eap.server_names[%d]", i), "a host name: letters, digits, -, and ., at most 253")
		}
	}
	if len(in.TrustedRootThumbprint) == 0 || len(in.TrustedRootThumbprint) > 10 {
		return nil, settingErr("settings.eap.trusted_root_thumbprints", "1 to 10 SHA-1 thumbprints (40 hex digits)")
	}
	roots := make([]string, 0, len(in.TrustedRootThumbprint))
	for i, t := range in.TrustedRootThumbprint {
		t = strings.ToLower(strings.ReplaceAll(t, " ", ""))
		if !thumbprintPattern.MatchString(t) {
			return nil, settingErr(fmt.Sprintf("settings.eap.trusted_root_thumbprints[%d]", i), "a SHA-1 thumbprint: 40 hex digits")
		}
		if !slices.Contains(roots, t) {
			roots = append(roots, t)
		}
	}
	out["server_names"], out["trusted_root_thumbprints"] = in.ServerNames, roots
	if in.RootsOnDevices != nil && *in.RootsOnDevices {
		out["roots_on_devices"] = true
	}
	return out, nil
}

// checkEnterpriseRoots asks that each trusted root of an enterprise Wi-Fi part is a root certificate in a certificates
// part of the same bundle, unless the part says the roots are on the devices already (16.26).
func checkEnterpriseRoots(parts []cfgPart) error {
	roots := map[string]bool{}
	for _, p := range parts {
		if p.Type == "certificates" {
			for _, e := range storedCerts(p.Settings) {
				if e.store == "root" {
					roots[e.c.thumbprint] = true
				}
			}
		}
	}
	for i, p := range parts {
		eap, _ := p.Settings["eap"].(map[string]any)
		if p.Type != "wifi" || eap == nil || eap["roots_on_devices"] == true {
			continue
		}
		for _, t := range anyStrings(eap["trusted_root_thumbprints"]) {
			if !roots[t] {
				return fmt.Errorf("parts[%d].settings.eap.trusted_root_thumbprints: %s is not a root certificate in a certificates part of this "+
					"configuration; add it there, or set roots_on_devices when the devices have it already", i, t)
			}
		}
	}
	return nil
}

// ---------------------------------------------------------------- firewall_rules (16.27)

var (
	firewallAddressKeywords = []string{"local_subnet", "dns", "dhcp", "default_gateway", "intranet", "internet"}
	firewallProgramPrefixes = []string{`%programfiles%\`, `%programfiles(x86)%\`, `%programdata%\`, `%systemroot%\`, `%systemdrive%\`}
	drivePathPattern        = regexp.MustCompile(`^[A-Za-z]:\\`)
)

// asciiDigits reports whether s is 1 to max ASCII digits (no sign, no spaces).
func asciiDigits(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// validPortEntry: a port from 1 to 65,535 or a range a-b, digits only (a leading zero is allowed, as the agent reads it).
func validPortEntry(s string) bool {
	lo, hi, isRange := strings.Cut(s, "-")
	if !asciiDigits(lo, 5) || (isRange && !asciiDigits(hi, 5)) {
		return false
	}
	a, _ := strconv.Atoi(lo)
	if a < 1 || a > 65535 {
		return false
	}
	if !isRange {
		return true
	}
	b, _ := strconv.Atoi(hi)
	return b >= a && b <= 65535
}

func validFirewallAddress(s string) bool {
	if slices.Contains(firewallAddressKeywords, s) || net.ParseIP(s) != nil {
		return true
	}
	if _, _, err := net.ParseCIDR(s); err == nil {
		return true
	}
	lo, hi, ok := strings.Cut(s, "-")
	a, b := net.ParseIP(lo), net.ParseIP(hi)
	return ok && a != nil && b != nil && (a.To4() == nil) == (b.To4() == nil)
}

// blocksDHCP reports whether an outbound block rule could keep a device from getting or renewing its network address
// (blocks_dhcp in the agent is the same rule). Such a rule does no harm until the address runs out, so the agent could not
// find it by checking its connection. Windows asks from port 68 to 67 (IPv6: 546 to 547), in svchost.exe, and at the latest
// when nobody renews the address it asks every computer of the network.
func blocksDHCP(rule map[string]any) bool {
	if rule["direction"] != "out" || rule["action"] != "block" || rule["enabled"] == false {
		return false
	}
	if p := rule["protocol"]; p != "any" && p != "udp" && p != int64(17) {
		return false
	}
	if p, ok := rule["program"].(string); ok && !strings.HasSuffix(strings.ToLower(p), `\svchost.exe`) {
		return false
	}
	hits := func(list any, port int) bool {
		ports, _ := list.([]string)
		return len(ports) == 0 || slices.ContainsFunc(ports, func(p string) bool {
			lo, hi, isRange := strings.Cut(p, "-")
			a, _ := strconv.Atoi(lo)
			b := a
			if isRange {
				b, _ = strconv.Atoi(hi)
			}
			return a <= port && port <= b
		})
	}
	addresses, _ := rule["remote_addresses"].([]string)
	for _, q := range []struct {
		local, remote int
		everybody     string
	}{{68, 67, "255.255.255.255"}, {546, 547, "ff02::1:2"}} {
		if hits(rule["local_ports"], q.local) && hits(rule["remote_ports"], q.remote) && (len(addresses) == 0 ||
			slices.ContainsFunc(addresses, func(a string) bool { return firewallAddressHolds(a, net.ParseIP(q.everybody)) })) {
			return true
		}
	}
	return false
}

// firewallAddressHolds reports whether an entry of remote_addresses holds the address with which Windows asks for a network
// address. Of the keywords, the ones for the device's own network do.
func firewallAddressHolds(entry string, ip net.IP) bool {
	if slices.Contains(firewallAddressKeywords, entry) {
		return slices.Contains([]string{"dhcp", "local_subnet", "intranet"}, entry)
	}
	if _, n, err := net.ParseCIDR(entry); err == nil {
		return n.Contains(ip)
	}
	lo, hi, isRange := strings.Cut(entry, "-")
	a, b := net.ParseIP(lo), net.ParseIP(hi)
	if !isRange {
		return a.Equal(ip)
	}
	return a != nil && b != nil && (a.To4() == nil) == (ip.To4() == nil) && bytes.Compare(a.To16(), ip.To16()) <= 0 && bytes.Compare(ip.To16(), b.To16()) <= 0
}

func validFirewallProgram(p string) bool {
	if p == "" || len(p) > 260 || hasControl(p) || strings.ContainsAny(p, `/*?"<>|`) || strings.HasPrefix(p, `\\`) {
		return false
	}
	for _, seg := range strings.Split(p, `\`) {
		if seg == ".." {
			return false
		}
	}
	if drivePathPattern.MatchString(p) {
		return true
	}
	lp := strings.ToLower(p)
	for _, pre := range firewallProgramPrefixes {
		if strings.HasPrefix(lp, pre) {
			return true
		}
	}
	return false
}

func normalizeFirewallRules(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Rules []struct {
			Name            *string         `json:"name"`
			Direction       *string         `json:"direction"`
			Action          *string         `json:"action"`
			Protocol        json.RawMessage `json:"protocol"`
			LocalPorts      []string        `json:"local_ports"`
			RemotePorts     []string        `json:"remote_ports"`
			RemoteAddresses []string        `json:"remote_addresses"`
			Program         *string         `json:"program"`
			Profiles        []string        `json:"profiles"`
			Enabled         *bool           `json:"enabled"`
		} `json:"rules"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Rules) == 0 || len(in.Rules) > 100 {
		return nil, settingErr("settings.rules", "1 to 100 rules")
	}
	seen := map[string]int{}
	rules := make([]any, 0, len(in.Rules))
	for i, r := range in.Rules {
		field := fmt.Sprintf("settings.rules[%d]", i)
		name, err := cfgText(field+".name", r.Name, 80)
		if err != nil {
			return nil, err
		}
		if j, dup := seen[strings.ToLower(name)]; dup {
			return nil, settingErr(field+".name", "the same name as rules[%d]", j)
		}
		seen[strings.ToLower(name)] = i
		entry := map[string]any{"name": name}
		if entry["direction"], err = oneOf(field+".direction", r.Direction, "in", "out"); err != nil {
			return nil, err
		}
		if entry["action"], err = oneOf(field+".action", r.Action, "allow", "block"); err != nil {
			return nil, err
		}
		var protocol any = "any"
		if p := strings.TrimSpace(string(r.Protocol)); p != "" && p != "null" {
			var s string
			var n json.Number
			switch {
			case json.Unmarshal(r.Protocol, &s) == nil && slices.Contains([]string{"any", "tcp", "udp", "icmpv4", "icmpv6"}, s):
				protocol = s
			case json.Unmarshal(r.Protocol, &n) == nil:
				v, err := n.Int64()
				if err != nil || v < 0 || v > 255 {
					return nil, settingErr(field+".protocol", "any, tcp, udp, icmpv4, icmpv6, or a protocol number from 0 to 255")
				}
				protocol = v
			default:
				return nil, settingErr(field+".protocol", "any, tcp, udp, icmpv4, icmpv6, or a protocol number from 0 to 255")
			}
		}
		entry["protocol"] = protocol
		for _, ports := range []struct {
			name string
			list []string
		}{{"local_ports", r.LocalPorts}, {"remote_ports", r.RemotePorts}} {
			if len(ports.list) == 0 {
				entry[ports.name] = []string{}
				continue
			}
			if protocol != "tcp" && protocol != "udp" {
				return nil, settingErr(field+"."+ports.name, "only with protocol tcp or udp")
			}
			if len(ports.list) > 20 {
				return nil, settingErr(field+"."+ports.name, "at most 20 entries")
			}
			for k, p := range ports.list {
				if !validPortEntry(p) {
					return nil, settingErr(fmt.Sprintf("%s.%s[%d]", field, ports.name, k), "a port from 1 to 65,535, or a range a-b")
				}
			}
			entry[ports.name] = ports.list
		}
		if len(r.RemoteAddresses) > 50 {
			return nil, settingErr(field+".remote_addresses", "at most 50 entries")
		}
		for k, a := range r.RemoteAddresses {
			if !validFirewallAddress(a) {
				return nil, settingErr(fmt.Sprintf("%s.remote_addresses[%d]", field, k),
					"an IP address, a CIDR range, a range a-b, or one of %s", cfgOrList(firewallAddressKeywords))
			}
		}
		entry["remote_addresses"] = emptyIfNil(r.RemoteAddresses)
		if r.Program != nil {
			if !validFirewallProgram(*r.Program) {
				return nil, settingErr(field+".program", "%s", `a full path (C:\...) or one starting %ProgramFiles%, %ProgramFiles(x86)%, `+
					"%ProgramData%, %SystemRoot%, or %SystemDrive%; at most 260 characters, no .. and no UNC path")
			}
			entry["program"] = *r.Program
		}
		profiles := []string{"domain", "private", "public"}
		if r.Profiles != nil {
			if len(r.Profiles) == 0 {
				return nil, settingErr(field+".profiles", "choose at least one of domain, private, public, or leave it out for all")
			}
			profiles = nil
			for _, p := range r.Profiles {
				if !slices.Contains([]string{"domain", "private", "public"}, p) || slices.Contains(profiles, p) {
					return nil, settingErr(field+".profiles", "each of domain, private, and public at most once")
				}
				profiles = append(profiles, p)
			}
		}
		entry["profiles"], entry["enabled"] = profiles, boolOr(r.Enabled, true)
		if blocksDHCP(entry) {
			return nil, settingErr(field, "this rule would block DHCP, so devices would lose their network address when it runs out; use tcp, or udp with "+
				"remote ports other than 67 and 547 (all but DNS and DHCP: 1-52, 54-66, 68-546, 548-65535)")
		}
		rules = append(rules, entry)
	}
	return map[string]any{"rules": rules}, nil
}

func firewallRulesKeys(s map[string]any) []string {
	var out []string
	for _, r := range anyList(s["rules"]) {
		rm, _ := r.(map[string]any)
		name, _ := rm["name"].(string)
		out = append(out, "firewall:"+cfgPartToken+":"+strings.ToLower(name))
	}
	return out
}

// ---------------------------------------------------------------- vpn (16.28)

var vpnAuthentication = map[string][]string{
	"ikev2":     {"eap_mschapv2", "machine_certificate"},
	"sstp":      {"mschapv2", "eap_mschapv2"},
	"l2tp":      {"mschapv2", "eap_mschapv2"},
	"automatic": {"mschapv2", "eap_mschapv2"},
}

func normalizeVPN(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Name                *string  `json:"name"`
		Server              *string  `json:"server"`
		Tunnel              *string  `json:"tunnel"`
		Authentication      *string  `json:"authentication"`
		SplitTunneling      *bool    `json:"split_tunneling"`
		Routes              []string `json:"routes"`
		DNSSuffix           *string  `json:"dns_suffix"`
		RememberCredentials *bool    `json:"remember_credentials"`
		ReplaceExisting     *bool    `json:"replace_existing"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	name, err := cfgText("settings.name", in.Name, 100)
	if err != nil || strings.ContainsAny(name, `\/:*?"<>|[]`) {
		return nil, settingErr("settings.name", `1 to 100 characters, none of \/:*?"<>|[] or control characters`)
	}
	if in.Server == nil || len(*in.Server) > 255 || !validHost(*in.Server) {
		return nil, settingErr("settings.server", "a host name or an IP address")
	}
	tunnel, err := oneOf("settings.tunnel", in.Tunnel, "ikev2", "sstp", "l2tp", "automatic")
	if err != nil {
		return nil, err
	}
	auth := vpnAuthentication[tunnel][0]
	if in.Authentication != nil {
		if auth, err = oneOf("settings.authentication", in.Authentication, vpnAuthentication[tunnel]...); err != nil {
			return nil, settingErr("settings.authentication", "with %s: %s", tunnel, cfgOrList(vpnAuthentication[tunnel]))
		}
	}
	split := boolOr(in.SplitTunneling, false)
	if len(in.Routes) > 0 && !split {
		return nil, settingErr("settings.routes", "only with split_tunneling")
	}
	if len(in.Routes) > 50 {
		return nil, settingErr("settings.routes", "at most 50 routes")
	}
	for i, r := range in.Routes {
		if _, _, err := net.ParseCIDR(r); err != nil {
			return nil, settingErr(fmt.Sprintf("settings.routes[%d]", i), "a CIDR range (10.20.0.0/16)")
		}
	}
	out := map[string]any{"name": name, "server": *in.Server, "tunnel": tunnel, "authentication": auth, "split_tunneling": split,
		"routes": emptyIfNil(in.Routes), "remember_credentials": boolOr(in.RememberCredentials, true),
		"replace_existing": boolOr(in.ReplaceExisting, false)}
	if in.DNSSuffix != nil {
		if !validHostName(*in.DNSSuffix) {
			return nil, settingErr("settings.dns_suffix", "a DNS name")
		}
		out["dns_suffix"] = *in.DNSSuffix
	}
	return out, nil
}

func vpnKeys(s map[string]any) []string {
	name, _ := s["name"].(string)
	return []string{"vpn:" + strings.ToLower(name)}
}

func checkVPNSecrets(s map[string]any, secrets map[string]string) error {
	if s["tunnel"] != "l2tp" {
		return nil
	}
	p, ok := secrets["psk"]
	if !ok || p == "" {
		return settingErr("secrets.psk", "required for L2TP: the pre-shared key")
	}
	if len(p) > 255 {
		return settingErr("secrets.psk", "1 to 255 printable ASCII characters")
	}
	for i := 0; i < len(p); i++ {
		if p[i] < 0x20 || p[i] > 0x7e {
			return settingErr("secrets.psk", "1 to 255 printable ASCII characters")
		}
	}
	return nil
}

// ---------------------------------------------------------------- onedrive (16.29)

var guidPattern = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)

func normalizeOneDrive(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		TenantID     *string `json:"tenant_id"`
		FolderBackup *struct {
			Folders     []string `json:"folders"`
			Notify      *bool    `json:"notify"`
			BlockOptOut *bool    `json:"block_opt_out"`
		} `json:"folder_backup"`
		FilesOnDemand       *bool `json:"files_on_demand"`
		SilentAccountConfig *bool `json:"silent_account_config"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	if fb := in.FolderBackup; fb != nil {
		if in.TenantID == nil || !guidPattern.MatchString(*in.TenantID) {
			return nil, settingErr("settings.tenant_id", "required with folder_backup: the organization's Entra ID tenant ID (a GUID)")
		}
		if len(fb.Folders) == 0 {
			return nil, settingErr("settings.folder_backup.folders", "choose desktop, documents, pictures, or several")
		}
		var folders []string
		for _, f := range fb.Folders {
			if !slices.Contains([]string{"desktop", "documents", "pictures"}, f) || slices.Contains(folders, f) {
				return nil, settingErr("settings.folder_backup.folders", "each of desktop, documents, and pictures at most once")
			}
			folders = append(folders, f)
		}
		out["tenant_id"] = strings.ToLower(*in.TenantID)
		out["folder_backup"] = map[string]any{"folders": folders, "notify": boolOr(fb.Notify, false), "block_opt_out": boolOr(fb.BlockOptOut, false)}
	} else if in.TenantID != nil {
		return nil, settingErr("settings.tenant_id", "only with folder_backup")
	}
	if in.FilesOnDemand != nil {
		out["files_on_demand"] = *in.FilesOnDemand
	}
	if in.SilentAccountConfig != nil {
		out["silent_account_config"] = *in.SilentAccountConfig
	}
	return out, atLeastOne(out)
}

func oneDriveKeys(s map[string]any) []string {
	var out []string
	for _, k := range []string{"folder_backup", "files_on_demand", "silent_account_config"} {
		if s[k] != nil {
			out = append(out, "onedrive:"+k)
		}
	}
	return out
}

// ---------------------------------------------------------------- remote_desktop (16.30)

func normalizeRemoteDesktop(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Enabled     *bool `json:"enabled"`
		NLARequired *bool `json:"nla_required"`
		Firewall    *bool `json:"firewall"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for k, v := range map[string]*bool{"enabled": in.Enabled, "nla_required": in.NLARequired, "firewall": in.Firewall} {
		if v != nil {
			out[k] = *v
		}
	}
	return out, atLeastOne(out)
}

func remoteDesktopKeys(s map[string]any) []string { return prefixedKeys("rdp:", s) }

// ---------------------------------------------------------------- office (16.31)

var (
	officeApps = []string{"word", "excel", "powerpoint", "access", "visio"}
	// officeProtectedViewApps are the apps protected_view applies to (16.31).
	officeProtectedViewApps = []string{"word", "excel", "powerpoint"}
	officeUserSettings      = []string{"block_internet_macros", "vba_warnings", "protected_view"}
	officeChannels          = []string{"current", "current_preview", "monthly_enterprise", "semi_annual", "semi_annual_preview"}
)

func normalizeOffice(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Apps                []string `json:"apps"`
		BlockInternetMacros *bool    `json:"block_internet_macros"`
		VBAWarnings         *string  `json:"vba_warnings"`
		ProtectedView       *struct {
			InternetFiles   *bool `json:"internet_files"`
			Attachments     *bool `json:"attachments"`
			UnsafeLocations *bool `json:"unsafe_locations"`
		} `json:"protected_view"`
		UpdateChannel *string `json:"update_channel"`
		SkipAdmins    *bool   `json:"skip_admins"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	var err error
	if in.BlockInternetMacros != nil {
		out["block_internet_macros"] = *in.BlockInternetMacros
	}
	if in.VBAWarnings != nil {
		if out["vba_warnings"], err = oneOf("settings.vba_warnings", in.VBAWarnings, "disable_all", "disable_with_notification",
			"disable_except_signed"); err != nil {
			return nil, err
		}
	}
	if pv := in.ProtectedView; pv != nil {
		m := map[string]any{}
		for k, v := range map[string]*bool{"internet_files": pv.InternetFiles, "attachments": pv.Attachments, "unsafe_locations": pv.UnsafeLocations} {
			if v != nil {
				m[k] = *v
			}
		}
		if len(m) == 0 {
			return nil, settingErr("settings.protected_view", "set internet_files, attachments, or unsafe_locations")
		}
		out["protected_view"] = m
	}
	if in.UpdateChannel != nil {
		if out["update_channel"], err = oneOf("settings.update_channel", in.UpdateChannel, officeChannels...); err != nil {
			return nil, err
		}
	}
	if err := atLeastOne(out); err != nil {
		return nil, err
	}
	apps := []string{"word", "excel", "powerpoint"}
	if in.Apps != nil {
		if len(in.Apps) == 0 {
			return nil, settingErr("settings.apps", "choose at least one app, or leave it out for Word, Excel, and PowerPoint")
		}
		apps = nil
		for _, a := range in.Apps {
			if !slices.Contains(officeApps, a) || slices.Contains(apps, a) {
				return nil, settingErr("settings.apps", "each of %s at most once", cfgOrList(officeApps))
			}
			apps = append(apps, a)
		}
	}
	out["apps"], out["skip_admins"] = apps, boolOr(in.SkipAdmins, false)
	return out, nil
}

func officeKeys(s map[string]any) []string {
	var out []string
	for _, app := range anyStrings(s["apps"]) {
		for _, k := range officeUserSettings {
			if s[k] == nil || (k == "protected_view" && !slices.Contains(officeProtectedViewApps, app)) {
				continue
			}
			out = append(out, "office:"+app+"."+k)
		}
	}
	if s["update_channel"] != nil {
		out = append(out, "office:update_channel")
	}
	return out
}

// ---------------------------------------------------------------- registry places (16.18)

// stage3Denied is the stage 3 part of the never-written list (16.18).
func stage3Denied() []regRule {
	const certWhy = "a certificate store; use the certificates type, which checks what it adds"
	const nameWhy = "the device's name and domain; use the device_name and domain_join types"
	const lapsWhy = "Windows' own local administrator password management, which admin_password steps aside for"
	out := []regRule{
		regKey("machine", `SOFTWARE\Microsoft\SystemCertificates`, certWhy),
		regKey("machine", `SOFTWARE\Policies\Microsoft\SystemCertificates`, certWhy),
		regKey("machine", `SOFTWARE\Microsoft\EnterpriseCertificates`, certWhy),
		regKey("machine", `SYSTEM\CurrentControlSet\Control\ComputerName`, nameWhy),
		regKey("machine", `SYSTEM\CurrentControlSet\Control\Print\Connections`, "per-machine printer connections; use the printers type"),
		regKey("machine", `SOFTWARE\Microsoft\Policies\LAPS`, lapsWhy),
		regKey("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS`, lapsWhy),
		regKey("machine", `SOFTWARE\Microsoft\Windows\CurrentVersion\LAPS`, lapsWhy),
		regKey("machine", `SOFTWARE\Policies\Microsoft Services\AdmPwd`, lapsWhy),
		regKey("user", `Network`, "mapped drives; use the mapped_drives type"),
		// A user's own certificate stores: a root planted there would be trusted for that user without the checks.
		regKey("user", `Software\Microsoft\SystemCertificates`, certWhy),
		regKey("user", `Software\Policies\Microsoft\SystemCertificates`, certWhy),
	}
	out = append(out, regValues("machine", `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters`, nameWhy,
		"Hostname", "NV Hostname", "Domain", "NV Domain")...)
	out = append(out, regValues("machine", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`,
		"the Remote Desktop port is never changed", "PortNumber")...)
	return out
}

// stage3Typed is the stage 3 types' typed places (16.18 to 16.31).
func stage3Typed() []regRule {
	var out []regRule
	own := func(owner, hive, path string, names ...string) {
		for _, r := range regValues(hive, path, "", names...) {
			r.owner = owner
			out = append(out, r)
		}
	}
	// mapped_drives owns the keys Network\<one letter> (with their values) and the labels of MountPoints2\##server#share
	// (16.23); the rest of Network stays on the never-written list (16.18).
	for l := 'a'; l <= 'z'; l++ {
		r := regKey("user", `Network\`+string(l), "")
		r.owner = "mapped_drives"
		out = append(out, r)
	}
	own("mapped_drives", "user", `Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2\##*`, "_LabelFromReg")
	own("printers", "user", `Software\Microsoft\Windows NT\CurrentVersion\Windows`, "LegacyDefaultPrinterMode")
	own("remote_desktop", "machine", `SYSTEM\CurrentControlSet\Control\Terminal Server`, "fDenyTSConnections")
	own("remote_desktop", "machine", `SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp`, "UserAuthentication")
	own("onedrive", "machine", `SOFTWARE\Policies\Microsoft\OneDrive`, "KFMSilentOptIn", "KFMSilentOptInDesktop", "KFMSilentOptInDocuments",
		"KFMSilentOptInPictures", "KFMSilentOptInWithNotification", "KFMBlockOptOut", "FilesOnDemandEnabled", "SilentAccountConfig")
	// One rule per app the office type sets, so other apps' values (Outlook, Publisher) stay open to registry parts.
	for _, app := range officeApps {
		own("office", "user", `Software\Policies\Microsoft\Office\16.0\`+app+`\Security`, "blockcontentexecutionfrominternet", "vbawarnings")
	}
	for _, app := range officeProtectedViewApps {
		own("office", "user", `Software\Policies\Microsoft\Office\16.0\`+app+`\Security\ProtectedView`, "DisableInternetFilesInPV",
			"DisableAttachmentsInPV", "DisableUnsafeLocationsInPV")
	}
	own("office", "machine", `SOFTWARE\Policies\Microsoft\Office\16.0\Common\OfficeUpdate`, "UpdateBranch")
	return out
}
