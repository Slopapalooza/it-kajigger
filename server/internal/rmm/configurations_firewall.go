package rmm

// The firewall_profiles part type (docs/agent-protocol.md section 16.37): Windows Firewall kept on.

import (
	"encoding/json"
	"slices"
)

// firewallProfiles is Windows Firewall's network profiles, in the order they are stored and shown.
var firewallProfiles = []string{"domain", "private", "public"}

func init() {
	cfgTypes["firewall_profiles"] = &cfgType{Name: "firewall_profiles", Label: "Windows Firewall", Scope: "machine", Stage: 3,
		normalize: normalizeFirewallProfiles, keys: firewallProfileKeys}
}

func normalizeFirewallProfiles(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Profiles     []string `json:"profiles"`
		BlockInbound *bool    `json:"block_inbound"`
		LogDropped   *bool    `json:"log_dropped"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Profiles) == 0 {
		return nil, settingErr("settings.profiles", "choose at least one kind of network")
	}
	for i, p := range in.Profiles {
		if !slices.Contains(firewallProfiles, p) {
			return nil, settingErr("settings.profiles", "must be %s", cfgOrList(firewallProfiles))
		}
		if slices.Contains(in.Profiles[:i], p) {
			return nil, settingErr("settings.profiles", "%s is listed twice", p)
		}
	}
	profiles := []string{}
	for _, p := range firewallProfiles {
		if slices.Contains(in.Profiles, p) {
			profiles = append(profiles, p)
		}
	}
	out := map[string]any{"profiles": profiles}
	if in.BlockInbound != nil {
		if !*in.BlockInbound {
			return nil, settingErr("settings.block_inbound", "must be true, or left out to leave it alone")
		}
		out["block_inbound"] = true
	}
	if in.LogDropped != nil {
		out["log_dropped"] = *in.LogDropped
	}
	return out, nil
}

func firewallProfileKeys(s map[string]any) []string {
	var out []string
	for _, p := range anyStrings(s["profiles"]) {
		out = append(out, "fwprofile:"+p)
	}
	return out
}
