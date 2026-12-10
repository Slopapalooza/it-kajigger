package rmm

// Turning Microsoft Defender protections back on: the av_enable job (docs/agent-protocol.md section 3). The agent
// does the work and explains per protection what stayed off and why (Group Policy, Intune, another antivirus
// product, passive mode); the server validates the request and says when the device's own IT-Kajigger policy would
// turn a protection off again.

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"kajigger/internal/httpx"
)

// avEnableFeatures are the protections the agent can turn on, in the agent's order (AV_ENABLE_FEATURES).
var avEnableFeatures = []string{"realtime_protection", "behavior_monitoring", "ioav_protection", "cloud_protection", "pua_protection", "network_protection"}

var avFeatureLabels = map[string]string{
	"realtime_protection": "real-time protection",
	"behavior_monitoring": "behavior monitoring",
	"ioav_protection":     "download and attachment scanning",
	"cloud_protection":    "cloud-delivered protection",
	"pua_protection":      "potentially unwanted app blocking",
	"network_protection":  "network protection",
}

// tamperGuidance is the answer to a request to turn tamper protection on. Microsoft: "You can't use PowerShell to
// configure tamper protection during normal operation."
const tamperGuidance = "tamper protection cannot be turned on by a script or Set-MpPreference. Turn it on in the Windows Security " +
	"app on the device (as a local administrator), in an Intune antivirus policy (devices onboarded to Defender for Endpoint), " +
	"or for the whole tenant in the Microsoft Defender portal"

// avEnableParams validates an av_enable request: a list of features, or all (every protection that is off).
func avEnableParams(p map[string]any) ([]string, bool, error) {
	all, _ := p["all"].(bool)
	seen := map[string]bool{}
	if raw, ok := p["features"]; ok && raw != nil {
		list, ok := raw.([]any)
		if !ok {
			return nil, false, httpx.BadRequest("features must be a list")
		}
		for _, v := range list {
			f, _ := v.(string)
			switch {
			case f == "tamper_protection":
				return nil, false, httpx.BadRequest(tamperGuidance)
			case f == "network_inspection":
				return nil, false, httpx.BadRequest("network inspection has no setting of its own; it normally runs again once real-time protection is on")
			case avFeatureLabels[f] == "":
				return nil, false, httpx.BadRequest("unknown protection " + fmt.Sprintf("%q", f) + "; use one of " + strings.Join(avEnableFeatures, ", "))
			}
			seen[f] = true
		}
	}
	var features []string
	for _, f := range avEnableFeatures {
		if seen[f] {
			features = append(features, f)
		}
	}
	if len(features) == 0 && !all {
		return nil, false, httpx.BadRequest("features or all is required")
	}
	if features == nil {
		features = []string{}
	}
	return features, all, nil
}

// avEnableName is the job's name.
func avEnableName(features []string, all bool) string {
	switch {
	case all:
		return "Turn on Defender protections"
	case len(features) == 1:
		label := avFeatureLabels[features[0]]
		return "Turn on " + label
	default:
		return fmt.Sprintf("Turn on %d Defender protections", len(features))
	}
}

// avTurnsOff returns, when the merged policy manages Microsoft Defender, the protections it keeps off and the value it
// sets for each. The agent applies the policy when it changes and once a day, so a protection turned on by hand comes
// back off. Absent keys follow the agent's defaults: real-time protection and behavior monitoring on, the others
// unmanaged.
func avTurnsOff(cfg map[string]any) map[string]string {
	out := map[string]string{}
	av, _ := cfg["antivirus"].(map[string]any)
	if av == nil || av["manage"] != true {
		return out
	}
	for _, k := range []string{"realtime_protection", "behavior_monitoring"} {
		if v, ok := av[k].(bool); ok && !v {
			out[k] = "off"
		}
	}
	if v, _ := av["cloud_protection"].(string); v == "disabled" {
		out["cloud_protection"] = v
	}
	for _, k := range []string{"pua_protection", "network_protection"} {
		if v, _ := av[k].(string); v != "" && v != "enabled" {
			out[k] = v
		}
	}
	return out
}

// avPolicyWarnings names the device's policy for each requested protection that it would turn off again.
func (m *module) avPolicyWarnings(ctx context.Context, deviceID int64, features []string, all bool) ([]string, error) {
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	off := avTurnsOff(ep.Raw)
	var out []string
	for _, f := range avEnableFeatures {
		v := off[f]
		if v == "" || (!all && !slices.Contains(features, f)) {
			continue
		}
		who := ep.sourceName("antivirus." + f)
		out = append(out, fmt.Sprintf("%s manages Microsoft Defender and sets %s to %s, so the agent turns it off again the next time it applies the policy (at the latest within a day).",
			who, avFeatureLabels[f], v))
	}
	return out, nil
}
