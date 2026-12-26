package rmm

// The background_activity part type (docs/agent-protocol.md section 16.41): Microsoft's background services and
// scheduled tasks that Windows works without, turned off.

import (
	"encoding/json"
	"strings"
)

// configBackgroundMinAgent is the first agent version assumed to apply background_activity while its device is offline.
const configBackgroundMinAgent = "0.1.48"

// backgroundSwitch is what one switch touches on a device, for its conflict keys; the agent holds the same list
// (agent/crates/common/src/configs/background_activity.rs) and does the work.
type backgroundSwitch struct {
	name     string
	tasks    bool     // it turns scheduled tasks off; they share one key
	services []string // key names
	policies []string // HKLM path|name of the Windows policies it sets
}

const appCompatPolicy = `SOFTWARE\Policies\Microsoft\Windows\AppCompat|`

var backgroundSwitches = []backgroundSwitch{
	{name: "compatibility_appraiser_off", tasks: true, services: []string{"InventorySvc"},
		policies: []string{appCompatPolicy + "AITEnable", appCompatPolicy + "DisableInventory"}},
	{name: "error_reporting_off", tasks: true, services: []string{"WerSvc"},
		policies: []string{`SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting|Disabled`}},
	{name: "telemetry_service_off", services: []string{"DiagTrack"}},
	{name: "customer_experience_off", tasks: true, policies: []string{`SOFTWARE\Policies\Microsoft\SQMClient\Windows|CEIPEnable`}},
	{name: "compatibility_assistant_off", tasks: true, services: []string{"PcaSvc"}, policies: []string{appCompatPolicy + "DisablePCA"}},
	{name: "sysmain_off", services: []string{"SysMain"}},
	{name: "media_sharing_off", services: []string{"WMPNetworkSvc"}},
	{name: "search_indexing_off", services: []string{"WSearch"}},
	{name: "update_sharing_off", policies: []string{`SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization|DODownloadMode`}},
	{name: "offline_maps_off", tasks: true, services: []string{"MapsBroker"},
		policies: []string{`SOFTWARE\Policies\Microsoft\Windows\Maps|AutoDownloadAndUpdateMapData`}},
	{name: "xbox_off", tasks: true, services: []string{"XblGameSave", "XblAuthManager", "XboxGipSvc", "XboxNetApiSvc"},
		policies: []string{`SOFTWARE\Policies\Microsoft\Windows\GameDVR|AllowGameDVR`}},
	{name: "widgets_off", policies: []string{`SOFTWARE\Policies\Microsoft\Dsh|AllowNewsAndInterests`,
		`SOFTWARE\Policies\Microsoft\Windows\Windows Feeds|EnableFeeds`}},
}

func init() {
	cfgTypes["background_activity"] = &cfgType{Name: "background_activity", Label: "Background activity", Scope: "machine", Stage: 3,
		minAgent: configBackgroundMinAgent, normalize: normalizeBackgroundActivity, keys: backgroundActivityKeys}
}

// normalizeBackgroundActivity: true turns a switch's services and tasks off; false leaves the device as it is and only
// holds the switch's keys, so a weaker configuration does not turn them off there.
func normalizeBackgroundActivity(raw json.RawMessage) (map[string]any, error) {
	var in map[string]*bool
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	out := map[string]any{}
	for _, s := range backgroundSwitches {
		if v := in[s.name]; v != nil {
			out[s.name] = *v
		}
		delete(in, s.name)
	}
	for k := range in {
		return nil, settingErr("settings."+k, "unknown field")
	}
	return out, atLeastOne(out)
}

// backgroundActivityKeys: services share their keys with features_services, and policies with registry and group_policy,
// so no two types manage the same thing.
func backgroundActivityKeys(s map[string]any) []string {
	var out []string
	for _, sw := range backgroundSwitches {
		if _, set := s[sw.name]; !set {
			continue
		}
		if sw.tasks {
			out = append(out, "background:"+sw.name)
		}
		for _, name := range sw.services {
			out = append(out, "service:"+strings.ToLower(name))
		}
		for _, p := range sw.policies {
			out = append(out, "registry:hklm:"+strings.ToLower(p))
		}
	}
	return out
}
