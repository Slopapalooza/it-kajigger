package rmm

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
)

// The parts of a report that the lists show, by example: a text, a number, a yes or no, a list, and an object. A page
// draws many devices at once, so a value of another type would take it down for all of them.
var (
	avLike = map[string]any{
		"product": "", "status_error": "",
		"status": map[string]any{
			"realtime_enabled": true, "antivirus_enabled": true, "am_service_enabled": true, "antispyware_enabled": true,
			"behavior_monitor_enabled": true, "ioav_enabled": true, "nis_enabled": true, "tamper_protected": true,
			"running_mode": "", "engine_version": "", "product_version": "", "signature_version": "", "signature_updated_at": "",
			"signature_age_days": 0.0, "quick_scan_at": "", "full_scan_at": "",
		},
		"other_products": []any{map[string]any{"name": "", "enabled": true, "up_to_date": true}},
		"preferences":    map[string]any{"cloud_protection": "", "pua_protection": "", "network_protection": ""},
		"policy_locks":   []any{map[string]any{"feature": "", "source": "", "setting": ""}},
		"asr_rules":      []any{map[string]any{"id": "", "action": ""}},
		"asr_exclusions": []any{map[string]any{"id": "", "paths": []any{""}}},
	}
	metricsLike = map[string]any{
		"cpu_percent": 0.0, "mem_total": 0.0, "mem_used": 0.0, "uptime_seconds": 0.0, "net_rx_bps": 0.0, "net_tx_bps": 0.0,
		"volumes":         []any{map[string]any{"name": "", "total": 0.0, "free": 0.0}},
		"logged_in_users": []any{""}, "last_user": "", "reboot_pending": true,
	}
	rowLike = map[string]any{"av": avLike, "metrics": metricsLike, "status": avLike["status"], "other_products": avLike["other_products"],
		"preferences": avLike["preferences"], "policy_locks": avLike["policy_locks"]}
)

// fit leaves out of v what has another type than in like, as if the device had not reported it, and says whether v
// itself has the right one. Values that like does not name stay. An entry of a list goes when one of its values is
// missing, a yes or no aside.
func fit(v, like any) (any, bool) {
	switch like := like.(type) {
	case map[string]any:
		object, ok := v.(map[string]any)
		for key, l := range like {
			if object[key] == nil {
				continue
			}
			if x, ok := fit(object[key], l); ok {
				object[key] = x
			} else {
				delete(object, key)
			}
		}
		return object, ok
	case []any:
		list, ok := v.([]any)
		return slices.DeleteFunc(list, func(x any) bool {
			x, ok := fit(x, like[0])
			if fields, _ := like[0].(map[string]any); ok {
				for key, l := range fields {
					if _, yesNo := l.(bool); !yesNo && x.(map[string]any)[key] == nil {
						return true
					}
				}
			}
			return !ok
		}), ok
	}
	return v, reflect.TypeOf(v) == reflect.TypeOf(like)
}

// fitObject is the object in raw as fit leaves it.
func fitObject(raw []byte, like map[string]any) ([]byte, error) {
	var v any
	if err := json.Unmarshal(raw, &v); err != nil {
		return nil, err
	}
	v, ok := fit(v, like)
	if !ok {
		return nil, errors.New("not an object")
	}
	return json.Marshal(v)
}

// fitRow does the same to the reports in a row for the API, which may be older than the check where they come in.
func fitRow(row map[string]any) {
	for key, l := range rowLike {
		if row[key] == nil {
			continue
		}
		if v, ok := fit(row[key], l); ok {
			row[key] = v
		} else {
			row[key] = nil
		}
	}
}

// decodeReport decodes a report into v. A value of the wrong type reads as missing and costs nothing else.
func decodeReport(raw []byte, v any) error {
	err := json.Unmarshal(raw, v)
	if wrong := new(json.UnmarshalTypeError); errors.As(err, &wrong) {
		return nil
	}
	return err
}
