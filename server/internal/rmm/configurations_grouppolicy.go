package rmm

// The group_policy type (agent protocol 16.39): Group Policy settings, picked by name from the imported administrative
// templates (policy_templates.go). It is a server-side type: each setting becomes the registry values Group Policy would
// write, and the agent gets an ordinary registry item (16.7).

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"kajigger/internal/admx"
)

const (
	groupPolicyMax       = 200       // settings in one part
	groupPolicyValuesMax = 500       // registry values of all of them (16.39)
	groupPolicyOptionMax = 256 << 10 // the options of one setting, as JSON
)

func init() {
	cfgTypes["group_policy"] = &cfgType{Name: "group_policy", Label: "Group Policy settings", Multiple: true, Stage: 2, sendAs: "registry",
		scopeOf: func(s map[string]any) string { h, _ := s["hive"].(string); return h }, normalize: normalizeGroupPolicy,
		keys: func(s map[string]any) []string {
			return registryKeys(map[string]any{"hive": s["hive"], "values": groupPolicyValues(s)})
		},
		agentSettings: groupPolicyItem}
}

// policyRefusal is why a setting cannot be used: another section of a configuration owns its place (Type), or no
// configuration writes it.
type policyRefusal struct {
	Type   string `json:"type"` // "" when no section owns the place
	Reason string `json:"reason"`
}

// placeRefusal says why a value may not come from a Group Policy setting; nil when it may.
func placeRefusal(hive, path, name string) *policyRefusal {
	why := registryRefusal(hive, path, name)
	if why == "" {
		return nil
	}
	for _, t := range cfgTypes {
		// registryRefusal names the type that owns the place; people know it by its label.
		if rest, ok := strings.CutPrefix(why, "use the "+t.Name+" type for "); ok {
			return &policyRefusal{Type: t.Name, Reason: fmt.Sprintf("the %q section of a configuration sets %s", t.Label, rest)}
		}
	}
	return &policyRefusal{Reason: why}
}

// settingRefusal says why a setting cannot be used in a hive whatever its options are; nil when it can.
func settingRefusal(hive string, s *admx.Setting) *policyRefusal {
	for _, p := range s.Places() {
		if !p.Always {
			continue
		}
		if err := checkRegistryPath(hive, p.Key); err != nil {
			return &policyRefusal{Reason: p.Key + ": the key " + err.Error()}
		}
		if r := placeRefusal(hive, p.Key, p.Name); r != nil {
			return r
		}
	}
	return nil
}

func normalizeGroupPolicy(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Hive       *string `json:"hive"`
		SkipAdmins *bool   `json:"skip_admins"`
		Policies   []struct {
			Policy   *string                    `json:"policy"`
			Title    string                     `json:"title"`
			Category string                     `json:"category"`
			State    *string                    `json:"state"`
			Options  map[string]json.RawMessage `json:"options"`
			Values   []json.RawMessage          `json:"values"`
		} `json:"policies"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	hive, err := oneOf("settings.hive", in.Hive, "machine", "user")
	if err != nil {
		return nil, err
	}
	out := map[string]any{"hive": hive}
	if hive == "user" {
		out["skip_admins"] = in.SkipAdmins != nil && *in.SkipAdmins
	} else if in.SkipAdmins != nil && *in.SkipAdmins {
		return nil, settingErr("settings.skip_admins", "only with hive user")
	}
	if len(in.Policies) < 1 || len(in.Policies) > groupPolicyMax {
		return nil, settingErr("settings.policies", "1 to %d settings", groupPolicyMax)
	}
	catalog := policyCatalog()
	listed := map[string]bool{}
	places := map[string]string{} // which setting writes a value
	total := 0
	policies := make([]any, 0, len(in.Policies))
	for i, p := range in.Policies {
		at := fmt.Sprintf("settings.policies[%d]", i)
		if p.Policy == nil || !policyID(*p.Policy) {
			return nil, settingErr(at+".policy", "<namespace>::<name> of the setting, at most 400 characters")
		}
		state, err := oneOf(at+".state", p.State, "enabled", "disabled")
		if err != nil {
			return nil, err
		}
		id := strings.ToLower(*p.Policy)
		if listed[id] {
			return nil, settingErr(at, "the setting %s is listed twice", *p.Policy)
		}
		listed[id] = true
		given, _ := json.Marshal(p.Options)
		if len(given) > groupPolicyOptionMax {
			return nil, settingErr(at+".options", "too large")
		}
		entry := map[string]any{"policy": *p.Policy, "title": cfgLine(p.Title, 500), "category": cfgLine(p.Category, 1000), "state": state,
			"options": map[string]any{}}
		values := p.Values
		if s := catalog.Get(*p.Policy); s != nil {
			entry["policy"], entry["title"], entry["category"] = s.Policy, cfgLine(s.Title, 500), cfgLine(s.Category, 1000)
			if s.Class != hive && s.Class != "both" {
				return nil, settingErr(at, "%q is a %s setting", s.Title, map[string]string{"machine": "computer", "user": "user"}[s.Class])
			}
			var options map[string]any
			if state == "enabled" {
				if options, err = s.NormalizeOptions(p.Options); err != nil {
					field := at + ".options"
					if oe := (*admx.OptionError)(nil); errors.As(err, &oe) {
						field += "." + oe.ID
					}
					return nil, settingErr(field, "%s: %s", s.Title, err.Error())
				}
				entry["options"] = options
			}
			values = nil
			for _, v := range s.Values(state == "enabled", options) {
				b, err := json.Marshal(v)
				if err != nil {
					return nil, settingErr(at, "%s", err.Error())
				}
				values = append(values, b)
			}
			if len(values) == 0 {
				if state == "enabled" {
					return nil, settingErr(at+".options", "%s: fill in at least one entry", s.Title)
				}
				return nil, settingErr(at+".state", "%s: Disabled sets no registry value here; leave the setting out instead", s.Title)
			}
		} else {
			// The template was removed: the entry keeps the values it came with.
			if entry["title"] == "" {
				entry["title"] = *p.Policy
			}
			if len(values) == 0 {
				return nil, settingErr(at+".values", "required: no imported template defines %s", *p.Policy)
			}
			if state == "enabled" && p.Options != nil {
				entry["options"] = decodeSettings(given)
			}
		}
		if total += len(values); total > groupPolicyValuesMax {
			return nil, settingErr("settings.policies", "the settings write more than %d registry values; split them into two sets", groupPolicyValuesMax)
		}
		checked := make([]any, 0, len(values))
		for j, v := range values {
			value, err := groupPolicyValue(hive, v)
			if err != nil {
				return nil, settingErr(fmt.Sprintf("%s.values[%d]", at, j), "%s: %s", entry["title"], err.Error())
			}
			place := strings.ToLower(value["path"].(string) + "|" + value["name"].(string))
			if other, dup := places[place]; dup {
				return nil, settingErr(at, `%s and %s both set %s\%s`, other, entry["title"], value["path"], value["name"])
			}
			places[place] = entry["title"].(string)
			checked = append(checked, value)
		}
		entry["values"] = checked
		policies = append(policies, entry)
	}
	out["policies"] = policies
	return out, nil
}

func policyID(s string) bool {
	ns, name, ok := strings.Cut(s, "::")
	return ok && ns != "" && name != "" && runeLen(s) <= 400 && !hasControl(s)
}

// groupPolicyValue checks one value by the rules of a registry part (16.7) and returns it in its stored shape, which
// has no mode.
func groupPolicyValue(hive string, raw json.RawMessage) (map[string]any, error) {
	var place struct{ Path, Name string }
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &place) != nil || json.Unmarshal(raw, &fields) != nil {
		return nil, errors.New("not a registry value")
	}
	if _, ok := fields["mode"]; ok {
		return nil, errors.New("takes no mode")
	}
	if r := placeRefusal(hive, place.Path, place.Name); r != nil {
		return nil, errors.New(r.Reason)
	}
	doc := bytes.Join([][]byte{[]byte(`{"hive":"` + hive + `","values":[`), raw, []byte(`]}`)}, nil)
	s, err := normalizeRegistry(doc)
	if err != nil {
		var se *settingError
		if errors.As(err, &se) {
			field := strings.TrimPrefix(strings.TrimPrefix(se.field, "settings.values[0]"), ".")
			if field == "" || field == "settings" {
				return nil, errors.New(se.msg)
			}
			return nil, errors.New(field + ": " + se.msg)
		}
		return nil, err
	}
	value := anyList(s["values"])[0].(map[string]any)
	delete(value, "mode")
	return value, nil
}

// groupPolicyValues is the registry values of all of a part's settings.
func groupPolicyValues(s map[string]any) []any {
	out := []any{}
	for _, p := range anyList(s["policies"]) {
		pm, _ := p.(map[string]any)
		out = append(out, anyList(pm["values"])...)
	}
	return out
}

// groupPolicyItem is the settings of the registry item the agent gets for a group_policy part.
func groupPolicyItem(s map[string]any) map[string]any {
	user := s["hive"] == "user"
	values := []any{}
	for _, v := range groupPolicyValues(s) {
		vm, ok := v.(map[string]any)
		if !ok {
			continue
		}
		value := make(map[string]any, len(vm)+1)
		for k, x := range vm {
			value[k] = x
		}
		if user {
			value["mode"] = "enforce"
		}
		values = append(values, value)
	}
	out := map[string]any{"hive": s["hive"], "values": values}
	if user {
		out["skip_admins"] = s["skip_admins"] == true
	}
	return out
}

// groupPolicyKeyLabels names the keys of a group_policy part that a device's page may list by the setting they belong
// to: those it did not apply, skipped, or left to another configuration. Nil for other types and when there are none.
func groupPolicyKeyLabels(rp *resolvedPart, rep *dcReport) map[string]string {
	if rp == nil || rp.Type != "group_policy" {
		return nil
	}
	want := map[string]bool{}
	if rep != nil {
		for _, k := range rep.Keys {
			if key, _ := k["key"].(string); k["state"] != "applied" {
				want[strings.ToLower(key)] = true
			}
		}
	}
	for _, k := range rp.Skip {
		want[strings.ToLower(k)] = true
	}
	for _, o := range rp.OverriddenBy {
		want[strings.ToLower(o.Key)] = true
	}
	if len(want) == 0 {
		return nil
	}
	out := map[string]string{}
	for _, p := range anyList(rp.Settings["policies"]) {
		pm, _ := p.(map[string]any)
		title, _ := pm["title"].(string)
		values := anyList(pm["values"])
		for i, key := range registryKeys(map[string]any{"hive": rp.Settings["hive"], "values": values}) {
			label := title
			if vm, _ := values[i].(map[string]any); len(values) > 1 {
				label = fmt.Sprintf("%s (%v)", title, vm["name"])
			}
			// Agents' reports are kept with long keys cut (parseConfigReport).
			for _, k := range []string{key, strings.ToLower(cfgLine(key, 220))} {
				if want[k] {
					out[k] = label
				}
			}
		}
	}
	return out
}
