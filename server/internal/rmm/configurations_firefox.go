package rmm

// The firefox part type (docs/agent-protocol.md section 16.36): Firefox policies by the names of Mozilla's "Windows
// (GPO)" lines, nested ones with backslashes (Homepage\URL). It is a type of its own next to browser (16.3), because
// Firefox shares neither policy names nor value shapes with the Chromium browsers. The agent checks the same rules.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	firefoxMaxPolicies  = 200
	firefoxMaxJSONChars = 16384
	// firefoxMaxDepth keeps a nested value far below the depth at which the agent's JSON reader refuses a whole policy.
	firefoxMaxDepth = 10
	// firefoxMaxInt is the largest whole number JavaScript (and so Firefox) holds exactly.
	firefoxMaxInt = 1<<53 - 1
)

// firefoxPolicyName: one to four levels of letters and digits. A level of digits alone is refused below: Firefox reads
// a key whose first entry is named 1 as a list.
var firefoxPolicyName = regexp.MustCompile(`^[A-Za-z0-9]{1,100}(\\[A-Za-z0-9]{1,100}){0,3}$`)

func firefoxNameOK(name string) bool {
	if !firefoxPolicyName.MatchString(name) {
		return false
	}
	for _, level := range strings.Split(name, `\`) {
		if strings.Trim(level, "0123456789") == "" {
			return false
		}
	}
	return true
}

func normalizeFirefox(raw json.RawMessage) (map[string]any, error) {
	var in struct {
		Policies []struct {
			Name  string          `json:"name"`
			Value json.RawMessage `json:"value"`
		} `json:"policies"`
	}
	if err := decodeStrict(raw, &in); err != nil {
		return nil, err
	}
	if len(in.Policies) == 0 {
		return nil, settingErr("settings.policies", "add at least one policy")
	}
	if len(in.Policies) > firefoxMaxPolicies {
		return nil, settingErr("settings.policies", "at most %d policies", firefoxMaxPolicies)
	}
	seen := map[string]bool{}
	policies := make([]any, 0, len(in.Policies))
	for i, p := range in.Policies {
		field := fmt.Sprintf("settings.policies[%d]", i)
		if !firefoxNameOK(p.Name) {
			return nil, settingErr(field+".name", `must be a policy name: letters and digits, with a backslash between levels (Homepage\URL), at most 4 levels`)
		}
		k := strings.ToLower(p.Name)
		if seen[k] {
			return nil, settingErr(field+".name", "%s is listed twice", p.Name)
		}
		seen[k] = true
		v, err := firefoxValue(p.Value)
		if err != nil {
			return nil, settingErr(field+".value", "%s", err.Error())
		}
		policies = append(policies, map[string]any{"name": p.Name, "value": v})
	}
	// Firefox takes a policy either as one value or as a key with values below it; with both, the key wins silently.
	for i, p := range in.Policies {
		levels := strings.Split(strings.ToLower(p.Name), `\`)
		for n := 1; n < len(levels); n++ {
			if seen[strings.Join(levels[:n], `\`)] {
				return nil, settingErr(fmt.Sprintf("settings.policies[%d].name", i), "%s is inside %s, which is listed too", p.Name,
					strings.Join(strings.Split(p.Name, `\`)[:n], `\`))
			}
		}
	}
	return map[string]any{"policies": policies}, nil
}

// firefoxValue checks a value: what browserValue takes, or a JSON object or a list of objects.
func firefoxValue(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if len(bytes.TrimSpace(raw)) == 0 || dec.Decode(&v) != nil || v == nil {
		return nil, fmt.Errorf("required")
	}
	switch x := v.(type) {
	case map[string]any:
	case []any:
		objects := 0
		for _, it := range x {
			if _, ok := it.(map[string]any); ok {
				objects++
			}
		}
		if objects == 0 {
			return browserValue(raw)
		}
		if objects != len(x) || len(x) > 1000 {
			return nil, fmt.Errorf("a list holds only text or only objects, at most 1,000")
		}
	default:
		return browserValue(raw)
	}
	if err := firefoxJSONOK(v, 1); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, fmt.Errorf("must be JSON")
	}
	if utf8.RuneCount(bytes.TrimSpace(buf.Bytes())) > firefoxMaxJSONChars {
		return nil, fmt.Errorf("at most 16,384 characters of JSON")
	}
	return v, nil
}

func firefoxJSONOK(v any, depth int) error {
	if depth > firefoxMaxDepth {
		return fmt.Errorf("at most %d levels of JSON", firefoxMaxDepth)
	}
	switch x := v.(type) {
	case string:
		if strings.ContainsRune(x, 0) {
			return fmt.Errorf("no NUL characters")
		}
	case json.Number:
		n, err := x.Int64()
		if err != nil || n > firefoxMaxInt || n < -firefoxMaxInt {
			return fmt.Errorf("numbers in JSON must be whole numbers")
		}
	case []any:
		for _, it := range x {
			if err := firefoxJSONOK(it, depth+1); err != nil {
				return err
			}
		}
	case map[string]any:
		for k, it := range x {
			if strings.ContainsRune(k, 0) {
				return fmt.Errorf("no NUL characters")
			}
			if err := firefoxJSONOK(it, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

func firefoxKeys(s map[string]any) []string {
	var out []string
	for _, p := range anyList(s["policies"]) {
		pm, _ := p.(map[string]any)
		name, _ := pm["name"].(string)
		out = append(out, "firefox:"+name)
	}
	return out
}
