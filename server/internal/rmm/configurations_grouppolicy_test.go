package rmm

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"kajigger/internal/admx"
)

// The made-up templates of internal/admx's own tests. The path is made absolute at once: the database tests run in
// another folder.
var policyFixtures, _ = filepath.Abs("../admx/testdata")

func policyFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(policyFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// ownedPolicies has settings whose places other sections own or no configuration writes.
const ownedPolicies = `<policyDefinitions><policyNamespaces><target prefix="o" namespace="Example.Policies.Owned"/></policyNamespaces><policies>
	<policy name="Browser" class="Machine" displayName="A browser's setting" key="Software\Policies\Microsoft\Edge" valueName="X"/>
	<policy name="Shell" class="Both" displayName="A shell" key="SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" valueName="Shell"/>
	<policy name="Elsewhere" class="Machine" displayName="Another place" key="SYSTEM\Setup" valueName="X"/>
	<policy name="Sites" class="Both" displayName="Sites" key="Software\Policies\Example\Sites"><elements><list id="S" valuePrefix=""/></elements></policy>
</policies></policyDefinitions>`

// usePolicyTemplates has the checks see the fixture templates for one test.
func usePolicyTemplates(t *testing.T) *admx.Catalog {
	t.Helper()
	var files []*admx.File
	for _, name := range []string{"base", "tools"} {
		f, err := admx.Parse(policyFixture(t, name+".admx"), policyFixture(t, name+".adml"))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, f)
	}
	f, err := admx.Parse([]byte(ownedPolicies), nil)
	if err != nil {
		t.Fatal(err)
	}
	c := admx.Build(append(files, f))
	before := policyCatalogNow.Swap(&policyCatalogState{stamp: "test", catalog: c})
	t.Cleanup(func() { policyCatalogNow.Store(before) })
	return c
}

func TestGroupPolicySettings(t *testing.T) {
	usePolicyTemplates(t)
	// What the caller says about a known setting is replaced by what its template says.
	s := mustNormalize(t, "group_policy", `{"hive": "machine", "skip_admins": false, "policies": [
		{"policy": "example.policies.tools::simple", "title": "x", "category": "x", "state": "enabled", "options": {},
		 "values": [{"path": "SOFTWARE\\Other", "name": "x", "action": "delete"}]},
		{"policy": "Example.Policies.Tools::OnlyList", "state": "enabled", "options": {"Entries": ["a", "b"]}},
		{"policy": "Example.Policies.Tools::OnOff", "state": "disabled", "options": {"Nope": 1}}]}`)
	want := `{"hive":"machine","policies":[` +
		`{"category":"Example Software > Tools","options":{},"policy":"Example.Policies.Tools::Simple","state":"enabled","title":"Start the tools with Windows",` +
		`"values":[{"action":"set","data":1,"name":"Simple","path":"Software\\Policies\\Example\\Tools","type":"dword"}]},` +
		`{"category":"Example Software > Tools > Editor","options":{"Entries":["a","b"]},"policy":"Example.Policies.Tools::OnlyList","state":"enabled","title":"Trusted sites of the editor",` +
		`"values":[{"action":"set","data":"a","name":"1","path":"Software\\Policies\\Example\\OnlyList","type":"sz"},{"action":"set","data":"b","name":"2","path":"Software\\Policies\\Example\\OnlyList","type":"sz"}]},` +
		`{"category":"Example Software > Tools > Editor","options":{},"policy":"Example.Policies.Tools::OnOff","state":"disabled","title":"Check spelling",` +
		`"values":[{"action":"set","data":"no","name":"OnOff","path":"Software\\Policies\\Example\\Tools","type":"sz"}]}]}`
	if got := strings.ReplaceAll(toJSON(s), `\u003e`, ">"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
	// Settings that were stored are accepted again as they are.
	if again := mustNormalize(t, "group_policy", toJSON(s)); toJSON(again) != toJSON(s) {
		t.Errorf("a second pass changed the settings: %s", toJSON(again))
	}
	wantKeys := `registry:hklm:software\policies\example\tools|simple registry:hklm:software\policies\example\onlylist|1 ` +
		`registry:hklm:software\policies\example\onlylist|2 registry:hklm:software\policies\example\tools|onoff`
	if got := strings.Join(conflictKeys("group_policy", s), " "); got != wantKeys {
		t.Errorf("keys = %s", got)
	}
	if scope := partScope("group_policy", s); scope != "machine" {
		t.Errorf("scope = %s", scope)
	}

	// Without the template the entry keeps its values, title, and category.
	policyCatalogNow.Store(nil)
	if kept := mustNormalize(t, "group_policy", toJSON(s)); toJSON(kept) != toJSON(s) {
		t.Errorf("without the template: %s", toJSON(kept))
	}
	bad := func(hive, values, want string) {
		t.Helper()
		_, err := normalizeSettings(cfgTypes["group_policy"], json.RawMessage(
			`{"hive": "`+hive+`", "policies": [{"policy": "Gone::Setting", "title": "Gone", "state": "enabled", "options": {}, "values": `+values+`}]}`))
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", values, err, want)
		}
	}
	bad("machine", `[]`, "no imported template defines")
	bad("machine", `[{"path": "SOFTWARE\\Policies\\X", "name": "A", "action": "set", "type": "dword", "data": "1x"}]`, "settings.policies[0].values[0]: Gone: data:")
	bad("machine", `[{"path": "SOFTWARE\\Policies\\X", "name": "A", "action": "delete", "extra": 1}]`, "unknown field")
	bad("user", `[{"path": "Software\\Policies\\X", "name": "A", "action": "delete", "mode": "once"}]`, "takes no mode")
	bad("machine", `[{"path": "SYSTEM\\Setup", "name": "A", "action": "delete"}]`, "must start with SOFTWARE")
	bad("machine", `[{"path": "SOFTWARE\\Policies\\Microsoft\\Edge", "name": "A", "action": "delete"}]`, `the "Chrome, Edge, and Brave" section`)
	bad("machine", `[{"path": "SOFTWARE\\ITKJ", "name": "A", "action": "delete"}]`, "never written")
	bad("machine", `[{"path": "SOFTWARE\\X", "name": "A", "action": "delete"}, {"path": "Software\\x", "name": "a", "action": "delete"}]`, "both set")
	bad("machine", `[7]`, "not a registry value")
	many := make([]string, 501)
	for i := range many {
		many[i] = fmt.Sprintf(`{"path": "SOFTWARE\\X", "name": "v%d", "action": "delete"}`, i)
	}
	bad("machine", "["+strings.Join(many, ",")+"]", "more than 500 registry values")
}

func TestGroupPolicyRefusals(t *testing.T) {
	c := usePolicyTemplates(t)
	for in, want := range map[string]string{
		`{}`:                                  "settings.hive",
		`{"hive": "machine", "policies": []}`: "1 to 200 settings",
		`{"hive": "machine", "skip_admins": true, "policies": [{"policy": "a::b"}]}`:                                                                                        "only with hive user",
		`{"hive": "machine", "policies": [{"policy": "nothing", "state": "enabled"}]}`:                                                                                      "settings.policies[0].policy",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Tools::Simple"}]}`:                                                                                   "settings.policies[0].state",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Tools::Simple", "state": "on"}]}`:                                                                    "settings.policies[0].state",
		`{"hive": "user", "policies": [{"policy": "Example.Policies.Tools::Simple", "state": "enabled"}]}`:                                                                  "is a computer setting",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Tools::Everything", "state": "enabled"}]}`:                                                           "settings.policies[0].options.Mode: Set up the editor: Mode: choose a value",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Tools::OnlyList", "state": "enabled"}]}`:                                                             "fill in at least one entry",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Tools::OnlyList", "state": "disabled"}]}`:                                                            "Disabled sets no registry value",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Owned::Browser", "state": "enabled"}]}`:                                                              `the "Chrome, Edge, and Brave" section of a configuration sets Software\Policies\Microsoft\Edge\X`,
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Owned::Shell", "state": "enabled"}]}`:                                                                "never written by a configuration",
		`{"hive": "machine", "policies": [{"policy": "Example.Policies.Owned::Elsewhere", "state": "disabled"}]}`:                                                           "must start with SOFTWARE",
		`{"hive": "machine", "extra": 1, "policies": []}`:                                                                                                                   "unknown field",
		`{"hive": "machine", "policies": [{"policy": "a::b", "state": "enabled"}, {"policy": "A::B", "state": "enabled"}]}`:                                                 "required",
		`{"hive": "user", "policies": [{"policy": "Example.Policies.Tools::Lists", "state": "disabled"}, {"policy": "example.policies.tools::LISTS", "state": "enabled"}]}`: "listed twice",
	} {
		if _, err := normalizeSettings(cfgTypes["group_policy"], json.RawMessage(in)); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want %q", in, err, want)
		}
	}
	// What a search says about them before anyone picks one.
	refused := func(name string) string { return toJSON(policyRefused(c.Get("Example.Policies." + name))) }
	if got := refused("Tools::OnOff"); got != "{}" {
		t.Errorf("OnOff: %s", got)
	}
	if got := refused("Owned::Browser"); !strings.HasPrefix(got, `{"machine":{"type":"browser","reason":"the \"Chrome`) {
		t.Errorf("Browser: %s", got)
	}
	// Only the computer's Winlogon key is closed.
	if got := refused("Owned::Shell"); !strings.HasPrefix(got, `{"machine":{"type":"","reason":`) || strings.Contains(got, `"user"`) {
		t.Errorf("Shell: %s", got)
	}
	if got := refused("Owned::Elsewhere"); !strings.Contains(got, `must start with SOFTWARE`) {
		t.Errorf("Elsewhere: %s", got)
	}
}

// TestGroupPolicyItem: devices get an ordinary registry item, whatever else they know.
func TestGroupPolicyItem(t *testing.T) {
	usePolicyTemplates(t)
	s := mustNormalize(t, "group_policy", `{"hive": "user", "skip_admins": true, "policies": [
		{"policy": "Example.Policies.Tools::OnOff", "state": "enabled"}, {"policy": "Example.Policies.Tools::Lists", "state": "disabled"}]}`)
	before := toJSON(s)
	rp := &resolvedPart{ID: 5, Type: "group_policy", Scope: "user", Label: "Group Policy settings", Settings: decodeSettings([]byte(before))}
	item := cfgItem(&resolvedConfig{ID: 3, Name: "Desk", Revision: 2}, rp)
	want := `{"hive":"user","skip_admins":true,"values":[` +
		`{"action":"set","data":"yes","mode":"enforce","name":"OnOff","path":"Software\\Policies\\Example\\Tools","type":"sz"},` +
		`{"action":"set","data":0,"mode":"enforce","name":"D","path":"Software\\Policies\\Example\\Lists","type":"dword"}]}`
	if got := toJSON(item["settings"]); item["type"] != "registry" || item["scope"] != "user" || got != want {
		t.Errorf("item %s", toJSON(item))
	}
	if _, err := normalizeRegistry(json.RawMessage(want)); err != nil {
		t.Errorf("the item is no registry part: %v", err)
	}
	if toJSON(rp.Settings) != before {
		t.Error("building the item changed the stored settings")
	}
	only := func(name string) func(string) bool { return func(c string) bool { return c == name } }
	if !partSupported(only("registry"), "group_policy", s) || partSupported(only("group_policy"), "group_policy", s) {
		t.Error("support is not decided by config.registry")
	}
	if got := partMinAgent("group_policy", s); got != partMinAgent("registry", nil) {
		t.Errorf("min agent %s", got)
	}

	key := registryKeys(map[string]any{"hive": "user", "values": groupPolicyValues(s)})
	rp.Skip, rp.OverriddenBy = []string{key[1]}, []cfgOverride{{Key: key[1]}}
	rep := &dcReport{Keys: []map[string]any{{"key": key[0], "state": "failed"}}}
	if got := groupPolicyKeyLabels(rp, rep); !reflect.DeepEqual(got, map[string]string{key[0]: "Check spelling", key[1]: "Use the default colors"}) {
		t.Errorf("labels %v", got)
	}
	rp.Skip, rp.OverriddenBy, rep.Keys[0]["state"] = nil, nil, "applied"
	if got := groupPolicyKeyLabels(rp, rep); got != nil {
		t.Errorf("labels without a problem: %v", got)
	}
}

func zipOf(t *testing.T, files map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	for name, data := range files {
		w, err := z.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(data); err != nil {
			t.Fatal(err)
		}
	}
	if err := z.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPolicyUpload(t *testing.T) {
	type files = map[string][]byte
	b := func(s string) []byte { return []byte(s) }
	for _, tc := range []struct {
		name    string
		loose   files
		zip     files
		want    string // name:language:adml of each template
		refused string // part of the reasons
	}{
		{"a loose pair", files{"Tool.ADMX": b("x"), "tool.adml": b("words")}, nil, "Tool.admx::words", ""},
		{"US English before the others", nil, files{"PolicyDefinitions/a.admx": b("x"), "PolicyDefinitions/de-DE/a.adml": b("de"),
			"PolicyDefinitions/en-GB/a.adml": b("gb"), "PolicyDefinitions/en-US/a.adml": b("us")}, "a.admx:en-US:us", ""},
		{"other English before the others", nil, files{"a.admx": b("x"), "de-DE/a.adml": b("de"), "en-GB/a.adml": b("gb")}, "a.admx:en-GB:gb", ""},
		{"the first language there is", nil, files{"a.admx": b("x"), "fr-FR/a.adml": b("fr"), "de-DE/a.adml": b("de")}, "a.admx:de-DE:de", ""},
		{"backslashes, and each template's own folder", nil, files{`v1\windows\a.admx`: b("x"), `v1\windows\fr-FR\a.adml`: b("fr"), `other\en-US\a.adml`: b("us")},
			"a.admx:fr-FR:fr", ""},
		{"other files are not read", nil, files{"a.admx": b("x"), "en-US/a.adml": b("us"), "readme.txt": b("no"), "__MACOSX/x": b("no")}, "a.admx:en-US:us", ""},
		{"a language file alone", files{"b.adml": b("words")}, nil, "b.admx::words", ""},
		{"no language file", files{"a.admx": b("x")}, nil, "", "its language file a.adml is missing"},
		{"another kind of file", files{"a.adm": b("x")}, nil, "", "not an .admx, .adml, or .zip file"},
		{"an empty file", files{"a.admx": {}, "a.adml": b("w")}, nil, "a.admx::w", "the file is empty"},
		{"a large file", files{"a.admx": bytes.Repeat(b("x"), policyFileMax+1), "a.adml": b("w")}, nil, "a.admx::w", "over the limit of 8 MB"},
		{"a large file in a .zip", nil, files{"a.admx": bytes.Repeat(b("x"), policyFileMax+1), "en-US/a.adml": b("w")}, "", "over the limit of 8 MB"},
		{"not a .zip", files{"a.zip": b("hello")}, nil, "", "not a readable .zip file"},
	} {
		up := &policyUpload{}
		for name, data := range tc.loose {
			if err := up.add(name, bytes.NewReader(data)); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		if tc.zip != nil {
			if err := up.add("templates.zip", bytes.NewReader(zipOf(t, tc.zip))); err != nil {
				t.Fatalf("%s: %v", tc.name, err)
			}
		}
		list, err := up.templates()
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		var got []string
		for _, f := range list {
			got = append(got, f.name+":"+f.language+":"+string(f.adml))
		}
		if strings.Join(got, " ") != tc.want {
			t.Errorf("%s: got %v, want %s", tc.name, got, tc.want)
		}
		if reasons := toJSON(up.refused); !strings.Contains(reasons, tc.refused) || tc.refused == "" && len(up.refused) > 0 {
			t.Errorf("%s: refused %s", tc.name, reasons)
		}
	}
	// A .zip whose files are small one by one but not together ends the upload.
	big := files{}
	for i := range policyTotalMax/policyFileMax + 1 {
		big[fmt.Sprintf("f%02d.admx", i)], big[fmt.Sprintf("en-US/f%02d.adml", i)] = bytes.Repeat(b("x"), policyFileMax), b("w")
	}
	up := &policyUpload{}
	if err := up.add("big.zip", bytes.NewReader(zipOf(t, big))); err != nil {
		t.Fatal(err)
	}
	if _, err := up.templates(); err == nil || !strings.Contains(err.Error(), "128 MB in all") {
		t.Errorf("too much in all: %v", err)
	}
}

// TestPolicyFolder checks a real PolicyDefinitions folder (ADMX_TEST_FOLDER) against the rules for registry values:
// how many settings can be used, and that each of those is accepted with its template's defaults.
func TestPolicyFolder(t *testing.T) {
	dir := os.Getenv("ADMX_TEST_FOLDER")
	if dir == "" {
		t.Skip("set ADMX_TEST_FOLDER to a PolicyDefinitions folder")
	}
	names, _ := filepath.Glob(filepath.Join(dir, "*.admx"))
	all := map[string][]byte{}
	for _, name := range names {
		base := strings.TrimSuffix(filepath.Base(name), filepath.Ext(name))
		for _, f := range []string{base + ".admx", "en-US/" + base + ".adml"} {
			b, err := os.ReadFile(filepath.Join(dir, f))
			if err != nil {
				t.Fatal(err)
			}
			all[f] = b
		}
	}
	up := &policyUpload{}
	if err := up.add("PolicyDefinitions.zip", bytes.NewReader(zipOf(t, all))); err != nil {
		t.Fatal(err)
	}
	list, err := up.templates()
	if err != nil || len(up.refused) > 0 || len(list) != len(names) {
		t.Fatalf("%d of %d templates, refused %v, %v", len(list), len(names), up.refused, err)
	}
	var files []*admx.File
	for _, x := range list {
		f, err := admx.Parse(x.admx, x.adml)
		if err != nil {
			t.Fatalf("%s: %v", x.name, err)
		}
		files = append(files, f)
	}
	c := admx.Build(files)
	before := policyCatalogNow.Swap(&policyCatalogState{catalog: c})
	defer policyCatalogNow.Store(before)
	settings, _, _ := c.Search(admx.Query{Limit: 1 << 20})
	refused, usable, tested, needInput, bad := map[string]int{}, 0, 0, 0, 0
	for _, s := range settings {
		no := policyRefused(s)
		for _, r := range no {
			refused[r.Type]++
			if r.Type == "" {
				t.Logf("refused: %s: %s", s.Title, r.Reason)
			}
		}
		for _, hive := range []string{"machine", "user"} {
			if _, closed := no[hive]; closed || s.Class != hive && s.Class != "both" {
				continue
			}
			usable++
			for _, state := range []string{"enabled", "disabled"} {
				_, err := normalizeGroupPolicy(json.RawMessage(toJSON(map[string]any{"hive": hive, "policies": []any{map[string]any{"policy": s.Policy, "state": state}}})))
				switch {
				case err == nil:
					tested++
				case strings.Contains(err.Error(), "enter a number"), strings.Contains(err.Error(), "choose a value"), strings.Contains(err.Error(), "required"),
					strings.Contains(err.Error(), "at least one entry"), strings.Contains(err.Error(), "Disabled sets no"):
					needInput++
				default:
					bad++
					t.Logf("%s %s: %v", state, s.Policy, err)
				}
			}
		}
	}
	t.Logf("%d settings; by hive: %d usable, refused by the section that owns the place: %v; %d choices accepted with defaults, %d need input, %d refused",
		len(settings), usable, refused, tested, needInput, bad)
}
