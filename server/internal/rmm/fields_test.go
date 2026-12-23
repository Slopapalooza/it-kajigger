package rmm

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"kajigger/internal/fields"
)

func TestScriptConditionMet(t *testing.T) {
	cond := func(params string) Condition {
		c := Condition{ID: "c1", Type: "script"}
		if err := json.Unmarshal([]byte(params), &c.Params); err != nil {
			t.Fatal(err)
		}
		return c
	}
	out := "Checking the backup\nKJ-FIELD last_backup=2026-11-28\nLast backup is 3 days old\n\n"
	cases := []struct {
		params string
		exit   int
		met    bool
	}{
		{`{}`, 1, true},
		{`{}`, 0, false},
		{`{"when":"exit_code","exit_codes":[2,3]}`, 3, true},
		{`{"when":"exit_code","exit_codes":[2,3]}`, 1, false},
		{`{"when":"output_contains","text":"DAYS OLD"}`, 0, true},
		{`{"when":"output_missing","text":"days old"}`, 0, false},
		{`{"when":"output_missing","text":"succeeded"}`, 0, true},
	}
	for _, c := range cases {
		met, msg := scriptConditionMet(cond(c.params), c.exit, out)
		if met != c.met {
			t.Errorf("%s exit %d: met %v (%s)", c.params, c.exit, met, msg)
		}
	}
	if _, msg := scriptConditionMet(cond(`{}`), 1, out); msg != "Last backup is 3 days old (exit code 1)" {
		t.Errorf("message: %q", msg)
	}
	if _, msg := scriptConditionMet(cond(`{}`), 2, "KJ-FIELD a=1\n"); msg != "The check script exited with code 2" {
		t.Errorf("message without output: %q", msg)
	}
}

// TestScriptFrameWithCustomFields: what the server sends for a script on a device with custom fields is the sample the
// agent's own test runs (a_script_reads_the_custom_fields_the_server_sends in agent/crates/agent/src/jobs/script.rs).
func TestScriptFrameWithCustomFields(t *testing.T) {
	want := sampleScriptFrame(t)["payload"]
	stored, _ := json.Marshal(map[string]any{"language": "powershell", "content": want.(map[string]any)["content"],
		"variables": map[string]string{"MODE": "quiet"}})
	sent, note, err := withFields(stored, fields.ScriptValues{Env: sampleFields}, true)
	if err != nil || note != "" {
		t.Fatalf("note %q, error %v", note, err)
	}
	var got any
	if err := json.Unmarshal(sent, &got); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("payload sent:\n%s\nwant the sample's", sent)
	}
}

// sampleFields are the custom field values in the sample.
var sampleFields = map[string]string{"KJ_FIELD_ASSET_TAG": "A-1042", "KJ_CLIENT_FIELD_SITE_CODE": "HQ & East"}

// sampleScriptFrame reads docs/protocol-samples/script-job.json.
func sampleScriptFrame(t *testing.T) map[string]any {
	t.Helper()
	return sampleFrame(t, "script-job.json")
}

// sampleFrame reads a message in docs/protocol-samples, which the agent's tests read too.
func sampleFrame(t *testing.T, name string) map[string]any {
	t.Helper()
	_, here, _, _ := runtime.Caller(0)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(here), "../../../docs/protocol-samples", name))
	if err != nil {
		t.Fatal(err)
	}
	var f map[string]any
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestWithFields(t *testing.T) {
	job := func(content string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"language": "powershell", "content": content, "variables": map[string]string{"B": "2"}})
		return b
	}
	const tag, pw, pin = "KJ_FIELD_ASSET_TAG", "KJ_FIELD_ADMIN_PW", "KJ_CLIENT_FIELD_PIN"
	values := fields.ScriptValues{Env: map[string]string{tag: "A-1042", pw: "Tr0ub4dor"}, Secret: map[string]bool{pw: true, pin: false}}
	reads := "$x = $env:kj_field_asset_tag"
	for _, c := range []struct {
		name, content   string
		values          fields.ScriptValues
		supported       bool
		sent            string // "fields" as sent, "" for none
		note, unsending string // what the note and the refusal contain
	}{
		// Values that are not secret go to every script; a secret goes to a script that has its variable's name.
		{"new agent, a script without fields", "Get-Date", values, true, `{"KJ_FIELD_ASSET_TAG":"A-1042"}`, "", ""},
		{"new agent, a script that reads another field", reads, values, true, `{"KJ_FIELD_ASSET_TAG":"A-1042"}`, "", ""},
		{"new agent, a script that names the secret", "net user kiosk %kj_field_admin_pw%", values, true,
			`{"KJ_FIELD_ADMIN_PW":"Tr0ub4dor","KJ_FIELD_ASSET_TAG":"A-1042"}`, "", ""},
		{"new agent, a name that only starts like the secret's", "$env:KJ_FIELD_ADMIN_PW_AGE", values, true, `{"KJ_FIELD_ASSET_TAG":"A-1042"}`, "", ""},
		{"new agent, a script that lists the fields", "Get-ChildItem Env:KJ_FIELD_*", values, true, `{"KJ_FIELD_ASSET_TAG":"A-1042"}`,
			pin + " (secret: only a script with this name in its text gets it), " + pw + " (secret: only", ""},
		{"new agent, a script that builds a name", `[Environment]::GetEnvironmentVariable("KJ_FIELD_$key")`, values, true,
			`{"KJ_FIELD_ASSET_TAG":"A-1042"}`, pw + " (secret: only", ""},
		{"new agent, a secret that does not open and the script names", "set-pin %KJ_CLIENT_FIELD_PIN%", values, true, "", "", pin + " could not be read"},
		{"old agent, a script without fields", "Get-Date", values, false, "", "", ""},
		{"old agent, a script that reads a field", reads, values, false, "", "too old", ""},
		{"old agent, a script that uses the file library", `& "$env:ITKJ_LIBRARY\tool.exe" $env:ITKJ_IT_FOLDER`, values, false, "", "", ""},
		{"old agent, a script that reads a secret field", "net user x ${env:KJ_FIELD_ADMIN_PW}", values, false, "", "", pw + ", and the device's agent is too old"},
		{"old agent, a longer name that starts like the secret's", "$env:KJ_FIELD_ADMIN_PW_AGE; $env:MY_KJ_FIELD_ADMIN_PW", values, false, "", "too old", ""},
		{"no values", reads, fields.ScriptValues{}, false, "", "", ""},
	} {
		out, note, err := withFields(job(c.content), c.values, c.supported)
		if c.unsending != "" {
			var refused unsendable
			if !errors.As(err, &refused) || !strings.Contains(string(refused), c.unsending) || out != nil {
				t.Errorf("%s: sent %s, error %v", c.name, out, err)
			}
			continue
		}
		var p map[string]json.RawMessage
		if err != nil || json.Unmarshal(out, &p) != nil {
			t.Errorf("%s: %s, error %v", c.name, out, err)
			continue
		}
		if string(p["fields"]) != c.sent || string(p["variables"]) != `{"B":"2"}` {
			t.Errorf("%s: sent %s", c.name, out)
		}
		if (note == "") != (c.note == "") || !strings.Contains(note, c.note) || strings.Contains(note, "Tr0ub4dor") {
			t.Errorf("%s: note %q", c.name, note)
		}
	}

	// All values together stay well under the agent's frame limit; the ones over it are named.
	big := fields.ScriptValues{Env: map[string]string{}}
	for i := range 40 {
		big.Env[fmt.Sprintf("KJ_FIELD_N%02d", i)] = strings.Repeat("<", 10000) // 6 bytes each as encoded
	}
	out, note, err := withFields(job(reads), big, true)
	if err != nil || len(out) > maxFieldsBytes+1000 || !strings.Contains(note, "KJ_FIELD_N39 (the fields together are too large)") ||
		strings.Contains(note, "KJ_FIELD_N00") {
		t.Errorf("large fields: %d bytes, note %q, error %v", len(out), note, err)
	}
}

// A check is judged unless it did without a custom field it reads.
func TestRanWithoutFields(t *testing.T) {
	const tooLong = noteFieldsMissing + "KJ_FIELD_NOTES (its value is longer than 32 KB), KJ_CLIENT_FIELD_MAP (the fields together are too large)."
	for _, c := range []struct {
		note, content string
		want          bool
	}{
		{"", "exit [int](-not $env:KJ_FIELD_NOTES)", false},
		{noteOldAgent, "exit [int](-not $env:KJ_FIELD_NOTES)", true},
		{tooLong, "exit [int](-not $env:kj_client_field_map)", true},
		{tooLong, "exit [int](-not $env:KJ_FIELD_ASSET_TAG)", false},
		{tooLong, "exit [int](-not $env:KJ_FIELD_NOTES_2)", false},
	} {
		if got := ranWithoutFields(c.note, c.content); got != c.want {
			t.Errorf("%q with note %q: %v", c.content, c.note, got)
		}
	}
}
