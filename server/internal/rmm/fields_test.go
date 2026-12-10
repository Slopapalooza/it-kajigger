package rmm

import (
	"encoding/json"
	"testing"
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

func TestWithFieldEnv(t *testing.T) {
	payload := json.RawMessage(`{"language":"powershell","content":"x","variables":{"KJ_FIELD_A":"mine","B":"2"}}`)
	got := withFieldEnv(payload, map[string]string{"KJ_FIELD_A": "field", "KJ_FIELD_C": "3"})
	var p struct {
		Language  string            `json:"language"`
		Variables map[string]string `json:"variables"`
	}
	if err := json.Unmarshal(got, &p); err != nil {
		t.Fatal(err)
	}
	if p.Language != "powershell" || p.Variables["KJ_FIELD_A"] != "mine" || p.Variables["B"] != "2" || p.Variables["KJ_FIELD_C"] != "3" {
		t.Errorf("merged payload: %s", got)
	}
	if string(withFieldEnv(payload, nil)) != string(payload) {
		t.Error("an empty environment changed the payload")
	}
}
