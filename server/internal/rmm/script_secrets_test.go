package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"kajigger/internal/app"
	"kajigger/internal/httpx"
	"kajigger/internal/vault"
)

func secretsModule(t *testing.T) *module {
	t.Helper()
	v, err := vault.New([]byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	return &module{a: &app.App{Vault: v}}
}

func TestSealAndMaskVars(t *testing.T) {
	m := secretsModule(t)
	secret := map[string]bool{"PASSWORD": true}

	// A new plain secret is sealed; other variables stay as they are.
	in := map[string]any{"PASSWORD": "hunter2", "DAYS": "7"}
	sealed, err := m.sealVars(in, secret)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := sealed["PASSWORD"].(string)
	if !isSealed(pw) || strings.Contains(pw, "hunter2") || sealed["DAYS"] != "7" {
		t.Fatalf("sealVars = %v", sealed)
	}
	if plain, err := m.openValue(pw); err != nil || plain != "hunter2" {
		t.Fatalf("openValue = %q, %v", plain, err)
	}

	// Reads show the placeholder, for sealed values and for legacy plain ones of a secret variable.
	masked := maskVars(map[string]any{"PASSWORD": pw, "LEGACY": "old", "DAYS": "7"}, map[string]bool{"PASSWORD": true, "LEGACY": true})
	if masked["PASSWORD"] != secretPlaceholder || masked["LEGACY"] != secretPlaceholder || masked["DAYS"] != "7" {
		t.Fatalf("maskVars = %v", masked)
	}

	// Sending the placeholder back keeps the stored value; a legacy plain stored value is sealed on the way.
	kept, err := m.sealVars(map[string]any{"PASSWORD": secretPlaceholder}, secret, sealed)
	if err != nil || kept["PASSWORD"] != pw {
		t.Fatalf("placeholder kept %v, %v; want the stored sealed value", kept, err)
	}
	kept, err = m.sealVars(map[string]any{"PASSWORD": secretPlaceholder}, secret, map[string]any{"PASSWORD": "legacy"})
	if s, _ := kept["PASSWORD"].(string); err != nil || !isSealed(s) {
		t.Fatalf("legacy value kept as %v, %v; want it sealed", kept, err)
	}
	// The first stored map with a value wins (this policy before its parent).
	other, _ := m.sealValue("parent-value")
	kept, _ = m.sealVars(map[string]any{"PASSWORD": secretPlaceholder}, secret, map[string]any{}, map[string]any{"PASSWORD": other})
	if kept["PASSWORD"] != other {
		t.Fatalf("placeholder fell back to %v; want the parent's value", kept)
	}
	// With nothing stored the placeholder means "not set".
	kept, _ = m.sealVars(map[string]any{"PASSWORD": secretPlaceholder}, secret)
	if _, ok := kept["PASSWORD"]; ok {
		t.Fatalf("placeholder with nothing stored kept %v", kept)
	}
}

func TestSealAndMaskConfig(t *testing.T) {
	m := secretsModule(t)
	sealedPW, _ := m.sealValue("s3cret")
	cfg := map[string]any{
		"scripts":  []any{map[string]any{"id": "s1", "script_id": 4.0, "variables": map[string]any{"PASSWORD": sealedPW, "DAYS": "3"}}},
		"patching": map[string]any{"enabled": true},
	}
	out := maskConfig(cfg, map[int64]map[string]bool{4: {"PASSWORD": true}})
	vars := out["scripts"].([]any)[0].(map[string]any)["variables"].(map[string]any)
	if vars["PASSWORD"] != secretPlaceholder || vars["DAYS"] != "3" {
		t.Fatalf("maskConfig variables = %v", vars)
	}
	// The input (possibly a cached effective policy) is untouched.
	if cfg["scripts"].([]any)[0].(map[string]any)["variables"].(map[string]any)["PASSWORD"] != sealedPW {
		t.Fatal("maskConfig changed its input")
	}
}

func TestOpenPayloadVariables(t *testing.T) {
	m := secretsModule(t)
	sealedPW, _ := m.sealValue("s3cret")
	payload, _ := json.Marshal(map[string]any{"language": "powershell", "content": "x", "variables": map[string]string{"PASSWORD": sealedPW, "DAYS": "3"}})
	out, err := m.openPayloadVariables(payload, map[string]bool{"PASSWORD": true})
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		Variables map[string]string `json:"variables"`
		Language  string            `json:"language"`
	}
	if err := json.Unmarshal(out, &p); err != nil {
		t.Fatal(err)
	}
	if p.Variables["PASSWORD"] != "s3cret" || p.Variables["DAYS"] != "3" || p.Language != "powershell" {
		t.Fatalf("opened payload = %+v", p)
	}
	// A value that does not open keeps the job from being sent, naming the variable: one sealed with another master
	// key, a damaged one, and one in a form this server does not know.
	other, err := vault.New([]byte("another key another key another!"))
	if err != nil {
		t.Fatal(err)
	}
	foreign, _ := (&module{a: &app.App{Vault: other}}).sealValue("s3cret")
	for _, sealed := range []string{foreign, sealedPrefix + "AAAA", sealedPrefix + "not base64", "kjsealed:v2:AAAA"} {
		bad, _ := json.Marshal(map[string]any{"variables": map[string]string{"PASSWORD": sealed, "DAYS": "3"}})
		out, err := m.openPayloadVariables(bad, map[string]bool{"PASSWORD": true})
		var refused unsendable
		if out != nil || !errors.As(err, &refused) || !strings.HasPrefix(string(refused), "the value of PASSWORD could not be read") {
			t.Errorf("a value that does not open (%s): payload %s, error %v", sealed, out, err)
		}
	}
	// The same when the variable was renamed or is no longer secret since the job was queued.
	for _, secret := range []map[string]bool{{"LOCAL_PASSWORD": true}, {}, nil} {
		out, err := m.openPayloadVariables(payload, secret)
		var refused unsendable
		if out != nil || !errors.As(err, &refused) || !strings.Contains(string(refused), "no longer has a secret variable") {
			t.Errorf("declared secrets %v: payload %s, error %v", secret, out, err)
		}
	}
}

func TestScriptJobSealsSecrets(t *testing.T) {
	m := secretsModule(t)
	s := &scriptRow{ID: 4, Name: "Join domain", Language: "powershell", Variables: []scriptVar{
		{Name: "PASSWORD", Type: "secret", Required: true}, {Name: "DOMAIN", Type: "string"},
	}}
	spec, err := m.scriptJob(context.Background(), s, 1, map[string]string{"PASSWORD": "hunter2", "DOMAIN": "corp"}, "", true)
	if err != nil {
		t.Fatal(err)
	}
	env := spec.Payload.(map[string]any)["variables"].(map[string]string)
	if !isSealed(env["PASSWORD"]) || env["DOMAIN"] != "corp" {
		t.Fatalf("job variables = %v; want the secret sealed", env)
	}
	// The placeholder never reaches a job as a value.
	if _, err := m.scriptJob(context.Background(), s, 1, map[string]string{"PASSWORD": secretPlaceholder}, "", true); err == nil {
		t.Fatal("a placeholder satisfied a required secret")
	}
}

// A value in the sealed format from a technician is refused, and only a script's declared secret variables are opened
// for the agent, so "Run scripts" cannot open vault ciphertext taken from elsewhere (review A2-07).
func TestSealedValuesOnlyFromTheServer(t *testing.T) {
	m := secretsModule(t)
	ctx := context.Background()
	foreign, _ := m.sealValue("a stored credential's password")
	isBadRequest := func(err error) bool {
		var he *httpx.Error
		return errors.As(err, &he) && he.Status == 400
	}
	// Ad hoc code and a saved script's run refuse it before anything is read.
	if _, err := m.buildRun(ctx, &runRequest{Language: "powershell", Content: "Write-Output $env:X", Variables: map[string]string{"X": foreign}}, 1, 1); !isBadRequest(err) {
		t.Errorf("ad hoc run with a sealed value: %v", err)
	}
	if _, err := m.buildRun(ctx, &runRequest{ScriptID: 99, Variables: map[string]string{"X": "kjsealed:v2:abc"}}, 1, 1); !isBadRequest(err) {
		t.Errorf("script run with a sealed value: %v", err)
	}
	// A stored value in a variable that is not secret is dropped, not carried into the job.
	s := &scriptRow{ID: 4, Name: "Report", Language: "powershell", Variables: []scriptVar{{Name: "NOTE", Type: "string", Default: "none"}, {Name: "PASSWORD", Type: "secret"}}}
	spec, err := m.scriptJob(ctx, s, 1, map[string]string{"NOTE": foreign, "PASSWORD": foreign}, "", false)
	if err != nil {
		t.Fatal(err)
	}
	env := spec.Payload.(map[string]any)["variables"].(map[string]string)
	if env["NOTE"] != "none" || env["PASSWORD"] != foreign {
		t.Errorf("job variables = %v", env)
	}
	// Dispatch opens only declared secrets; a job with anything else sealed is not sent.
	payload, _ := json.Marshal(map[string]any{"variables": map[string]string{"NOTE": foreign, "PASSWORD": foreign}})
	for _, secret := range []map[string]bool{{"PASSWORD": true}, nil} {
		if out, err := m.openPayloadVariables(payload, secret); err == nil || out != nil {
			t.Errorf("a sealed value outside the declared secrets %v: payload %s, error %v", secret, out, err)
		}
	}
}

// Scheduled tasks and policies refuse values in the sealed format too (review A2-07).
func TestSealedValuesRefusedInPolicies(t *testing.T) {
	m := secretsModule(t)
	cfg := map[string]any{"scripts": []any{map[string]any{"id": "s1", "script_id": float64(4), "variables": map[string]any{"NOTE": "kjsealed:v1:AAAA"}}}}
	err := m.sealPolicyInput(context.Background(), 0, nil, false, cfg)
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != 400 {
		t.Errorf("policy with a sealed value: %v", err)
	}
	if err := refuseSealedInput(map[string]any{"PASSWORD": secretPlaceholder, "N": float64(3)}); err != nil {
		t.Errorf("the placeholder and other values pass: %v", err)
	}
}

// A secret variable's default is sealed at rest and shown as the placeholder; sending the placeholder back keeps it
// (review A2-08).
func TestSecretScriptDefaults(t *testing.T) {
	m := secretsModule(t)
	vars := []scriptVar{{Name: "PASSWORD", Type: "secret", Default: "hunter2"}, {Name: "DAYS", Type: "integer", Default: "7"}}
	if err := m.sealScriptDefaults(vars, nil); err != nil {
		t.Fatal(err)
	}
	if !isSealed(vars[0].Default) || vars[1].Default != "7" {
		t.Fatalf("sealed defaults = %+v", vars)
	}
	if plain, _ := m.openValue(vars[0].Default); plain != "hunter2" {
		t.Fatalf("sealed default opens to %q", plain)
	}
	stored := append([]scriptVar(nil), vars...)
	// Read back: masked.
	raw, _ := json.Marshal(stored)
	var list []any
	_ = json.Unmarshal(raw, &list)
	row := map[string]any{"variables": list}
	maskScriptDefaults(row)
	shown := row["variables"].([]any)
	if shown[0].(map[string]any)["default"] != secretPlaceholder || shown[1].(map[string]any)["default"] != "7" {
		t.Fatalf("listed variables = %v", shown)
	}
	// Saved again with the placeholder: the stored sealed default stays.
	again := []scriptVar{{Name: "PASSWORD", Type: "secret", Default: secretPlaceholder}, {Name: "DAYS", Type: "integer", Default: "7"}}
	if err := m.sealScriptDefaults(again, stored); err != nil || again[0].Default != stored[0].Default {
		t.Fatalf("kept default = %q (%v)", again[0].Default, err)
	}
	// The variable becomes text: the secret does not turn into its plain default.
	retyped := []scriptVar{{Name: "PASSWORD", Type: "string", Default: secretPlaceholder}}
	if err := m.sealScriptDefaults(retyped, stored); err != nil || retyped[0].Default != "" {
		t.Fatalf("retyped default = %q (%v)", retyped[0].Default, err)
	}
	// A sealed-looking default from the client is refused.
	if err := m.sealScriptDefaults([]scriptVar{{Name: "X", Type: "string", Default: "kjsealed:v1:AAAA"}}, nil); err == nil {
		t.Error("a sealed-looking default was accepted")
	}
	// A run falls back to the sealed default, which dispatch opens.
	s := &scriptRow{ID: 4, Name: "Join domain", Language: "powershell", Variables: stored}
	spec, err := m.scriptJob(context.Background(), s, 1, map[string]string{"PASSWORD": secretPlaceholder}, "", true)
	if err != nil {
		t.Fatal(err)
	}
	env := spec.Payload.(map[string]any)["variables"].(map[string]string)
	if env["PASSWORD"] != stored[0].Default {
		t.Fatalf("job variables = %v", env)
	}
}
