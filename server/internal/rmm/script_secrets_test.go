package rmm

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"kajigger/internal/app"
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
	out := m.openPayloadVariables(1, payload)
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
	// A value that cannot be opened is sent empty rather than as the sealed text.
	bad, _ := json.Marshal(map[string]any{"variables": map[string]string{"PASSWORD": sealedPrefix + "AAAA"}})
	_ = json.Unmarshal(m.openPayloadVariables(2, bad), &p)
	if p.Variables["PASSWORD"] != "" {
		t.Fatalf("unopenable value sent as %q", p.Variables["PASSWORD"])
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
