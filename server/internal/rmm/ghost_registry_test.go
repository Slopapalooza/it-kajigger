package rmm

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"kajigger/internal/httpx"
)

func TestRegistryOpsMatchTheAgent(t *testing.T) {
	src, err := os.ReadFile("../../../agent/crates/agent/src/ghost/ops.rs")
	if err != nil {
		t.Skip("agent sources not here:", err)
	}
	agent := map[string]bool{}
	for _, m := range regexp.MustCompile(`op\("(registry\.[a-z_]+)", "registry", (true|false)\)`).FindAllStringSubmatch(string(src), -1) {
		agent[m[1]] = m[2] == "true"
	}
	if len(agent) == 0 {
		t.Fatal("no registry operations found in the agent's table")
	}
	for name, change := range agent {
		op, ok := ghostOps[name]
		if !ok || op.panel != "registry" || op.change != change {
			t.Errorf("%s: server has %+v (known %v), agent says change=%v", name, op, ok, change)
		}
	}
	for name, op := range ghostOps {
		if op.panel == "registry" {
			if _, ok := agent[name]; !ok {
				t.Errorf("%s is not in the agent's table", name)
			}
		}
	}
	for _, name := range registryUndoOps {
		if !ghostOps[name].change {
			t.Errorf("undo operation %s must be a change", name)
		}
	}
}

func TestDescribeRegistryChange(t *testing.T) {
	key := map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso\`, "view": "64"}
	with := func(extra map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range key {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	cases := []struct {
		op             string
		params, expect map[string]any
		want           string
	}{
		{"registry.set_value", with(map[string]any{"name": "Server", "type": "REG_SZ", "data": "sql01"}), map[string]any{"exists": true, "fingerprint": "s1:ab"},
			`Set value "Server" (REG_SZ) in HKLM\SOFTWARE\Contoso to "sql01"`},
		{"registry.set_value", with(map[string]any{"name": "Port", "type": "REG_DWORD", "data": 8080.0}), map[string]any{"exists": false},
			`Create value "Port" (REG_DWORD) in HKLM\SOFTWARE\Contoso to 8080 (0x1f90)`},
		{"registry.set_value", with(map[string]any{"name": "Big", "type": "REG_QWORD", "data": "18446744073709551615"}), map[string]any{"exists": true},
			`Set value "Big" (REG_QWORD) in HKLM\SOFTWARE\Contoso to 18446744073709551615`},
		{"registry.set_value", with(map[string]any{"name": "Paths", "type": "REG_MULTI_SZ", "data": []any{"C:\\a", "C:\\b", "C:\\c"}}), map[string]any{"exists": true},
			`Set value "Paths" (REG_MULTI_SZ) in HKLM\SOFTWARE\Contoso to "C:\a", "C:\b", and 1 more`},
		// An undo writes the exact bytes it exported, shown in the form their type takes.
		{"registry.set_value", with(map[string]any{"name": "Server", "type": "REG_SZ", "hex": "730071006c00300031000000"}), map[string]any{"exists": true},
			`Set value "Server" (REG_SZ) in HKLM\SOFTWARE\Contoso to "sql01"`},
		{"registry.set_value", with(map[string]any{"name": "Port", "type": "REG_DWORD", "hex": "50000000"}), map[string]any{"exists": true},
			`Set value "Port" (REG_DWORD) in HKLM\SOFTWARE\Contoso to 80 (0x50)`},
		{"registry.set_value", with(map[string]any{"name": "Blob", "type": "REG_BINARY", "hex": "de ad be ef"}), map[string]any{"exists": true},
			`Set value "Blob" (REG_BINARY) in HKLM\SOFTWARE\Contoso to 4 bytes`},
		{"registry.delete_value", with(map[string]any{"name": ""}), map[string]any{"exists": true}, `Delete value (Default) in HKLM\SOFTWARE\Contoso`},
		{"registry.rename_value", with(map[string]any{"name": "Old", "new_name": "New"}), nil, `Rename value "Old" to "New" in HKLM\SOFTWARE\Contoso`},
		{"registry.create_key", map[string]any{"root": "hklm", "path": "SOFTWARE", "view": "32", "name": "Contoso"}, map[string]any{"exists": false},
			`Create key HKLM\SOFTWARE\Contoso (32-bit view)`},
		{"registry.delete_key", with(nil), map[string]any{"subkeys": 2.0, "values": 1.0}, `Delete key HKLM\SOFTWARE\Contoso with its 2 subkeys and 1 value`},
		{"registry.restore_key", with(map[string]any{"keys": []any{map[string]any{}, map[string]any{}}}), map[string]any{"exists": false},
			`Restore key HKLM\SOFTWARE\Contoso (2 keys)`},
	}
	for _, c := range cases {
		if got := describeChange(c.op, c.params, c.expect); got != c.want {
			t.Errorf("%s: got %q, want %q", c.op, got, c.want)
		}
	}
	long := strings.Repeat("x", 200)
	if got := describeChange("registry.set_value", with(map[string]any{"name": "Note", "type": "REG_SZ", "data": long}), nil); len(got) > 160 {
		t.Errorf("a long value must be clipped in the summary: %d bytes", len(got))
	}
}

func TestRegistrySecretsAreNotWritten(t *testing.T) {
	forbidden := func(err error) bool {
		var he *httpx.Error
		return errors.As(err, &he) && he.Status == http.StatusForbidden
	}
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	winlogon := `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`
	refused := []map[string]any{
		{"root": "HKLM", "path": winlogon, "name": "DefaultPassword", "type": "REG_SZ", "data": "Spring2026!"},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "DbPwd", "type": "reg_expand_sz", "data": "x"},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "ApiSecret", "type": "REG_BINARY", "hex": "00"},
		{"root": "HKLM", "path": `SOFTWARE\Contoso\Passphrase`, "name": "", "type": "REG_SZ", "data": "x"},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "Passwords", "type": "REG_MULTI_SZ", "data": []any{"a"}},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "Passwd", "type": "0x0", "hex": "00"},
	}
	for _, p := range refused {
		if err := registryCall("registry.set_value", raw(p)); !forbidden(err) {
			t.Errorf("%v: a secret was let through (%v)", p, err)
		}
	}
	allowed := []map[string]any{
		{"root": "HKLM", "path": winlogon, "name": "AutoAdminLogon", "type": "REG_SZ", "data": "0"},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "PasswordExpiryWarning", "type": "REG_DWORD", "data": 14},
		{"root": "HKLM", "path": `SOFTWARE\Contoso`, "name": "PasswordAge", "type": "REG_QWORD", "data": "90"},
	}
	for _, p := range allowed {
		if err := registryCall("registry.set_value", raw(p)); err != nil {
			t.Errorf("%v: refused: %v", p, err)
		}
	}
	// Renaming carries no data; the agent refuses renaming a secret or to a secret's name.
	if err := registryCall("registry.rename_value", raw(map[string]any{"root": "HKLM", "path": "x", "name": "a", "new_name": "b"})); err != nil {
		t.Errorf("rename refused: %v", err)
	}
	// Restoring a deleted key is done only through Undo, never with a key tree sent from the browser.
	tree := map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "keys": []any{map[string]any{"path": "", "values": []any{}}}}
	if err := registryCall("registry.restore_key", raw(tree)); !forbidden(err) {
		t.Errorf("a key tree from the browser was accepted: %v", err)
	}
	secretTree := map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "keys": []any{
		map[string]any{"path": "", "values": []any{map[string]any{"name": "Port", "type": "REG_DWORD", "hex": "50000000"}}},
		map[string]any{"path": `Modules\Billing`, "values": []any{map[string]any{"name": "DbPassword", "type": "REG_SZ", "hex": "00"}}},
	}}
	if !registryWritesSecret("registry.restore_key", raw(secretTree)) {
		t.Error("a restored tree with a secret value was let through")
	}
	if registryWritesSecret("registry.restore_key", raw(tree)) {
		t.Error("a tree without secrets was refused")
	}
}

func TestRegistryCallMetaHoldsTheChangeNotTheSecret(t *testing.T) {
	raw := func(v any) json.RawMessage { b, _ := json.Marshal(v); return b }
	meta := registryCallMeta("registry.set_value",
		raw(map[string]any{"root": "HKLM", "path": `SOFTWARE\Contoso`, "view": "32", "name": "Port", "type": "REG_DWORD", "data": 8080}),
		raw(map[string]any{"exists": true, "fingerprint": "s1:00ff"}))
	if meta["key"] != `HKLM\SOFTWARE\Contoso (32-bit view)` || meta["name"] != "Port" || meta["data"] != 8080.0 {
		t.Fatalf("meta: %v", meta)
	}
	if e, _ := meta["expect"].(map[string]any); e["fingerprint"] != "s1:00ff" {
		t.Fatalf("expect: %v", meta)
	}
	big := registryCallMeta("registry.set_value",
		raw(map[string]any{"root": "HKLM", "path": "x", "name": "Blob", "type": "REG_BINARY", "hex": strings.Repeat("ab", 4000)}), nil)
	if _, ok := big["hex"]; ok || big["write"] != "4000 bytes" {
		t.Fatalf("a large write must be summarized: %v", big)
	}
	tree := registryCallMeta("registry.restore_key",
		raw(map[string]any{"root": "HKLM", "path": "x", "keys": []any{map[string]any{"path": ""}, map[string]any{"path": "a"}}}), nil)
	if tree["keys"] != 2 {
		t.Fatalf("a restore names how many keys it writes: %v", tree)
	}
}

func TestDescribeRegistryState(t *testing.T) {
	cases := []struct {
		state map[string]any
		want  string
	}{
		{nil, "unknown"},
		{map[string]any{"exists": false}, "absent"},
		{map[string]any{"exists": true, "type": "REG_SZ", "format": "string", "data": "sql01"}, `"sql01" (REG_SZ)`},
		{map[string]any{"exists": true, "type": "REG_DWORD", "format": "dword", "data": 80.0}, "80 (0x50) (REG_DWORD)"},
		{map[string]any{"exists": true, "type": "REG_QWORD", "format": "qword", "data": "4294967296"}, "4294967296 (0x100000000) (REG_QWORD)"},
		{map[string]any{"exists": true, "type": "REG_MULTI_SZ", "format": "multi", "data": []any{"a"}}, `"a" (REG_MULTI_SZ)`},
		{map[string]any{"exists": true, "type": "REG_BINARY", "format": "hex", "data": "00", "size": 1.0}, "1 byte (REG_BINARY)"},
		{map[string]any{"exists": true, "type": "REG_SZ", "format": "string", "data": nil, "masked": true, "fingerprint": "k1:00"},
			"hidden, it holds a secret (REG_SZ)"},
		{map[string]any{"exists": true, "subkeys": 3.0, "values": 1.0, "keys": 4.0}, "a key with 3 subkeys and 1 value"},
	}
	for _, c := range cases {
		if got := describeRegistryState(c.state); got != c.want {
			t.Errorf("%v: got %q, want %q", c.state, got, c.want)
		}
	}
}
