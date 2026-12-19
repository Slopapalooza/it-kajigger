package core

import "testing"

// Technicians who are not administrators see only what assignee pickers need of the others.
func TestPublicUserHidesSecurityColumns(t *testing.T) {
	row := map[string]any{"id": 1, "name": "A", "email": "a@example.test", "role": "admin", "role_id": 1, "role_name": "Administrator",
		"role_builtin": "admin", "disabled": false, "totp_enabled": false, "has_password": true, "sso_linked": false,
		"client_access": "selected", "client_ids": []int64{4}, "last_login_at": "2026-12-01T00:00:00Z", "created_at": "2026-01-01T00:00:00Z"}
	out := publicUser(row)
	for _, k := range []string{"totp_enabled", "has_password", "sso_linked", "client_access", "client_ids", "last_login_at", "created_at"} {
		if _, ok := out[k]; ok {
			t.Errorf("%s is shown", k)
		}
	}
	if out["name"] != "A" || out["disabled"] != false || len(out) != len(publicUserFields) {
		t.Errorf("out = %v", out)
	}
}
