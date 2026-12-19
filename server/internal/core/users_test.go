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

func TestUserChangeSummary(t *testing.T) {
	before := userSnap{Email: "a@example.test", Name: "A", Role: "Technician", Access: "selected", Clients: []int64{2, 3}}
	after := userSnap{Email: "b@example.test", Name: "A", Role: "Technician", Access: "selected", Clients: []int64{3, 4, 5}}
	want := "Updated user: email a@example.test → b@example.test, clients added 4, 5, clients removed 2"
	if got := userChangeSummary(before, after, userInput{}, false); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	after = userSnap{Email: "a@example.test", Name: "A", Role: "Help desk", Access: "all", Clients: []int64{2, 3}}
	want = "Updated user: role Technician → Help desk, client access selected → all"
	if got := userChangeSummary(before, after, userInput{}, false); got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := userChangeSummary(before, before, userInput{}, false); got != "Updated user" {
		t.Errorf("no change: %q", got)
	}
}

func TestRoleChangeSummary(t *testing.T) {
	name := "Help desk"
	perms := []string{"tickets.view", "tickets.edit", "devices.view"}
	got := roleChangeSummary("Tier 1", &name, []string{"tickets.view", "clients.edit"}, &perms)
	want := `Updated role Tier 1: name "Tier 1" → "Help desk"; permissions added tickets.edit, devices.view; permissions removed clients.edit`
	if got != want {
		t.Errorf("got %q\nwant %q", got, want)
	}
	if got := roleChangeSummary("Tier 1", nil, []string{"a"}, nil); got != "Updated role Tier 1" {
		t.Errorf("no change: %q", got)
	}
}
