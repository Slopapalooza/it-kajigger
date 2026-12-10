package psa

import (
	"slices"
	"testing"

	"kajigger/internal/auth"
)

func TestFillPlaceholders(t *testing.T) {
	values := map[string]string{
		"contact.first_name": "Pat", "ticket.number": "#42", "ticket.subject": "Printer jam", "technician.name": "Sam Tech",
		"client.name": "",
	}
	body := "Hi {{contact.first_name}},\n\nAbout {{ ticket.number }} ({{Ticket.Subject}}) for {{client.name}}: {{ticket.number}} again.\n" +
		"{{technician.name}} {{not.a_placeholder}} {{client.name}} {single}"
	got, missing := fillPlaceholders(body, values)
	want := "Hi Pat,\n\nAbout #42 (Printer jam) for: #42 again.\nSam Tech {{not.a_placeholder}}  {single}"
	if got != want {
		t.Errorf("filled body:\n%q\nwant\n%q", got, want)
	}
	if !slices.Equal(missing, []string{"client.name"}) {
		t.Errorf("missing = %v, want [client.name] once", missing)
	}
	// An empty value before punctuation takes its space along.
	if got, _ := fillPlaceholders("Hi {{client.name}},\nThanks {{client.name}}!", values); got != "Hi,\nThanks!" {
		t.Errorf("empty value before punctuation: %q", got)
	}
	if got, missing := fillPlaceholders("No placeholders here.", values); got != "No placeholders here." || missing != nil {
		t.Errorf("plain text changed: %q %v", got, missing)
	}
}

func TestUnknownPlaceholders(t *testing.T) {
	if bad := unknownPlaceholders("{{contact.first_name}} {{ CONTACT.EMAIL }} {{company.name}}"); len(bad) != 0 {
		t.Errorf("known placeholders reported as unknown: %v", bad)
	}
	bad := unknownPlaceholders("{{contact.firstname}} {{ticket.number}} {{contact.firstname}} {{foo}} {{ not closed }")
	if !slices.Equal(bad, []string{"contact.firstname", "foo"}) {
		t.Errorf("unknown = %v, want [contact.firstname foo]", bad)
	}
	// Every catalog key is accepted, so the catalog and the check cannot drift apart.
	for _, p := range placeholderCatalog {
		if bad := unknownPlaceholders("{{" + p.Key + "}}"); len(bad) != 0 {
			t.Errorf("catalog key %s rejected", p.Key)
		}
	}
}

func TestSplitName(t *testing.T) {
	for _, c := range []struct{ in, first, rest string }{
		{"Pat Smith", "Pat", "Smith"}, {"  Mary Ann  van Dyke ", "Mary", "Ann van Dyke"}, {"Cher", "Cher", ""}, {"", "", ""},
	} {
		if f, r := splitName(c.in); f != c.first || r != c.rest {
			t.Errorf("splitName(%q) = %q, %q; want %q, %q", c.in, f, r, c.first, c.rest)
		}
	}
}

func TestCannedEditable(t *testing.T) {
	id := func(v int64) *int64 { return &v }
	tech := &auth.User{ID: 7, Perms: map[string]bool{"tickets.edit": true}, AllClients: true}
	lead := &auth.User{ID: 8, Perms: map[string]bool{"tickets.edit": true, PermManageCanned: true}, AllClients: true}
	limitedLead := &auth.User{ID: 9, Perms: map[string]bool{"tickets.edit": true, PermManageCanned: true}, ClientIDs: []int64{3}}
	admin := &auth.User{ID: 1, Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	cases := []struct {
		name            string
		u               *auth.User
		owner, clientID *int64
		want            bool
	}{
		{"own personal", tech, id(7), nil, true},
		{"someone else's personal", tech, id(8), nil, false},
		{"admin and someone else's personal", admin, id(7), nil, false},
		{"shared without the permission", tech, nil, nil, false},
		{"shared with the permission", lead, nil, nil, true},
		{"shared for one client with the permission", lead, nil, id(3), true},
		{"shared for every client, technician limited to some", limitedLead, nil, nil, false},
		{"shared for their client, technician limited to some", limitedLead, nil, id(3), true},
		{"admin and shared", admin, nil, nil, true},
	}
	for _, c := range cases {
		if got := cannedEditable(c.u, c.owner, c.clientID); got != c.want {
			t.Errorf("%s: editable = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestCannedPermissionIsKnown(t *testing.T) {
	if !auth.KnownPermission(PermManageCanned) {
		t.Fatalf("%s is not in the permission catalog", PermManageCanned)
	}
}

// A ticket number after a "#" the text already has is not doubled.
func TestFillPlaceholdersKeepsOneHash(t *testing.T) {
	got, _ := fillPlaceholders("Ticket #{{ticket.number}} and {{ticket.number}}", map[string]string{"ticket.number": "#42"})
	if got != "Ticket #42 and #42" {
		t.Errorf("got %q", got)
	}
}
