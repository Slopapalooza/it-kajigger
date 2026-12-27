package access

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"kajigger/internal/auth"
)

func user(perms []string, all bool, clients ...int64) *auth.User {
	u := &auth.User{ID: 1, Perms: map[string]bool{}, AllClients: all, ClientIDs: clients}
	for _, p := range perms {
		u.Perms[p] = true
	}
	u.Role = auth.Level(u.Perms)
	return u
}

func TestRouteTablePermissions(t *testing.T) {
	cases := []struct {
		method, path string
		want         []string
	}{
		{"GET", "/tickets", []string{"tickets.view"}},
		{"POST", "/tickets/12/replies", []string{"tickets.edit"}},
		{"DELETE", "/tickets/12", []string{"tickets.delete"}},
		{"DELETE", "/tickets/12/replies/4", []string{"tickets.edit"}},
		{"GET", "/canned-replies", []string{"tickets.view"}},
		{"POST", "/canned-replies", []string{"tickets.edit"}},
		{"POST", "/canned-replies/3/render", []string{"tickets.edit"}},
		{"DELETE", "/canned-replies/3", []string{"tickets.edit"}},
		{"POST", "/credentials/3/reveal", []string{"credentials.reveal"}},
		{"GET", "/credentials/3/otp", []string{"credentials.reveal"}},
		{"GET", "/credentials", []string{"credentials.view"}},
		{"POST", "/rmm/devices/5/run", []string{"devices.run"}},
		{"POST", "/rmm/devices/5/isolate", []string{"devices.isolate"}},
		{"POST", "/rmm/devices/5/remote", []string{"remote.control"}},
		{"POST", "/rmm/devices/5/bitlocker", []string{"devices.encrypt"}},
		{"GET", "/rmm/devices/5/encryption", []string{"devices.view"}},
		{"POST", "/rmm/devices/5/ghost", []string{"ghost.use"}},
		{"GET", "/rmm/devices/5/ghost", []string{"devices.view"}},
		{"GET", "/rmm/ghost/7/registry/changes", []string{"ghost.use"}},
		{"GET", "/rmm/ghost/7/registry/changes/op-1", []string{"ghost.use"}},
		{"POST", "/rmm/ghost/7/registry/undo", []string{"ghost.use"}},
		{"GET", "/rmm/devices/5/desktop-preview", []string{"desktop_preview.view"}},
		{"GET", "/rmm/devices/5/desktop-preview/9/image", []string{"desktop_preview.view"}},
		{"POST", "/rmm/devices/5/desktop-preview/capture", []string{"desktop_preview.view"}},
		{"PATCH", "/rmm/devices/5", []string{"devices.manage"}},
		{"POST", "/rmm/devices/5/volume-exclusions", []string{"devices.manage"}},
		{"POST", "/rmm/devices/5/claims/9/accept", []string{"devices.manage"}},
		{"POST", "/rmm/devices/5/claims/9/reject", []string{"devices.manage"}},
		{"POST", "/rmm/devices/5/claims/9/separate", []string{"devices.manage"}},
		{"DELETE", "/rmm/devices/5/volume-exclusions", []string{"devices.manage"}},
		{"GET", "/rmm/devices/5/volume-exclusions", []string{"devices.view"}},
		{"POST", "/rmm/devices/bulk", []string{"devices.manage", "devices.run", "devices.isolate"}},
		{"PUT", "/rmm/remote/settings", []string{"admin"}},
		{"POST", "/rmm/scripts", []string{"automation.edit"}},
		{"POST", "/rmm/alerts/9/ticket", []string{"tickets.edit"}},
		{"POST", "/rmm/alerts/9/ack", []string{"devices.manage"}},
		{"POST", "/files", []string{"docs.edit", "tickets.edit"}},
		{"PUT", "/billing/settings", []string{"admin"}},
		{"POST", "/billing/invoices/2/send", []string{"billing.edit"}},
		{"GET", "/clients/4/netbox/summary", []string{"netbox.view"}},
		{"PATCH", "/clients/4", []string{"clients.edit"}},
		{"GET", "/clients", nil},
		{"GET", "/tickets/12/custom-fields", []string{"tickets.view"}},
		{"PUT", "/tickets/12/custom-fields", []string{"tickets.edit"}},
		{"POST", "/tickets/12/custom-fields/po/reveal", []string{"credentials.reveal"}},
		{"GET", "/contacts/3/custom-fields", []string{"docs.view"}},
		{"PUT", "/contacts/3/custom-fields", []string{"docs.edit"}},
		{"POST", "/contacts/3/custom-fields/pin/reveal", []string{"credentials.reveal"}},
		{"GET", "/rmm/configurations/7/devices", []string{"devices.view"}},
		{"POST", "/rmm/configurations", []string{"automation.edit"}},
		{"PATCH", "/rmm/configurations/7", []string{"automation.edit"}},
		{"POST", "/rmm/configurations/7/policies", []string{"automation.edit"}},
		{"POST", "/rmm/configurations/7/retry", []string{"automation.edit", "devices.manage"}},
		{"POST", "/rmm/configurations/7/acknowledge", []string{"automation.edit", "devices.manage"}},
		{"POST", "/rmm/configurations/7/unacknowledge", []string{"automation.edit", "devices.manage"}},
		{"POST", "/rmm/policies/7/refresh", []string{"automation.edit", "devices.manage", "devices.run"}},
		{"POST", "/rmm/policies/7/duplicate", []string{"automation.edit"}},
		{"GET", "/rmm/policy-templates/settings", []string{"devices.view"}},
		{"POST", "/rmm/policy-templates", []string{"admin"}},
		{"DELETE", "/rmm/policy-templates/4", []string{"admin"}},
		{"GET", "/rmm/devices/5/admin-passwords", []string{"devices.view"}},
		{"POST", "/rmm/devices/5/admin-passwords/9/reveal", []string{"credentials.reveal"}},
		{"POST", "/rmm/devices/5/admin-passwords/rotate", []string{"devices.manage"}},
		{"DELETE", "/rmm/devices/5/admin-passwords/9", []string{"admin"}},
		{"GET", "/rmm/admin-passwords", []string{"devices.view"}},
		{"POST", "/rmm/admin-passwords/9/reveal", []string{"credentials.reveal"}},
		{"DELETE", "/rmm/admin-passwords/9", []string{"admin"}},
	}
	for _, c := range cases {
		got, ok := Match(c.method, c.path)
		if !ok {
			t.Errorf("%s %s: no rule", c.method, c.path)
			continue
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s %s: permissions %v, want %v", c.method, c.path, got, c.want)
		}
	}
}

func TestCheckRoute(t *testing.T) {
	tech := user([]string{"tickets.view", "tickets.edit", "devices.view", "devices.run", "automation.edit", "clients.edit"}, true)
	limited := user([]string{"tickets.view", "tickets.edit", "devices.view", "automation.edit", "clients.edit"}, false, 4)
	readonly := user([]string{"tickets.view", "devices.view"}, true)
	admin := user([]string{"admin"}, false) // administrators always have every client (resolve sets AllClients)
	admin.AllClients = true
	revealer := user([]string{"credentials.reveal", "devices.view"}, true)
	viewerRevealer := user([]string{"credentials.reveal", "credentials.view", "tickets.view"}, true)
	librarian := user([]string{"devices.view", "library.edit"}, true)
	limitedLibrarian := user([]string{"devices.view", "library.edit"}, false, 4)
	limitedManager := user([]string{"devices.view", "devices.manage"}, false, 4)

	cases := []struct {
		name         string
		u            *auth.User
		method, path string
		allowed      bool
	}{
		{"tech replies", tech, "POST", "/tickets/1/replies", true},
		{"tech cannot delete tickets", tech, "DELETE", "/tickets/1", false},
		{"tech runs scripts", tech, "POST", "/rmm/devices/1/run", true},
		{"tech cannot isolate", tech, "POST", "/rmm/devices/1/isolate", false},
		{"readonly cannot reply", readonly, "POST", "/tickets/1/replies", false},
		{"readonly reads", readonly, "GET", "/rmm/devices", true},
		{"limited loses automation", limited, "POST", "/rmm/scripts", false},
		{"limited cannot create clients", limited, "POST", "/clients", false},
		{"limited edits its client", limited, "PATCH", "/clients/4", true},
		{"unlisted write is admin only", tech, "POST", "/something/new", false},
		{"admin unlisted write", admin, "POST", "/something/new", true},
		{"unlisted read is open", readonly, "GET", "/something/new", true},
		{"admin settings", admin, "PUT", "/rmm/remote/settings", true},
		{"tech settings", tech, "PUT", "/rmm/remote/settings", false},
		// Reveal needs "Reveal secrets" and the right to see the record.
		{"revealer without ticket view", revealer, "POST", "/tickets/1/custom-fields/pin/reveal", false},
		{"revealer without credential view", revealer, "POST", "/credentials/1/reveal", false},
		{"revealer without docs view", revealer, "POST", "/software/1/reveal", false},
		{"revealer sees devices", revealer, "POST", "/rmm/devices/1/custom-fields/bios/reveal", true},
		{"revealer on client fields", revealer, "POST", "/clients/1/custom-fields/k/reveal", true},
		{"viewer and revealer", viewerRevealer, "POST", "/credentials/1/reveal", true},
		{"one-time code without credential view", revealer, "GET", "/credentials/1/otp", false},
		{"one-time code with credential view", viewerRevealer, "GET", "/credentials/1/otp", true},
		{"viewer and revealer, ticket field", viewerRevealer, "POST", "/tickets/1/custom-fields/pin/reveal", true},
		// The file library: managing it needs its own permission (across clients); Send now and downloads go with
		// running on devices; the IT folder is an administrator setting.
		{"readonly reads the library", readonly, "GET", "/rmm/library/3", true},
		{"tech cannot upload", tech, "POST", "/rmm/library/uploads", false},
		{"tech cannot create files", tech, "POST", "/rmm/library", false},
		{"tech cannot add versions", tech, "POST", "/rmm/library/3/versions", false},
		{"librarian creates files", librarian, "POST", "/rmm/library", true},
		{"librarian sends chunks", librarian, "PUT", "/rmm/library/uploads/4b0f2a6e-1c5d-4e8f-9a7b-3c2d1e0f9a8b", true},
		{"librarian deletes files", librarian, "DELETE", "/rmm/library/3", true},
		{"librarian cannot send", librarian, "POST", "/rmm/library/3/send", false},
		{"limited librarian is refused", limitedLibrarian, "POST", "/rmm/library", false},
		{"tech sends", tech, "POST", "/rmm/library/3/send", true},
		{"tech downloads", tech, "GET", "/rmm/library/3/versions/4/download", true},
		{"readonly cannot download", readonly, "GET", "/rmm/library/3/versions/4/download", false},
		{"librarian downloads", librarian, "GET", "/rmm/library/3/versions/4/download", true},
		{"tech cannot set the IT folder", tech, "PUT", "/rmm/it-folder", false},
		{"tech cannot set a client's IT folder", tech, "PUT", "/rmm/clients/4/it-folder", false},
		{"admin sets the IT folder", admin, "PUT", "/rmm/clients/4/it-folder", true},
		{"readonly reads the IT folder", readonly, "GET", "/rmm/it-folder", true},
		// Configurations: changing them is automation (across clients); Retry is open to device managers of some
		// clients too, and the handler keeps to their devices.
		{"tech creates configurations", tech, "POST", "/rmm/configurations", true},
		{"limited cannot create configurations", limited, "POST", "/rmm/configurations", false},
		{"limited manager retries", limitedManager, "POST", "/rmm/configurations/7/retry", true},
		{"limited manager cannot change one", limitedManager, "PATCH", "/rmm/configurations/7", false},
		{"readonly cannot retry", readonly, "POST", "/rmm/configurations/7/retry", false},
		{"limited manager acknowledges", limitedManager, "POST", "/rmm/configurations/7/acknowledge", true},
		{"readonly cannot acknowledge", readonly, "POST", "/rmm/configurations/7/acknowledge", false},
		{"limited manager refreshes a policy", limitedManager, "POST", "/rmm/policies/7/refresh", true},
		{"readonly cannot refresh a policy", readonly, "POST", "/rmm/policies/7/refresh", false},
		{"readonly reads configurations", readonly, "GET", "/rmm/configurations/7", true},
		// Local administrator passwords: revealing needs "Reveal secrets" and the device; rotating is managing it.
		{"revealer reveals an admin password", revealer, "POST", "/rmm/devices/1/admin-passwords/2/reveal", true},
		{"tech cannot reveal an admin password", tech, "POST", "/rmm/devices/1/admin-passwords/2/reveal", false},
		{"readonly lists admin passwords", readonly, "GET", "/rmm/devices/1/admin-passwords", true},
		{"limited manager rotates", limitedManager, "POST", "/rmm/devices/1/admin-passwords/rotate", true},
		{"tech cannot rotate", tech, "POST", "/rmm/devices/1/admin-passwords/rotate", false},
		{"manager cannot delete a stored password", limitedManager, "DELETE", "/rmm/devices/1/admin-passwords/2", false},
		{"admin deletes a stored password", admin, "DELETE", "/rmm/devices/1/admin-passwords/2", true},
		{"revealer reveals one of a deleted device", revealer, "POST", "/rmm/admin-passwords/2/reveal", true},
		{"tech cannot reveal one of a deleted device", tech, "POST", "/rmm/admin-passwords/2/reveal", false},
		{"manager cannot forget one of a deleted device", limitedManager, "DELETE", "/rmm/admin-passwords/2", false},
		{"admin forgets one of a deleted device", admin, "DELETE", "/rmm/admin-passwords/2", true},
	}
	for _, c := range cases {
		err := checkRoute(c.u, c.method, split(c.path))
		if (err == nil) != c.allowed {
			t.Errorf("%s: %s %s allowed=%v, err=%v", c.name, c.method, c.path, c.allowed, err)
		}
	}
}

func TestRecordID(t *testing.T) {
	var tickets, devices, sessions, guestLinks recordRoute
	for _, rr := range recordRoutes {
		switch strings.Join(rr.pattern[:min(3, len(rr.pattern))], "/") {
		case "tickets/{id}", "tickets/{id}/**":
			tickets = rr
		case "rmm/devices/{id}":
			devices = rr
		case "rmm/remote/sessions":
			sessions = rr
		case "rmm/remote/guest-links":
			guestLinks = rr
		}
	}
	for _, c := range []struct {
		rr   recordRoute
		path string
		id   string
		ok   bool
	}{
		{tickets, "/tickets/12", "12", true},
		{tickets, "/tickets/12/replies/3", "12", true},
		{tickets, "/tickets", "", false},
		{tickets, "/tickets/summary", "summary", true}, // looked up, not found, handler answers
		{devices, "/rmm/devices/7/run", "7", true},
		{devices, "/rmm/devices", "", false},
		{sessions, "/rmm/remote/sessions/ab-12/chat", "ab-12", true},
		{sessions, "/rmm/remote/settings", "", false},
		{guestLinks, "/rmm/remote/guest-links/0b9c/withdraw", "0b9c", true},
		{guestLinks, "/rmm/remote/guest-links", "", false},
	} {
		id, ok := c.rr.recordID(split(c.path))
		if id != c.id || ok != c.ok {
			t.Errorf("%s: got (%q, %v), want (%q, %v)", c.path, id, ok, c.id, c.ok)
		}
	}
}

func TestLevel(t *testing.T) {
	if l := auth.Level(map[string]bool{"tickets.view": true}); l != "readonly" {
		t.Errorf("view-only role: %s", l)
	}
	if l := auth.Level(map[string]bool{"tickets.view": true, "tickets.edit": true}); l != "technician" {
		t.Errorf("edit role: %s", l)
	}
	if l := auth.Level(map[string]bool{"admin": true}); l != "admin" {
		t.Errorf("admin role: %s", l)
	}
	u := user([]string{"automation.edit"}, false)
	if u.Can("automation.edit") {
		t.Error("a technician limited to some clients must not get an all-clients permission")
	}
	_ = http.MethodGet
}

// The keys checkBodyClients treats as client fields are exactly the ones encoding/json would put in them.
func TestJSONFoldMatchesEncodingJSON(t *testing.T) {
	for _, key := range []string{"client_id", "Client_ID", "client_idſ", "client_ids", "CLIENT_IDS", "into_client_id",
		"client_idK", "clİent_id", "clıent_id", "client-id", "clientid", "client_idss"} {
		var in struct {
			ClientID     any `json:"client_id"`
			ClientIDs    any `json:"client_ids"`
			IntoClientID any `json:"into_client_id"`
		}
		_ = json.Unmarshal([]byte(`{"`+key+`": 1}`), &in)
		decoded := map[string]bool{"CLIENT_ID": in.ClientID != nil, "CLIENT_IDS": in.ClientIDs != nil, "INTO_CLIENT_ID": in.IntoClientID != nil}
		for field, filled := range decoded {
			if (jsonFold(key) == field) != filled {
				t.Errorf("key %q: encoding/json fills %s = %v, jsonFold gives %q", key, field, filled, jsonFold(key))
			}
		}
	}
}

// The middleware splits a path where the router does: an encoded slash stays inside its segment.
func TestRelPathSplitsLikeTheRouter(t *testing.T) {
	for path, want := range map[string][]string{
		"/api/v1/rmm/devices/9/remote":      {"rmm", "devices", "9", "remote"},
		"/api/v1/rmm/devices/9%2F..%2F8":    {"rmm", "devices", "9/../8"},
		"/api/v1/rmm/devices/%39/remote":    {"rmm", "devices", "9", "remote"},
		"/api/v1/rmm/devices/9%2Fremote":    {"rmm", "devices", "9/remote"},
		"/api/v1/netbox/o/dcim%2Fx/devices": {"netbox", "o", "dcim/x", "devices"},
	} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if got := relPath(r); !slices.Equal(got, want) {
			t.Errorf("%s: %q, want %q", path, got, want)
		}
	}
}

// A Ghost Shell upload's body is the file itself (up to 256 MiB): it is streamed by the handler, never read here.
func TestRawBodyRoutes(t *testing.T) {
	cases := []struct {
		method, path string
		raw          bool
	}{
		{"PUT", "/rmm/ghost/17/files/uploads/tr-abc", true},
		{"POST", "/rmm/ghost/17/files/uploads/tr-abc", false},
		{"POST", "/rmm/ghost/17/files/uploads", false},
		{"PUT", "/rmm/ghost/17/files/downloads/tr-abc", false},
		{"PUT", "/rmm/ghost/17/files/uploads/tr-abc/x", false},
		{"PUT", "/rmm/devices/17/files/uploads/tr-abc", false},
		{"PUT", "/rmm/library/uploads/4b0f2a6e-1c5d-4e8f-9a7b-3c2d1e0f9a8b", true},
		{"POST", "/rmm/library/uploads", false},
		{"PUT", "/rmm/library/12", false},
	}
	for _, c := range cases {
		if got := rawBody(c.method, split(c.path)); got != c.raw {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
}

func TestCheckBodyClients(t *testing.T) {
	limited := user([]string{"tickets.edit"}, false, 4)
	for _, c := range []struct {
		body string
		ok   bool
	}{
		{`{"client_id": 4}`, true},
		{`{"client_id": 9}`, false},
		{`{"Client_ID": 9}`, false}, // encoding/json fills a client_id field from any case
		{`{"client_id": "9"}`, false},
		{`{"client_id": 4, "CLIENT_ID": 9}`, false},
		{`{"into_client_id": 9}`, false},
		{`{"client_ids": [4, 9]}`, false},
		{`{"client_ids": [4]}`, true},
		// encoding/json folds the long s to S and the Kelvin sign to K when it matches keys to fields.
		{"{\"client_idſ\": [9]}", false},
		{"{\"CLIENT_IDſ\": [4]}", true},
		{`{"title": "no client"}`, true},
		{`not json`, true},
	} {
		err := checkBodyClients(limited, []byte(c.body))
		if (err == nil) != c.ok {
			t.Errorf("%s: ok=%v, err=%v", c.body, c.ok, err)
		}
	}
}

func TestBodyCheckIgnoresContentType(t *testing.T) {
	limited := user([]string{"tickets.edit"}, false, 4)
	r, _ := http.NewRequest("POST", "/api/v1/tickets", strings.NewReader(`{"client_id": 9}`))
	r.Header.Set("Content-Type", "text/plain") // httpx.Decode does not look at the Content-Type
	if err := checkClients(r, nil, limited, split("/tickets")); err == nil {
		t.Fatal("a JSON body sent as text/plain must still be checked")
	}
	body, _ := io.ReadAll(r.Body)
	if string(body) != `{"client_id": 9}` {
		t.Fatalf("the body must be left for the handler, got %q", body)
	}
	// A JSON body that calls itself multipart is checked too: the skip is decided by route, not by header (A2-01).
	for _, path := range []string{"/rmm/enrollment-tokens", "/billing/recurring", "/billing/invoices", "/billing/unbilled/invoice", "/credentials", "/documents"} {
		r, _ = http.NewRequest("POST", "/api/v1"+path, strings.NewReader(`{"client_id": 9}`))
		r.Header.Set("Content-Type", "multipart/form-data; boundary=x")
		if err := checkClients(r, nil, limited, split(path)); err == nil {
			t.Errorf("%s: a JSON body sent as multipart must still be checked", path)
		}
	}
}

func TestMultipartUploadRoutes(t *testing.T) {
	for _, c := range []struct {
		method, path string
		multipart    bool
	}{
		{"POST", "/files", true},
		{"POST", "/credentials/import", true},
		{"POST", "/branding/logo", true},
		{"POST", "/rmm/agent-releases", true},
		{"POST", "/rmm/signing/upload", true},
		{"PATCH", "/files", false},
		{"POST", "/files/7", false},
		{"POST", "/credentials", false},
		{"POST", "/rmm/enrollment-tokens", false},
		{"POST", "/billing/invoices", false},
	} {
		if got := multipartUpload(c.method, split(c.path)); got != c.multipart {
			t.Errorf("%s %s: %v", c.method, c.path, got)
		}
	}
}

// A record lookup compares the id as the type the handler parses it to. A text comparison misses spellings the
// handler accepts (an upper-case UUID, a number with a leading zero); the record is then "not found" here, left to
// the handler, and served without the client check.
func TestRecordLookupsDoNotCompareText(t *testing.T) {
	for _, rr := range recordRoutes {
		if strings.Contains(rr.lookup, "::text = $1") || strings.Contains(rr.lookup, "= $1::text`") || strings.HasSuffix(rr.lookup, "= $1::text") {
			t.Errorf("/%s compares the id as text: %s", strings.Join(rr.pattern, "/"), rr.lookup)
		}
	}
}
