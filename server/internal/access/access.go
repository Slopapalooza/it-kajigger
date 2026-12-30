// Package access enforces technician permissions and client access on the API.
//
// Three layers, each enough for what it covers:
//   - Middleware matches every request against the route table below and refuses it when the technician's role
//     lacks the permission. Routes not in the table: reads are open to any signed-in technician, writes need an
//     administrator (so a new write route is locked until it is listed).
//   - For technicians limited to selected clients, Middleware also checks the client of the record named in the
//     path (/tickets/12, /rmm/devices/7/...) and the client_id in the query string and JSON body.
//   - List queries add Filter so a limited technician sees only their clients' rows.
package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Method classes in the route table.
const (
	get   = "GET" // GET and HEAD
	write = "W"   // POST, PUT, PATCH, DELETE
	any_  = "*"
)

type rule struct {
	method  string // get, write, any_, or one exact method such as DELETE
	pattern []string
	perms   []string // any one of them; empty = any signed-in technician
	// allClients refuses technicians limited to selected clients (creating clients, for example).
	allClients bool
}

// Route table. First match wins, so specific routes come before their prefixes. Paths are relative to /api/v1;
// "{}" matches one path segment and a trailing "**" matches the rest (including nothing).
var rules = compile([]struct {
	method, path string
	perms        []string
	allClients   bool
}{
	// Own account and sign-in.
	{any_, "/auth/**", nil, false},
	{any_, "/me", nil, false},
	{any_, "/me/**", nil, false},
	{any_, "/api-keys/**", nil, false},

	// Administration.
	{get, "/users", nil, false},
	{write, "/users/**", p("admin"), false},
	{get, "/roles", nil, false},
	{any_, "/roles/**", p("admin"), false},
	{any_, "/sso/**", p("admin"), false},
	{get, "/settings/**", nil, false},
	{write, "/settings/**", p("admin"), false},
	{any_, "/settings-mail/**", p("admin"), false},
	{any_, "/settings-retention", p("admin"), false},
	{any_, "/branding/**", p("admin"), false},
	{any_, "/email-templates/**", p("admin"), false},
	{any_, "/mailboxes/**", p("admin"), false},
	{any_, "/portal/settings", p("admin"), false},
	{any_, "/accounting/**", p("admin"), false},
	{any_, "/system/**", p("admin"), false}, // server updates and maintenance mode
	{get, "/audit", nil, false},
	{get, "/activities", p("devices.view"), false},
	{get, "/search", nil, false},
	{get, "/dashboard/**", nil, false}, // each card checks its own permission (core/dashboard_cards.go)

	// Clients.
	{get, "/clients/{}/policies", p("devices.view"), false},
	{write, "/clients/{}/policies", p("automation.edit"), false},
	{get, "/clients/{}/netbox/**", p("netbox.view"), false},
	{write, "/clients/{}/netbox/**", p("netbox.edit"), false},
	{write, "/clients/{}/custom-fields/{}/reveal", p("credentials.reveal"), false},
	{get, "/clients/{}/custom-fields", nil, false},
	{write, "/clients/{}/custom-fields", p("clients.edit"), false},
	{"POST", "/clients", p("clients.edit"), true},
	{get, "/clients/**", nil, false},
	{write, "/clients/**", p("clients.edit"), false},
	// An export for the hand-off to another provider: every secret, document, and file of one client. The handlers
	// also refuse API keys, and ask for the technician's password to make one.
	{any_, "/client-exports/**", p("clients.export"), false},

	// NetBox outside a client.
	{get, "/netbox/config", nil, false},
	{write, "/netbox/config", p("admin"), false},
	{write, "/netbox/test", p("admin"), false},
	{write, "/netbox/sync-tenants", p("admin"), false},
	{get, "/netbox/**", p("netbox.view"), false},
	{write, "/netbox/**", p("netbox.edit"), false},

	// Documentation.
	{write, "/contacts/{}/custom-fields/{}/reveal", p("credentials.reveal"), false},
	// Portal access is a grant of its own: a portal manager or billing contact sees the client's tickets and billing.
	// The contact handler also refuses portal fields without it.
	{write, "/contacts/{}/portal-invite", p("clients.edit"), false},
	{get, "/contacts/**", p("docs.view"), false},
	{write, "/contacts/**", p("docs.edit"), false},
	{get, "/vendors/**", p("docs.view"), false},
	{write, "/vendors/**", p("docs.edit"), false},
	{get, "/folders/**", p("docs.view"), false},
	{write, "/folders/**", p("docs.edit"), false},
	{get, "/documents/**", p("docs.view"), false},
	{write, "/documents/**", p("docs.edit"), false},
	{get, "/domains/**", p("docs.view"), false},
	{write, "/domains/**", p("docs.edit"), false},
	{get, "/certificates/**", p("docs.view"), false},
	{write, "/certificates/**", p("docs.edit"), false},
	{get, "/expirations", p("docs.view"), false},
	{write, "/software/{}/reveal", p("credentials.reveal"), false},
	{get, "/software/**", p("docs.view"), false},
	{write, "/software/**", p("docs.edit"), false},
	// Files belong to documentation and to tickets (attachments).
	{get, "/files/**", p("docs.view", "tickets.view"), false},
	{write, "/files/**", p("docs.edit", "tickets.edit"), false},
	{write, "/credentials/{}/reveal", p("credentials.reveal"), false},
	{get, "/credentials/{}/otp", p("credentials.reveal"), false},
	{get, "/credentials/**", p("credentials.view"), false},
	{write, "/credentials/**", p("credentials.edit"), false},
	{get, "/custom-fields/**", nil, false},
	{write, "/custom-fields/**", p("automation.edit"), false},

	// Service desk.
	{"DELETE", "/tickets/{}", p("tickets.delete"), false},
	{write, "/tickets/{}/custom-fields/{}/reveal", p("credentials.reveal"), false},
	{get, "/tickets/**", p("tickets.view"), false},
	{write, "/tickets/**", p("tickets.edit"), false},
	{get, "/time/**", p("tickets.view"), false},
	{write, "/time/**", p("tickets.edit"), false},
	{get, "/work-types/**", p("tickets.view"), false},
	{write, "/work-types/**", p("admin"), false},
	{get, "/projects/**", p("tickets.view"), false},
	{write, "/projects/**", p("tickets.edit"), false},
	// Canned replies: shared ones also need canned_replies.manage, personal ones belong to their technician (the
	// handlers check both).
	{get, "/canned-replies/**", p("tickets.view"), false},
	{write, "/canned-replies/**", p("tickets.edit"), false},
	{get, "/sla/**", p("tickets.view"), false},
	{write, "/sla/**", p("admin"), false},

	// Billing.
	{write, "/billing/settings", p("admin"), false},
	{write, "/billing/stripe/**", p("admin"), false},
	{write, "/billing/auto-billing/**", p("admin"), false},
	// The catalog every client shares (products, tax rates, how the business pays vendors): changing it changes
	// other clients' billing, so technicians limited to selected clients only read it.
	{write, "/billing/products/**", p("billing.edit"), true},
	{write, "/billing/tax-rates/**", p("billing.edit"), true},
	{write, "/billing/purchase-payment-methods/**", p("billing.edit"), true},
	{get, "/billing/**", p("billing.view"), false},
	{write, "/billing/**", p("billing.edit"), false},

	// Reports.
	{get, "/reports/**", p("reports.view"), false},
	{write, "/reports/**", p("reports.view"), false},

	// Admin access (JIT admin, docs/api/jit.md). Handlers also re-check client access and, for decisions and grants,
	// the grant issuer re-checks the permission right before it signs.
	{any_, "/jit/qr/**", p("jit.technician"), false},
	{any_, "/jit/virustotal", p("admin"), false},
	{any_, "/jit/keys", p("admin"), false},
	{any_, "/jit/keys/**", p("admin"), false},
	{any_, "/jit/virustotal/**", p("admin"), false},
	{write, "/jit/requests/{}/reputation/refresh", p("jit.approve"), false},
	{write, "/jit/requests/{}/claim", p("jit.approve"), false},
	{write, "/jit/requests/{}/decide", p("jit.approve"), false},
	{write, "/jit/requests/{}/rule-draft", p("jit.policy"), false},
	{write, "/jit/leases/{}/renew", p("jit.approve", "jit.technician"), false}, // the issuer checks which one the lease needs
	{write, "/jit/leases/**", p("jit.approve"), false},
	{write, "/jit/rules/{}/approve", p("jit.publish"), false},
	{write, "/jit/rules/{}/publish", p("jit.publish"), false},
	{write, "/jit/rules/{}/archive", p("jit.policy", "jit.publish"), false},
	{write, "/jit/rules/**", p("jit.policy"), false},
	{write, "/jit/guardrails", p("jit.security"), false},
	{write, "/jit/settings", p("admin", "jit.security"), false},
	{write, "/jit/catalog/**", p("jit.policy"), false},
	{write, "/jit/catalog", p("jit.policy"), false},
	{write, "/jit/blocklist/**", p("jit.security"), true},
	{write, "/jit/exceptions/**", p("jit.security"), false},
	{write, "/jit/exceptions", p("jit.security"), false},
	{write, "/jit/devices/{}/approve-key", p("jit.security"), false},
	{write, "/jit/devices/{}/revoke-key", p("jit.security"), false},
	{write, "/jit/devices/{}/reject-key", p("jit.security"), false},
	{write, "/jit/devices/{}/native-hold/clear", p("jit.security"), false},
	{write, "/jit/devices/{}/techmode", p("jit.technician"), false},
	{write, "/jit/techmode/**", p("jit.technician"), false},
	{write, "/jit/emergency", p("jit.security"), false},
	{write, "/jit/mobile/**", p("jit.technician"), false},
	{get, "/jit/**", p("jit.view"), false},

	// RMM.
	{write, "/rmm/devices/{}/isolate", p("devices.isolate"), false},
	{write, "/rmm/devices/{}/release", p("devices.isolate"), false},
	{write, "/rmm/devices/{}/actions", p("devices.run"), false},
	{write, "/rmm/devices/{}/software/replace", p("devices.run"), false},
	// Taking a failed install off the Software list goes with trying it again (devices.run) or managing the device.
	{write, "/rmm/devices/{}/software/failures/clear", p("devices.run", "devices.manage"), false},
	{write, "/rmm/devices/{}/run", p("devices.run"), false},
	{write, "/rmm/devices/{}/update-repairs", p("devices.run"), false},
	{write, "/rmm/devices/{}/remote", p("remote.control"), false},
	{write, "/rmm/devices/{}/guest-links", p("remote.guest"), false},
	{write, "/rmm/devices/{}/bitlocker", p("devices.encrypt"), false},
	{get, "/rmm/devices/{}/ghost", p("devices.view"), false},
	{write, "/rmm/devices/{}/custom-fields/{}/reveal", p("credentials.reveal"), false},
	// Local administrator passwords that configurations rotate: revealing one is revealing a secret; forgetting one is
	// for administrators, as for recovery keys. Asking for a rotation is managing the device (below).
	{write, "/rmm/devices/{}/admin-passwords/{}/reveal", p("credentials.reveal"), false},
	{"DELETE", "/rmm/devices/{}/admin-passwords/{}", p("admin"), false},
	{write, "/rmm/devices/{}/ghost", p("ghost.use"), false},
	// Taking a volume out of disk space monitoring, or putting it back: a device setting, like maintenance mode.
	{write, "/rmm/devices/{}/volume-exclusions", p("devices.manage"), false},
	// Bulk actions: any of the permissions a bulk action can need gets in; bulkDevices then checks the one its action
	// needs (the same as the single-device route for that action).
	{write, "/rmm/devices/bulk", p("devices.manage", "devices.run", "devices.isolate"), false},
	{any_, "/rmm/devices/{}/desktop-preview/**", p("desktop_preview.view"), false},
	{get, "/rmm/devices/**", p("devices.view"), false},
	{write, "/rmm/devices/**", p("devices.manage"), false},
	{write, "/rmm/recovery-keys/{}/reveal", p("recovery_keys.reveal"), false},
	{"DELETE", "/rmm/recovery-keys/**", p("admin"), false},
	// Stored local administrator passwords by their own id: also those whose device record was deleted.
	{write, "/rmm/admin-passwords/{}/reveal", p("credentials.reveal"), false},
	{"DELETE", "/rmm/admin-passwords/**", p("admin"), false},
	{get, "/rmm/jobs/**", p("devices.view"), false},
	{write, "/rmm/jobs/**", p("devices.run"), false},
	{write, "/rmm/alerts/{}/ticket", p("tickets.edit"), false},
	{write, "/rmm/alerts/**", p("devices.manage"), false},
	{write, "/rmm/patches/**", p("devices.manage"), false},
	{write, "/rmm/groups/**", p("devices.manage"), false},
	{write, "/rmm/enrollment-tokens/**", p("devices.manage"), false},
	{write, "/rmm/scripts/**", p("automation.edit"), false},
	// File library: Send now is running something on devices; downloading a version's content goes with managing the
	// library or running scripts (which could copy the file off a device anyway). Everything else that changes it needs
	// the library permission, which acts across clients.
	{get, "/rmm/library/{}/versions/{}/download", p("library.edit", "devices.run"), false},
	{write, "/rmm/library/{}/send", p("devices.run"), false},
	{write, "/rmm/library/**", p("library.edit"), true},
	{write, "/rmm/it-folder", p("admin"), false},
	{write, "/rmm/clients/{}/it-folder", p("admin"), false},
	{write, "/rmm/tasks/**", p("automation.edit"), false},
	// Configurations run as SYSTEM on every device they reach, like policies' scripts. Retry only asks devices to apply
	// what their policy already gives them, so device management may do it too, limited to the technician's clients
	// (the handler filters the devices).
	{write, "/rmm/configurations/{}/retry", p("automation.edit", "devices.manage"), false},
	// Acknowledging says that a failure on a device is known: device management, on the technician's own devices.
	{write, "/rmm/configurations/{}/acknowledge", p("automation.edit", "devices.manage"), false},
	{write, "/rmm/configurations/{}/unacknowledge", p("automation.edit", "devices.manage"), false},
	{write, "/rmm/configurations/**", p("automation.edit"), true},
	// The administrative templates that Group Policy settings are picked from are shared by all configurations.
	{write, "/rmm/policy-templates/**", p("admin"), false},
	{write, "/rmm/compliance/settings", p("admin"), false},
	// Refresh has devices apply the policy they already have, like Retry above (the handler filters the devices).
	{write, "/rmm/policies/{}/refresh", p("automation.edit", "devices.manage", "devices.run"), false},
	{write, "/rmm/policies/**", p("automation.edit"), false},
	// Device folders: moving devices is device management; the folder trees and their policy lists are automation.
	{get, "/rmm/device-folders/{}/install", p("devices.manage"), false}, // the Add device dialog
	{write, "/rmm/device-folders/{}/devices", p("devices.manage"), false},
	{write, "/rmm/device-folders/**", p("automation.edit"), false},
	{write, "/rmm/folder-template/**", p("admin"), false},
	{write, "/rmm/patch-rules/**", p("automation.edit"), false},
	{write, "/rmm/choco/catalog/**", p("admin"), false},
	{write, "/rmm/choco/business/**", p("admin"), false},
	{write, "/rmm/agent-releases/**", p("admin"), false},
	{write, "/rmm/agent-rollouts/**", p("admin"), false},
	{write, "/rmm/agent-updates/settings", p("admin"), false},
	{write, "/rmm/remote/settings", p("admin"), false},
	{any_, "/rmm/remote/support/**", p("remote.support"), false},
	{get, "/rmm/remote/**", p("devices.view"), false},
	{write, "/rmm/remote/guest-links/**", p("remote.guest"), false},
	{write, "/rmm/remote/**", p("remote.control"), false},
	{write, "/rmm/ghost/settings", p("admin"), false},
	{write, "/rmm/ghost/{}/revoke", p("admin"), false},
	{get, "/rmm/ghost/settings", nil, false},
	{any_, "/rmm/ghost/**", p("ghost.use"), false},
	{any_, "/rmm/notification-channels/**", p("admin"), false},
	{write, "/rmm/signing/**", p("admin"), false},
	{write, "/rmm/backup-settings", p("admin"), false},
	{write, "/rmm/backups/**", p("devices.manage"), false},
	{write, "/rmm/backup-unmatched/**", p("devices.manage"), false},
	{write, "/rmm/backup-rules/test", p("devices.view"), false},
	{write, "/rmm/backup-reports", p("devices.manage"), false},
	{get, "/rmm/**", p("devices.view"), false},
})

func p(perms ...string) []string { return perms }

type rawRule = struct {
	method, path string
	perms        []string
	allClients   bool
}

func compile(in []rawRule) []rule {
	out := make([]rule, 0, len(in))
	for _, r := range in {
		for _, perm := range r.perms {
			if !auth.KnownPermission(perm) {
				panic("access: unknown permission " + perm + " for " + r.path)
			}
		}
		out = append(out, rule{method: r.method, pattern: split(r.path), perms: r.perms, allClients: r.allClients})
	}
	return out
}

func split(path string) []string {
	path = strings.Trim(path, "/")
	if path == "" {
		return nil
	}
	return strings.Split(path, "/")
}

func (r rule) matches(method string, segs []string) bool {
	switch r.method {
	case get:
		if method != http.MethodGet && method != http.MethodHead {
			return false
		}
	case write:
		if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
			return false
		}
	case any_:
	default:
		if method != r.method {
			return false
		}
	}
	return matchSegments(r.pattern, segs)
}

func matchSegments(pattern, segs []string) bool {
	for i, p := range pattern {
		if p == "**" {
			return true
		}
		if i >= len(segs) {
			return false
		}
		if p != "{}" && p != segs[i] {
			return false
		}
	}
	return len(pattern) == len(segs)
}

// relPath returns the request path below /api/v1, split into segments the way the router splits it: on the
// escaped path, each segment then unescaped. Splitting the decoded path instead would read "9%2F..%2F8" as three
// segments where the router sees one, so the route and the record checked here could differ from the ones the
// handler gets.
func relPath(r *http.Request) []string {
	segs := split(strings.TrimPrefix(r.URL.EscapedPath(), "/api/v1"))
	for i, s := range segs {
		if u, err := url.PathUnescape(s); err == nil {
			segs[i] = u
		}
	}
	return segs
}

var warned sync.Map

// Middleware enforces the route table and client access. It runs after authentication, on signed-in routes.
func Middleware(db *pgxpool.Pool) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u := auth.From(r.Context())
			if u == nil {
				next.ServeHTTP(w, r) // auth.Require answers
				return
			}
			segs := relPath(r)
			if err := checkRoute(u, r.Method, segs); err != nil {
				httpx.Fail(w, r, err)
				return
			}
			if !u.AllClients {
				if err := checkClients(r, db, u, segs); err != nil {
					httpx.Fail(w, r, err)
					return
				}
			}
			next.ServeHTTP(w, r)
		})
	}
}

func checkRoute(u *auth.User, method string, segs []string) error {
	for _, rl := range rules {
		if !rl.matches(method, segs) {
			continue
		}
		if rl.allClients && !u.AllClients && !u.IsAdmin() {
			return httpx.Forbidden("this needs access to all clients")
		}
		if len(rl.perms) > 0 && !u.CanAny(rl.perms...) {
			return httpx.Forbidden("your role does not allow this")
		}
		// Revealing a secret also needs the right to see the record it belongs to: "Reveal secrets" alone must not
		// open tickets, contacts, credentials, licenses, or devices the role cannot view.
		if parent := revealParent(method, segs); parent != nil {
			return checkRoute(u, http.MethodGet, parent)
		}
		return nil
	}
	if method == http.MethodGet || method == http.MethodHead || method == http.MethodOptions {
		return nil
	}
	key := method + " /" + strings.Join(segs, "/")
	if _, seen := warned.LoadOrStore(key, true); !seen {
		slog.Warn("access: write route not in the route table; administrators only", "route", key)
	}
	if !u.IsAdmin() {
		return httpx.Forbidden("your role does not allow this")
	}
	return nil
}

// revealParent returns the record path of a reveal route (POST .../reveal, .../custom-fields/{key}/reveal, or a
// credential's one-time code), or nil for any other request.
func revealParent(method string, segs []string) []string {
	// A credential's one-time code is a GET, and a secret all the same.
	if (method == http.MethodGet || method == http.MethodHead) && len(segs) == 3 && segs[0] == "credentials" && segs[2] == "otp" {
		return segs[:2]
	}
	if method == http.MethodGet || method == http.MethodHead || len(segs) < 3 || segs[len(segs)-1] != "reveal" {
		return nil
	}
	parent := segs[:len(segs)-1]
	if len(parent) >= 3 && parent[len(parent)-2] == "custom-fields" {
		parent = parent[:len(parent)-2]
	}
	return parent
}

// ---------------------------------------------------------------- client access

// A record route names a record by id; lookup returns the record's client. nullOK says whether a record without
// a client (a global knowledge base article, a shared vendor) is open to technicians limited to some clients. Such a
// record belongs to every client, so they may read it but not change it: a write to it is refused unless nullWrite
// says the handler decides (a technician's own canned replies and internal time have no client either).
type recordRoute struct {
	pattern   []string // "{id}" marks the id segment
	lookup    string
	nullOK    bool
	nullWrite bool
}

// Record routes whose handler checks writes to a record without a client itself.
var nullWriteRoutes = map[string]bool{
	"/canned-replies/{id}/**": true, // personal replies, and shared ones for every client need every client (cannedEditable)
	"/time/{id}/**":           true, // internal time; time on a ticket follows the ticket's client (time.go)
}

var recordRoutes = compileRecords([]struct {
	path, lookup string
	nullOK       bool
}{
	{"/clients/{id}/**", `select $1::bigint`, false},
	{"/billing/clients/{id}/**", `select $1::bigint`, false},
	{"/client-exports/{id}/**", `select client_id from client_exports where id = $1::text::bigint`, false},
	{"/tickets/{id}/**", `select client_id from tickets where id = $1`, false},
	{"/contacts/{id}/**", `select client_id from contacts where id = $1`, false},
	{"/vendors/{id}/**", `select client_id from vendors where id = $1`, true},
	{"/folders/{id}/**", `select client_id from folders where id = $1`, true},
	{"/documents/{id}/**", `select client_id from documents where id = $1`, true},
	{"/files/{id}/**", `select client_id from files where id = $1`, true},
	{"/credentials/{id}/**", `select client_id from credentials where id = $1`, false},
	{"/domains/{id}/**", `select client_id from domains where id = $1`, false},
	{"/certificates/{id}/**", `select client_id from certificates where id = $1`, false},
	{"/software/{id}/**", `select client_id from software where id = $1`, false},
	{"/billing/invoices/{id}/**", `select client_id from invoices where id = $1`, false},
	{"/billing/payments/{id}/**", `select client_id from payments where id = $1`, false},
	{"/billing/materials/{id}/**", `select client_id from ticket_materials where id = $1`, false},
	{"/billing/purchases/{id}/**", `select client_id from purchases where id = $1`, false},
	{"/billing/recurring/{id}/**", `select client_id from recurring_invoices where id = $1`, false},
	{"/billing/quotes/{id}/**", `select client_id from quotes where id = $1`, false},
	{"/billing/agreements/{id}/**", `select client_id from agreements where id = $1`, false},
	{"/canned-replies/{id}/**", `select client_id from canned_replies where id = $1`, true},
	{"/projects/{id}/**", `select client_id from projects where id = $1`, false},
	{"/time/{id}/**", `select coalesce(t.client_id, e.client_id) from time_entries e left join tickets t on t.id = e.ticket_id where e.id = $1`, true},
	{"/rmm/devices/{id}/**", `select client_id from devices where id = $1`, false},
	{"/rmm/jobs/{id}/**", `select d.client_id from jobs j join devices d on d.id = j.device_id where j.id = $1`, false},
	{"/rmm/alerts/{id}/**", `select client_id from alerts where id = $1`, false},
	{"/rmm/backups/{id}/**", `select client_id from backup_monitors where id = $1`, false},
	{"/rmm/backup-unmatched/{id}/**", `select client_id from backup_unmatched where id = $1`, false},
	{"/rmm/recovery-keys/{id}/**", `select client_id from recovery_keys where id = $1`, false},
	// The live device's client first: a device moved to another client takes its passwords along.
	{"/rmm/admin-passwords/{id}/**", `select coalesce(d.client_id, p.client_id) from admin_passwords p left join devices d on d.id = p.device_id
		where p.id = $1`, false},
	// The id is compared as the type the handler parses it to, so every spelling the handler accepts ("ABCD..." for a
	// UUID, "007" for a number) finds the same record here. A text comparison would miss those spellings, and a
	// record that is not found is left to the handler, which would then serve it unchecked.
	{"/rmm/remote/sessions/{id}/**", `select case when s.device_id is null then s.client_id else d.client_id end from remote_sessions s left join devices d on d.id = s.device_id where s.id = $1::text::uuid`, false},
	{"/rmm/remote/support/{id}/**", `select client_id from remote_support_requests where id = $1::text::uuid`, false},
	{"/rmm/remote/guest-links/{id}/**", `select d.client_id from remote_guest_links l join devices d on d.id = l.device_id where l.id = $1::text::uuid`, false},
	{"/rmm/ghost/{id}/**", `select client_id from ghost_workspaces where id = $1::text::bigint`, false},
	{"/rmm/enrollment-tokens/{id}/**", `select client_id from enrollment_tokens where id = $1`, false},
	{"/rmm/device-folders/{id}/**", `select client_id from device_folders where id = $1`, false},
	// Admin access (JIT admin). Global rules, catalog items, profiles, and exceptions (no client) are for technicians
	// with every client, except reading global catalog items and blocklist profiles.
	{"/jit/requests/{id}/**", `select client_id from jit_requests where id = $1::text::bigint`, false},
	{"/jit/leases/{id}/**", `select client_id from jit_leases where id = $1::text::bigint`, false},
	{"/jit/rules/{id}/**", `select client_id from jit_rules where id = $1::text::bigint`, false},
	{"/jit/catalog/{id}/**", `select client_id from jit_catalog_items where id = $1::text::bigint`, true},
	{"/jit/blocklist/profiles/{id}/**", `select client_id from jit_blocklist_profiles where id = $1::text::bigint`, true},
	{"/jit/blocklist/entries/{id}/**", `select p.client_id from jit_blocklist_entries e join jit_blocklist_profiles p on p.id = e.profile_id where e.id = $1::text::bigint`, true},
	{"/jit/exceptions/{id}/**", `select client_id from jit_exceptions where id = $1::text::bigint`, false},
	{"/jit/devices/{id}/**", `select client_id from devices where id = $1::text::bigint`, false},
	{"/jit/techmode/{id}/**", `select client_id from jit_techmode_leases where id = $1::text::bigint`, false},
	{"/jit/qr/{id}/**", `select client_id from jit_qr_challenges where id = $1::text::uuid`, false},
})

func compileRecords(in []struct {
	path, lookup string
	nullOK       bool
}) []recordRoute {
	out := make([]recordRoute, 0, len(in))
	for _, r := range in {
		out = append(out, recordRoute{pattern: split(r.path), lookup: r.lookup, nullOK: r.nullOK, nullWrite: nullWriteRoutes[r.path]})
	}
	return out
}

// recordID returns the id segment when segs matches the pattern.
func (rr recordRoute) recordID(segs []string) (string, bool) {
	id := ""
	for i, p := range rr.pattern {
		if p == "**" {
			return id, id != ""
		}
		if i >= len(segs) {
			return "", false
		}
		switch p {
		case "{id}":
			id = segs[i]
		case "{}":
		default:
			if p != segs[i] {
				return "", false
			}
		}
	}
	return id, len(rr.pattern) == len(segs) && id != ""
}

// Global NetBox object routes list objects across tenants; only shared catalog models are open to limited technicians.
var netboxShared = map[string]bool{
	"dcim/manufacturers": true, "dcim/device-types": true, "dcim/module-types": true, "dcim/device-roles": true,
	"dcim/platforms": true, "dcim/rack-roles": true, "dcim/regions": true, "dcim/site-groups": true,
	"ipam/roles": true, "ipam/rirs": true, "circuits/providers": true,
	"circuits/circuit-types": true, "virtualization/cluster-types": true, "virtualization/cluster-groups": true,
	"tenancy/tenant-groups": true, "extras/tags": true, "wireless/wireless-lan-groups": true,
}

// NetBoxShared reports whether technicians limited to some clients may open a NetBox type ("dcim/manufacturers")
// on the global routes.
func NetBoxShared(endpoint string) bool { return netboxShared[endpoint] }

var errClient = httpx.Forbidden("you do not have access to this client")

func checkClients(r *http.Request, db *pgxpool.Pool, u *auth.User, segs []string) error {
	ctx := r.Context()
	// The record in the path.
	for _, rr := range recordRoutes {
		id, ok := rr.recordID(segs)
		if !ok {
			continue
		}
		var cid *int64
		err := db.QueryRow(ctx, rr.lookup, id).Scan(&cid)
		if errors.Is(err, pgx.ErrNoRows) {
			break // the handler answers 404
		}
		if err != nil {
			// A malformed id (not a number, out of range, not a UUID): the handler rejects it. Any other failure is a
			// database problem, and the request stops here rather than skipping the client check.
			var pg *pgconn.PgError
			if errors.As(err, &pg) && (pg.Code == "22P02" || pg.Code == "22003" || pg.Code == "22023") {
				break
			}
			return err
		}
		if cid == nil {
			if !rr.nullOK || !rr.nullWrite && isWrite(r.Method) {
				return errClient
			}
		} else if !u.ClientAllowed(*cid) {
			return errClient
		}
		break
	}
	// Global NetBox objects.
	if len(segs) >= 4 && segs[0] == "netbox" && segs[1] == "o" && !netboxShared[segs[2]+"/"+segs[3]] {
		return httpx.Forbidden("open infrastructure from the client's page; you have access to selected clients only")
	}
	// client_id in the query string.
	for _, v := range r.URL.Query()["client_id"] {
		id, err := strconv.ParseInt(v, 10, 64)
		if err == nil && !u.ClientAllowed(id) {
			return errClient
		}
	}
	// client_id in a JSON body. httpx.Decode reads JSON whatever the Content-Type says (it refuses only multipart), so
	// every body is inspected except on the routes that take a file: the multipart upload routes (those handlers
	// check their own form fields) and the routes whose body is a file's raw bytes (rawBody). The decision is made by
	// route, never by the request's Content-Type, which the caller chooses.
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Body != nil && !rawBody(r.Method, segs) &&
		!multipartUpload(r.Method, segs) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20))
		if err != nil {
			return httpx.BadRequest("could not read request body")
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		if err := checkBodyClients(u, body); err != nil {
			return err
		}
	}
	return nil
}

func isWrite(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// rawBody reports a route whose body is a file's bytes, which the handler streams and never reads as JSON: a Ghost
// Shell upload (up to 256 MiB, more than is read here; the workspace in its path is checked above like any record),
// and a chunk of a file library upload.
func rawBody(method string, segs []string) bool {
	return method == http.MethodPut && len(segs) == 6 && segs[0] == "rmm" && segs[1] == "ghost" && segs[3] == "files" &&
		segs[4] == "uploads" ||
		// A file library upload's chunk (up to 8 MiB). The route needs an all-clients permission anyway.
		method == http.MethodPut && len(segs) == 4 && segs[0] == "rmm" && segs[1] == "library" && segs[2] == "uploads"
}

// multipartUpload reports a route whose handler reads a multipart form, not JSON: file uploads, credential import,
// the logo, agent builds, and code-signing certificates. Every other route's body is checked whatever its
// Content-Type.
func multipartUpload(method string, segs []string) bool {
	if method != http.MethodPost {
		return false
	}
	switch strings.Join(segs, "/") {
	case "files", "credentials/import", "branding/logo", "rmm/agent-releases", "rmm/signing/upload":
		return true
	}
	return false
}

// checkBodyClients refuses a JSON body whose top-level client_id, into_client_id, or client_ids names a client the
// technician may not use. Keys are matched as encoding/json matches them when it fills a struct (jsonFold), and
// ids sent as strings count too.
func checkBodyClients(u *auth.User, body []byte) error {
	var top map[string]any
	if json.Unmarshal(body, &top) != nil {
		return nil
	}
	refused := func(v any) bool {
		switch x := v.(type) {
		case float64:
			return !u.ClientAllowed(int64(x))
		case string:
			id, err := strconv.ParseInt(strings.TrimSpace(x), 10, 64)
			return err == nil && !u.ClientAllowed(id)
		}
		return false
	}
	for key, v := range top {
		switch jsonFold(key) {
		case "CLIENT_ID", "INTO_CLIENT_ID":
			if refused(v) {
				return errClient
			}
		case "CLIENT_IDS":
			if ids, ok := v.([]any); ok {
				for _, id := range ids {
					if refused(id) {
						return errClient
					}
				}
			}
		}
	}
	return nil
}

// jsonFold folds a JSON object key the way encoding/json does when it matches keys to struct fields without
// regard to case: ASCII letters to upper case, every other letter to the smallest rune of its Unicode fold set.
// strings.ToLower is not enough: encoding/json fills a client_ids field from "client_idſ" (the long s folds
// to S) and a key with the Kelvin sign from k, which ToLower leaves as they are.
func jsonFold(key string) string {
	return strings.Map(func(r rune) rune {
		if r < utf8.RuneSelf {
			if 'a' <= r && r <= 'z' {
				r -= 'a' - 'A'
			}
			return r
		}
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				return next
			}
			r = next
		}
	}, key)
}

// ---------------------------------------------------------------- list filters

// Filter returns a SQL condition limiting col (an expression holding a client id) to the clients the technician
// may see, adding the argument through arg. It returns "true" for technicians with every client. Rows whose
// client is null are excluded unless nullOK.
func Filter(r *http.Request, col string, arg func(any) string, nullOK bool) string {
	u := auth.From(r.Context())
	if u == nil || u.AllClients {
		return "true"
	}
	cond := col + " = any(" + arg(u.ClientIDs) + "::bigint[])"
	if nullOK {
		return "(" + col + " is null or " + cond + ")"
	}
	return cond
}

// FilterArgs is Filter for queries built with a plain argument slice: it appends to *args and returns the
// condition with the right $n placeholder.
func FilterArgs(r *http.Request, col string, args *[]any, nullOK bool) string {
	return Filter(r, col, func(v any) string {
		*args = append(*args, v)
		return "$" + strconv.Itoa(len(*args))
	}, nullOK)
}

// Limited reports whether the technician works with selected clients only.
func Limited(r *http.Request) bool {
	u := auth.From(r.Context())
	return u != nil && !u.AllClients
}

// Allowed returns an error when the technician may not work with the client. A null client is allowed only
// when nullOK.
func Allowed(r *http.Request, clientID *int64, nullOK bool) error {
	u := auth.From(r.Context())
	if u == nil || u.AllClients {
		return nil
	}
	if clientID == nil || *clientID == 0 {
		if nullOK {
			return nil
		}
		return errClient
	}
	if !u.ClientAllowed(*clientID) {
		return errClient
	}
	return nil
}

// Clients returns nil for technicians with every client and their client ids otherwise, for queries written as
// "($n::bigint[] is null or x.client_id = any($n))".
func Clients(r *http.Request) []int64 {
	u := auth.From(r.Context())
	if u == nil || u.AllClients {
		return nil
	}
	if u.ClientIDs == nil {
		return []int64{}
	}
	return u.ClientIDs
}

// Match returns the permissions the route table asks for a method and an /api/v1-relative path, and whether any
// rule matched (tests use it to prove every write route is listed).
func Match(method, path string) (perms []string, ok bool) {
	segs := split(path)
	for _, rl := range rules {
		if rl.matches(method, segs) {
			return rl.perms, true
		}
	}
	return nil, false
}
