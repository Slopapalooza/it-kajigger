package jit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// catalogItem is one task or approved application as a bundle carries it (section 6).
type catalogItem struct {
	ItemID       string         `json:"item_id"`
	Kind         string         `json:"kind"`
	Title        string         `json:"title"`
	Adapter      string         `json:"adapter,omitempty"`
	Allowed      map[string]any `json:"allowed"`
	Auto         bool           `json:"auto"`
	TechmodeOnly bool           `json:"techmode_only"`
	ClientID     *int64         `json:"-"` // part of the content hash, not of the bundle
}

// Task adapters (D9) and the parameters each takes from policy, never from free text. The shapes are the broker's
// (contract section 6 "Catalog allowed shapes"; agent/crates/jit-broker/src/adapters/mod.rs is the reference).
var adapters = map[string]func(allowed map[string]any) error{
	"service.restart": func(al map[string]any) error {
		names, err := nameList(al, "services", "service.restart needs allowed.services", checkServiceName)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return httpx.BadRequest("service.restart needs allowed.services: 1 to 64 service names")
		}
		return onlyKeys(al, "services")
	},
	"print.clear_queue": func(al map[string]any) error {
		names, err := nameList(al, "printers", "print.clear_queue needs allowed.printers", checkPrinterName)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return httpx.BadRequest("print.clear_queue needs allowed.printers: 1 to 64 local printer names")
		}
		return onlyKeys(al, "printers")
	},
	"print.restart_spooler": func(al map[string]any) error { return onlyKeys(al) },
	"network.flush_dns":     func(al map[string]any) error { return onlyKeys(al) },
	"diagnostics.collect":   func(al map[string]any) error { return onlyKeys(al) },
	"network.renew_dhcp": func(al map[string]any) error {
		if _, ok := al["adapters"]; ok {
			names, err := nameList(al, "adapters", "allowed.adapters", checkAdapterName)
			if err != nil {
				return err
			}
			if len(names) == 0 {
				return httpx.BadRequest("allowed.adapters must list 1 to 64 adapter names, or be left out")
			}
		}
		return onlyKeys(al, "adapters")
	},
	"network.set_dns": func(al map[string]any) error {
		names, err := nameList(al, "adapters", "network.set_dns needs allowed.adapters", checkAdapterName)
		if err != nil {
			return err
		}
		if len(names) == 0 {
			return httpx.BadRequest("network.set_dns needs allowed.adapters: 1 to 64 adapter names (\"*\" for all)")
		}
		sets, ok := al["server_sets"].([]any)
		if !ok || len(sets) == 0 || len(sets) > 16 {
			return httpx.BadRequest("network.set_dns needs allowed.server_sets: 1 to 16 sets of DNS servers")
		}
		seen := map[string]bool{}
		for _, x := range sets {
			set, ok := x.(map[string]any)
			if !ok {
				return httpx.BadRequest("each server set is {name, servers}")
			}
			for k := range set {
				if k != "name" && k != "servers" {
					return httpx.BadRequest("a server set has only name and servers")
				}
			}
			name, _ := set["name"].(string)
			// Unique ignoring case, as the broker compares them.
			if !cleanName(name) || len(name) > 64 || seen[strings.ToLower(name)] {
				return httpx.BadRequest("each server set needs a unique name of 1 to 64 characters")
			}
			seen[strings.ToLower(name)] = true
			servers, ok := set["servers"].([]any)
			if !ok || len(servers) > 4 {
				return httpx.BadRequest("servers must be a list of at most 4 IP addresses (empty: obtain automatically)")
			}
			seenIP := map[netip.Addr]bool{}
			for _, v := range servers {
				ip, _ := v.(string)
				a, err := netip.ParseAddr(ip)
				if err != nil || a.Zone() != "" || a.String() != ip {
					return httpx.BadRequest("servers must hold plain IPv4 or IPv6 addresses")
				}
				// As the broker checks them: no unspecified, broadcast, or multicast address, and no repeats.
				if a.IsUnspecified() || a.IsMulticast() || a == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
					return httpx.BadRequest("servers cannot hold an unspecified, broadcast, or multicast address")
				}
				if seenIP[a] {
					return httpx.BadRequest("a server set lists the same address twice")
				}
				seenIP[a] = true
			}
		}
		return onlyKeys(al, "adapters", "server_sets")
	},
	"software.install": func(al map[string]any) error {
		sum, _ := al["sha256"].(string)
		if !isSHA256(sum) {
			return httpx.BadRequest("software.install needs allowed.sha256: the package's SHA-256 digest (lowercase hex)")
		}
		kind, _ := al["type"].(string)
		if kind != "msi" && kind != "exe" {
			return httpx.BadRequest("software.install needs allowed.type: msi or exe")
		}
		path, _ := al["path"].(string)
		if err := checkPackagePath(path, kind); err != nil {
			return err
		}
		props, err := stringList(al, "properties", 32)
		if err != nil {
			return err
		}
		switches, err := stringList(al, "switches", 32)
		if err != nil {
			return err
		}
		if kind == "exe" && len(props) > 0 || kind == "msi" && len(switches) > 0 {
			return httpx.BadRequest("software.install: properties are for msi packages, switches for exe installers")
		}
		// The broker's checks (adapters/mod.rs msi_property and check_switch, manifest.rs msi_arguments), so an item the
		// device would leave out of its catalog is refused here (C11).
		seen := map[string]bool{}
		for _, p := range props {
			name, err := msiProperty(p)
			if err != nil {
				return err
			}
			if seen[name] {
				return httpx.BadRequest("software.install: the installer property " + name + " is listed twice")
			}
			seen[name] = true
		}
		for _, sw := range switches {
			if !installerSwitchOK(sw) {
				return httpx.BadRequest("each allowed.switches entry is one installer switch without spaces, quotes, control characters, or % ^ & | < >")
			}
		}
		if v, ok := al["timeout_s"]; ok {
			n, isNum := v.(float64)
			if !isNum || n != float64(int(n)) || n < 60 || n > 7200 {
				return httpx.BadRequest("allowed.timeout_s must be a whole number of seconds from 60 to 7200")
			}
		}
		return onlyKeys(al, "path", "sha256", "type", "properties", "switches", "timeout_s")
	},
}

// protectedServices are services a task may never restart (the broker's PROTECTED_SERVICES).
var protectedServices = []string{"ITKJJitBroker", "ITKJJitSupervisor", "ITKJEndpointAgent", "EventLog", "WinDefend", "WdNisSvc",
	"Sense", "MpsSvc", "BFE", "wscsvc", "SecurityHealthService", "SamSs", "LSM", "RpcSs", "RpcEptMapper", "DcomLaunch"}

var serviceRe = regexp.MustCompile(`^[A-Za-z0-9_.\-]{1,256}$`)

func checkServiceName(s string) error {
	if !serviceRe.MatchString(s) || strings.Trim(s, ".") == "" {
		return httpx.BadRequest("a service name is not valid")
	}
	for _, p := range protectedServices {
		if strings.EqualFold(p, s) {
			return httpx.BadRequest("the service " + s + " cannot be restarted by a task")
		}
	}
	return nil
}

func cleanName(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsFunc(s, unicode.IsControl)
}

func checkPrinterName(s string) error {
	if !cleanName(s) || strings.ContainsAny(s, `\/,"*?<>|`) {
		return httpx.BadRequest("a printer name is not valid")
	}
	return nil
}

func checkAdapterName(s string) error {
	if s == "*" {
		return nil // all adapters
	}
	if !cleanName(s) || strings.HasPrefix(s, "/") || strings.HasPrefix(s, "-") || strings.ContainsAny(s, `\/,"*?<>|%^&;`) {
		return httpx.BadRequest("a network adapter name is not valid")
	}
	return nil
}

// checkPackagePath: an absolute drive-letter path with the extension of kind, as the broker checks it.
func checkPackagePath(path, kind string) error {
	bad := httpx.BadRequest("software.install needs allowed.path: a plain local path such as C:\\Packages\\tool." + kind)
	if path == "" || len(path) > 1024 || strings.TrimSpace(path) != path || strings.ContainsAny(path, `/"*?<>|`) || strings.ContainsFunc(path, unicode.IsControl) {
		return bad
	}
	if len(path) < 4 || !(path[0] >= 'A' && path[0] <= 'Z' || path[0] >= 'a' && path[0] <= 'z') || path[1] != ':' || path[2] != '\\' {
		return bad
	}
	rest := path[3:]
	if strings.Contains(rest, ":") {
		return bad
	}
	for _, part := range strings.Split(rest, `\`) {
		if part == "" || part == "." || part == ".." || strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ") {
			return bad
		}
	}
	if !strings.HasSuffix(strings.ToLower(path), "."+kind) {
		return httpx.BadRequest("allowed.path must end in ." + kind)
	}
	return nil
}

// nameList reads a list of 0 to 64 distinct names, each checked by check.
func nameList(al map[string]any, key, what string, check func(string) error) ([]string, error) {
	raw, ok := al[key]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > 64 {
		return nil, httpx.BadRequest(what + ": a list of at most 64 names")
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			return nil, httpx.BadRequest(what + ": names must be text")
		}
		if err := check(s); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

// msiDeniedProperties are the Windows Installer properties a package may never set (the broker's
// MSI_DENIED_PROPERTIES): they load other code or packages, change what is removed or repaired, or write logs.
var msiDeniedProperties = []string{"TRANSFORMS", "PATCH", "MSIPATCHREMOVE", "REMOVE", "REINSTALL", "REINSTALLMODE",
	"MSINEWINSTANCE", "MSIINSTANCEGUID", "MSILOGGINGMODE", "ADDSOURCE", "ADVERTISE", "COMPANYNAME_OVERRIDE"}

// msiTokens splits text as the broker's split_tokens does: on white space outside double quotes, the quotes kept in
// the token.
func msiTokens(s string) []string {
	var out []string
	var cur strings.Builder
	quoted := false
	for _, c := range s {
		switch {
		case c == '"':
			quoted = !quoted
			cur.WriteRune(c)
		case unicode.IsSpace(c) && !quoted:
			if cur.Len() > 0 {
				out = append(out, cur.String())
				cur.Reset()
			}
		default:
			cur.WriteRune(c)
		}
	}
	if cur.Len() > 0 {
		out = append(out, cur.String())
	}
	return out
}

// msiProperty checks one allowed.properties entry as the broker does and returns its name (C11): exactly one
// NAME=value public property (upper case [A-Z0-9_.], starting with a letter, at most 64 characters, not denied), and a
// value that may be quoted whole but holds no other quote, does not start with two backslashes (a network path), has no
// control character, and does not end in a backslash while it holds white space.
func msiProperty(p string) (string, error) {
	bad := func(why string) (string, error) {
		return "", httpx.BadRequest("software.install: " + why)
	}
	if !utf8.ValidString(p) || utf8.RuneCountInString(p) > 1024 || strings.ContainsFunc(p, unicode.IsControl) {
		return bad("an installer property is not valid")
	}
	toks := msiTokens(p)
	if len(toks) != 1 {
		return bad("each installer property must be one NAME=value entry (quote a value that has spaces)")
	}
	tok := toks[0]
	eq := strings.IndexByte(tok, '=')
	if eq < 0 {
		return bad("installer switches are fixed by the task; list only NAME=value properties")
	}
	name, value := tok[:eq], tok[eq+1:]
	nameOK := name != "" && len(name) <= 64 && name[0] >= 'A' && name[0] <= 'Z'
	for i := 0; nameOK && i < len(name); i++ {
		c := name[i]
		nameOK = c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '.'
	}
	if !nameOK {
		return bad("installer properties must be public properties (upper case names)")
	}
	if slices.Contains(msiDeniedProperties, name) {
		return bad("the installer property " + name + " is not allowed")
	}
	inner := value
	if len(value) >= 2 && value[0] == '"' && value[len(value)-1] == '"' {
		inner = value[1 : len(value)-1]
	}
	if strings.Contains(inner, `"`) || strings.HasPrefix(inner, `\\`) ||
		(strings.ContainsFunc(inner, unicode.IsSpace) && strings.HasSuffix(inner, `\`)) {
		return bad("the value of " + name + " is not allowed")
	}
	return name, nil
}

// installerSwitchOK checks one allowed.switches entry as the broker's check_switch does (C11): not empty, at most 256
// characters, no white space, control or direction character, and none of " % ^ & | < >.
func installerSwitchOK(s string) bool {
	if s == "" || !utf8.ValidString(s) || utf8.RuneCountInString(s) > 256 {
		return false
	}
	return !strings.ContainsFunc(s, func(c rune) bool {
		return unicode.IsSpace(c) || unicode.IsControl(c) || bidiControl(c) || strings.ContainsRune(`"%^&|<>`, c)
	})
}

// bidiControl reports the direction marks and overrides the broker's clean_text removes.
func bidiControl(c rune) bool {
	return c >= 0x202A && c <= 0x202E || c >= 0x2066 && c <= 0x2069 || c == 0x200E || c == 0x200F || c == 0x061C
}

func stringList(al map[string]any, key string, maxLen int) ([]string, error) {
	raw, ok := al[key]
	if !ok {
		return nil, nil
	}
	list, ok := raw.([]any)
	if !ok || len(list) > maxLen {
		return nil, httpx.BadRequest(fmt.Sprintf("allowed.%s must be a list of at most %d entries", key, maxLen))
	}
	out := make([]string, 0, len(list))
	for _, v := range list {
		s, ok := v.(string)
		if !ok {
			return nil, httpx.BadRequest("allowed." + key + " entries must be text")
		}
		out = append(out, s)
	}
	return out, nil
}

// itemCategory groups catalog items (contract section 6): fixed by kind and adapter, never typed by hand.
func itemCategory(kind, adapter string) string {
	if kind == "app" {
		return "applications"
	}
	switch adapter {
	case "software.install":
		return "software"
	case "network.set_dns":
		return "settings"
	case "diagnostics.collect":
		return "diagnostics"
	}
	return "tasks"
}

// categorySQL is itemCategory in SQL, for an alias i of jit_catalog_items.
const categorySQL = `case when i.kind = 'app' then 'applications' when i.adapter = 'software.install' then 'software'
	when i.adapter = 'network.set_dns' then 'settings' when i.adapter = 'diagnostics.collect' then 'diagnostics' else 'tasks' end`

// contentHash identifies what an item does and where: its kind, adapter, allowed values, client, and whether it is for
// Technician Mode only. A rule that names the item is bound to this at approval.
func (c *catalogItem) contentHash() string {
	return itemContentHash(c.Kind, c.Adapter, c.Allowed, c.ClientID, c.TechmodeOnly)
}

// itemHashVersion prefixes content hashes. Hashes without it are version 1 (kind, adapter, and allowed only), which
// startup rebinds once where they still describe the item (see upgradeBindings).
const itemHashVersion = "v2:"

// itemContentHash is "v2:" and the hex SHA-256 of the item's canonical JSON.
func itemContentHash(kind, adapter string, allowed map[string]any, clientID *int64, techmodeOnly bool) string {
	if allowed == nil {
		allowed = map[string]any{}
	}
	b, _ := json.Marshal(struct {
		Kind         string         `json:"kind"`
		Adapter      string         `json:"adapter"`
		Allowed      map[string]any `json:"allowed"`
		ClientID     *int64         `json:"client_id"`
		TechmodeOnly bool           `json:"techmode_only"`
	}{kind, adapter, allowed, clientID, techmodeOnly})
	sum := sha256.Sum256(b)
	return itemHashVersion + hex.EncodeToString(sum[:])
}

// itemContentHashV1 is the version 1 hash, kept only to recognize bindings recorded before version 2.
func itemContentHashV1(kind, adapter string, allowed map[string]any) string {
	if allowed == nil {
		allowed = map[string]any{}
	}
	b, _ := json.Marshal(struct {
		Kind    string         `json:"kind"`
		Adapter string         `json:"adapter"`
		Allowed map[string]any `json:"allowed"`
	}{kind, adapter, allowed})
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// itemHashes returns the current content hash of each named item ("c-<id>") that exists, whatever its client.
func (m *module) itemHashes(ctx context.Context, ids []string) (map[string]string, error) {
	items, err := m.itemsByID(ctx, ids)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for id, it := range items {
		out[id] = it.contentHash()
	}
	return out, nil
}

// storedItem is a catalog item as stored, for content hashes and change checks.
type storedItem struct {
	catalogItem
	Enabled   bool
	Revision  int
	UpdatedAt time.Time
}

// itemsByID loads the named items ("c-<id>") that exist, whatever their client or state.
func (m *module) itemsByID(ctx context.Context, ids []string) (map[string]storedItem, error) {
	out := map[string]storedItem{}
	if len(ids) == 0 {
		return out, nil
	}
	rows, err := m.a.DB.Query(ctx, `select 'c-' || id, kind, title, coalesce(adapter, ''), allowed, techmode_only, client_id, enabled, revision,
			updated_at from jit_catalog_items where ('c-' || id) = any($1)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var it storedItem
		var raw []byte
		if err := rows.Scan(&it.ItemID, &it.Kind, &it.Title, &it.Adapter, &raw, &it.TechmodeOnly, &it.ClientID, &it.Enabled, &it.Revision, &it.UpdatedAt); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &it.Allowed)
		out[it.ItemID] = it
	}
	return out, rows.Err()
}

// bindingApplies reports whether a rule is bound to its items' content: only rules that grant automatically
// (auto_approve, user_confirm). Restrictive rules (deny, security_review, support_approval) match by item ID whatever
// the item holds, so editing an item never weakens them.
func bindingApplies(r Rule) bool {
	return r.Action == "auto_approve" || r.Action == "user_confirm"
}

// ruleInForce reports whether a published rule takes part in decisions: a granting rule only while it is bound to its
// items' content as approved.
func ruleInForce(r Rule, catalog []catalogItem) bool {
	return !bindingApplies(r) || itemsBound(r, catalog)
}

// itemsBound reports whether every item the rule names that is in this catalog still has the content the rule was
// approved with. A rule naming items without recorded hashes is not bound to anything and is not in force.
func itemsBound(r Rule, catalog []catalogItem) bool {
	if len(r.Match.ItemIDs) == 0 {
		return true
	}
	if r.ItemHashes == nil {
		return false
	}
	for i := range catalog {
		if slices.Contains(r.Match.ItemIDs, catalog[i].ItemID) && r.ItemHashes[catalog[i].ItemID] != catalog[i].contentHash() {
			return false
		}
	}
	return true
}

// digestless reports whether an item is an application without a pinned digest: it may run only with a technician's
// confirmation, never through an automatic rule or a convenience Technician Mode lease.
func (c *catalogItem) digestless() bool {
	if c.Kind != "app" {
		return false
	}
	s, _ := c.Allowed["sha256"].(string)
	return s == ""
}

// validateParams checks a task's params against its catalog item, as the broker does: one choice from the item's
// list for service.restart, print.clear_queue, and network.renew_dhcp (no adapter or "*" means all adapters, allowed
// only when the item allows all); no params for the other adapters.
func validateParams(item *catalogItem, params map[string]any) error {
	only := func(keys ...string) error {
		for k := range params {
			if !slices.Contains(keys, k) {
				return httpx.BadRequest("params." + clip(k, 40) + " is not a parameter of this task")
			}
		}
		return nil
	}
	pick := func(key, listKey string) error {
		if err := only(key); err != nil {
			return err
		}
		v, _ := params[key].(string)
		list, _ := item.Allowed[listKey].([]any)
		if listedName(list, v) {
			return nil
		}
		return httpx.BadRequest("params." + key + " must be one of the item's " + listKey)
	}
	// An adapter: a listed one, or with "*" listed any valid adapter name (the device refuses one it does not have).
	adapterOK := func(v string) bool {
		list, _ := item.Allowed["adapters"].([]any)
		return listedName(list, v) || (slices.Contains(list, any("*")) && v != "*" && checkAdapterName(v) == nil)
	}
	if item.Kind == "app" {
		return only()
	}
	switch item.Adapter {
	case "service.restart":
		return pick("service", "services")
	case "print.clear_queue":
		return pick("printer", "printers")
	case "network.set_dns":
		if err := only("adapter", "server_set"); err != nil {
			return err
		}
		adapter, _ := params["adapter"].(string)
		if !adapterOK(adapter) {
			return httpx.BadRequest("params.adapter must be one network adapter the item allows")
		}
		name, _ := params["server_set"].(string)
		sets, _ := item.Allowed["server_sets"].([]any)
		var names []any
		for _, x := range sets {
			if m, _ := x.(map[string]any); m != nil {
				names = append(names, m["name"])
			}
		}
		if !listedName(names, name) {
			return httpx.BadRequest("params.server_set must name one of the item's server sets")
		}
		return nil
	case "network.renew_dhcp":
		list, listed := item.Allowed["adapters"].([]any)
		allOK := !listed || slices.ContainsFunc(list, func(x any) bool { return x == "*" })
		v, has := params["adapter"]
		if !has || v == "*" {
			if err := only("adapter"); err != nil {
				return err
			}
			if !allOK {
				return httpx.BadRequest("choose one of the item's network adapters")
			}
			return nil
		}
		if err := only("adapter"); err != nil {
			return err
		}
		if s, _ := v.(string); !adapterOK(s) {
			return httpx.BadRequest("params.adapter must be one of the item's network adapters")
		}
		return nil
	}
	return only()
}

// listedName reports whether v is one of the names in list, compared ignoring case as the broker does. "*" and the
// empty name never match.
func listedName(list []any, v string) bool {
	if v == "" || v == "*" {
		return false
	}
	for _, x := range list {
		if s, _ := x.(string); strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

func onlyKeys(al map[string]any, keys ...string) error {
	for k := range al {
		if !slices.Contains(keys, k) {
			return httpx.BadRequest(fmt.Sprintf("allowed.%s is not a parameter of this adapter", k))
		}
	}
	return nil
}

// catalogFor returns the enabled items for a device's client.
func (m *module) catalogFor(ctx context.Context, d *deviceCtx) ([]catalogItem, error) {
	return catalogForQ(ctx, m.a.DB, d)
}

func catalogForQ(ctx context.Context, q configQuerier, d *deviceCtx) ([]catalogItem, error) {
	rows, err := q.Query(ctx, `select id, kind, title, coalesce(adapter, ''), allowed, auto, techmode_only, client_id from jit_catalog_items
		where enabled and (client_id is null or client_id = $1) order by id`, d.ClientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []catalogItem{}
	for rows.Next() {
		var id int64
		var c catalogItem
		var raw []byte
		if err := rows.Scan(&id, &c.Kind, &c.Title, &c.Adapter, &raw, &c.Auto, &c.TechmodeOnly, &c.ClientID); err != nil {
			return nil, err
		}
		if json.Unmarshal(raw, &c.Allowed) != nil || c.Allowed == nil {
			c.Allowed = map[string]any{}
		}
		c.ItemID = fmt.Sprintf("c-%d", id)
		// Catalog items approve nothing by themselves (coordinator decision D-a): running one without a technician needs a
		// published rule naming it, which went through review. The stored flag has no effect and bundles say false.
		c.Auto = false
		out = append(out, c)
	}
	return out, rows.Err()
}

// catalogInput is what technicians send to create or change an item.
type catalogInput struct {
	ClientID     *int64         `json:"client_id"`
	Kind         string         `json:"kind"`
	Title        string         `json:"title"`
	Adapter      *string        `json:"adapter"`
	Allowed      map[string]any `json:"allowed"`
	Auto         bool           `json:"auto"` // ignored: always stored false (D-a)
	TechmodeOnly bool           `json:"techmode_only"`
	Enabled      *bool          `json:"enabled"`
}

func (in *catalogInput) validate() error {
	in.Title = clip(in.Title, 200)
	if in.Title == "" {
		return httpx.BadRequest("title is required")
	}
	if in.Allowed == nil {
		in.Allowed = map[string]any{}
	}
	switch in.Kind {
	case "task":
		if in.Adapter == nil {
			return httpx.BadRequest("a task needs an adapter")
		}
		check, ok := adapters[*in.Adapter]
		if !ok {
			names := make([]string, 0, len(adapters))
			for k := range adapters {
				names = append(names, k)
			}
			slices.Sort(names)
			return httpx.BadRequest("adapter must be one of " + strings.Join(names, ", "))
		}
		return check(in.Allowed)
	case "app":
		in.Adapter = nil
		// sha256 is optional: without it the item runs only with a technician's confirmation (contract section 6).
		if sum, has := in.Allowed["sha256"]; has {
			if s, _ := sum.(string); !isSHA256(s) {
				return httpx.BadRequest("allowed.sha256 must be the program's SHA-256 digest (lowercase hex), or be left out")
			}
		}
		if args, ok := in.Allowed["arguments"].(string); !ok || len(args) > 8192 {
			return httpx.BadRequest("an application needs allowed.arguments: the exact argument string (empty for none)")
		}
		path, _ := in.Allowed["path"].(string)
		if checkPackagePath(path, "exe") != nil && checkPackagePath(path, "msi") != nil {
			return httpx.BadRequest("an application needs allowed.path: the program's local path, such as C:\\Program Files\\Tool\\tool.exe")
		}
		if dn, ok := in.Allowed["display_name"]; ok {
			if s, isStr := dn.(string); !isStr || len(s) > 200 {
				return httpx.BadRequest("allowed.display_name must be text of at most 200 characters")
			}
		}
		return onlyKeys(in.Allowed, "sha256", "arguments", "display_name", "path")
	}
	return httpx.BadRequest("kind must be task or app")
}

// itemChanged runs when a catalog item's content changed, or it was disabled or deleted. Technician Mode leases resolve
// their items on the device at launch, so every Technician Mode lease that lists the item ends (its unredeemed launch
// grants are revoked and the device is told to end the lease). Published restrictive rules naming the item stay in
// force (they match by item ID), but the change is reported so someone checks they still say what was meant.
func (m *module) itemChanged(r *http.Request, itemID string, clientID *int64, why string) {
	ctx := r.Context()
	reason := "a listed catalog item changed"
	rows, err := m.a.DB.Query(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = $2
		where state <> 'ended' and $1 = any(items) returning id, lease_uid, device_id, client_id, request_id`, itemID, reason)
	if err != nil {
		slog.Warn("jit end Technician Mode leases for a changed item", "item", itemID, "err", err)
	} else {
		type tm struct {
			id, device, client int64
			uid                string
			request            *int64
		}
		var ended []tm
		for rows.Next() {
			var t tm
			if rows.Scan(&t.id, &t.uid, &t.device, &t.client, &t.request) == nil {
				ended = append(ended, t)
			}
		}
		rows.Close()
		for _, t := range ended {
			// Launch grants issued under the lease and not yet redeemed.
			var grants []string
			if gr, err := m.a.DB.Query(ctx, `update jit_grants g set state = 'invalidated' from jit_decisions d
				where d.id = g.decision_id and d.techmode_id = $1 and g.state = 'issued' returning g.id::text`, t.id); err == nil {
				grants, _ = pgx.CollectRows(gr, pgx.RowTo[string])
			}
			uids := []string{t.uid}
			if lr, err := m.a.DB.Query(ctx, `update jit_leases set revoke_requested_at = now(), revoke_reason = $2, revoke_urgent = true, updated_at = now()
				where techmode_id = $1 and state in ('starting', 'active', 'closing') returning lease_uid`, t.id, reason); err == nil {
				more, _ := pgx.CollectRows(lr, pgx.RowTo[string])
				for _, u := range more {
					if !slices.Contains(uids, u) {
						uids = append(uids, u)
					}
				}
			}
			for _, g := range grants {
				m.send(t.device, "revoke", map[string]any{"scope": "grant", "id": g, "reason": reason, "urgent": true})
			}
			m.closeEndedTechmode(ctx, t.device)
			delivered := false
			for _, u := range uids {
				delivered = m.send(t.device, "revoke", map[string]any{"scope": "lease", "id": u, "reason": reason, "urgent": true}) || delivered
			}
			m.a.Audit(r, "jit.techmode_revoke", "jit_techmode_lease", t.id, t.client,
				fmt.Sprintf("Ended Technician Mode lease %s: catalog item %s %s", t.uid, itemID, why))
			m.event(ctx, t.device, t.client, deref(t.request), "techmode.revoked", techActor(auth.From(ctx)), map[string]any{"lease_id": t.uid,
				"item_id": itemID, "why": why, "reason": reason, "grants_revoked": grants, "delivered": delivered})
		}
	}
	// Restrictive rules naming the item.
	rr, err := m.a.DB.Query(ctx, `select r.id, r.name, r.client_id, v.revision, v.action from jit_rules r
		join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		where r.state <> 'archived' and v.action not in ('auto_approve', 'user_confirm') and v.body->'match'->'item_ids' ? $1`, itemID)
	if err != nil {
		slog.Warn("jit restrictive rules for a changed item", "item", itemID, "err", err)
		return
	}
	type rule struct {
		id, revision int64
		name, action string
		client       *int64
	}
	var rules []rule
	for rr.Next() {
		var x rule
		if rr.Scan(&x.id, &x.name, &x.client, &x.revision, &x.action) == nil {
			rules = append(rules, x)
		}
	}
	rr.Close()
	for _, x := range rules {
		m.event(ctx, 0, deref(x.client), 0, "rule.items_changed", techActor(auth.From(ctx)), map[string]any{"rule_id": x.id,
			"revision": x.revision, "action": x.action, "item_id": itemID, "why": why})
		m.notify(Notice{Severity: "moderate", Title: "A catalog item named by an admin access rule changed",
			Message: fmt.Sprintf("Catalog item %s %s. The %s rule %q still applies to it: check that it still says what was meant.",
				itemID, why, strings.ReplaceAll(x.action, "_", " "), x.name),
			ClientID: deref(x.client), Link: fmt.Sprintf("/jit/rules/%d", x.id)})
	}
}

// Items that restrictive rules name. Restrictive rules match by item ID, so an item they name must not be taken
// away, emptied, or copied under another ID by someone who could not change the rule itself: those changes need the
// publish permission (jit.publish), like publishing or archiving a rule.

// restrictiveActions are the rule actions that hold access back.
var restrictiveActions = []string{"deny", "security_review", "support_approval"}

// itemGuard is a published restrictive rule naming a catalog item.
type itemGuard struct {
	RuleID     int64
	RuleName   string
	Action     string
	RuleClient *int64
	ItemID     string
}

func (g itemGuard) describe() string {
	return fmt.Sprintf("the %s rule %q", strings.ReplaceAll(g.Action, "_", " "), g.RuleName)
}

type rowQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// rulesNaming returns the published, unarchived rules with one of the actions that name the item.
func rulesNaming(ctx context.Context, q rowQuerier, itemID string, actions []string) ([]itemGuard, error) {
	rows, err := q.Query(ctx, `select r.id, r.name, v.action, r.client_id from jit_rules r
		join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		where r.state <> 'archived' and v.action = any($2) and v.body->'match'->'item_ids' ? $1 order by r.id`, itemID, actions)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []itemGuard
	for rows.Next() {
		g := itemGuard{ItemID: itemID}
		if err := rows.Scan(&g.RuleID, &g.RuleName, &g.Action, &g.RuleClient); err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

// sameContent reports whether two items would be requested for the same thing: the same kind, adapter, and allowed
// content, or for applications the same pinned digest or the same path.
func sameContent(a, b catalogItem) bool {
	if a.Kind != b.Kind {
		return false
	}
	if itemContentHashV1(a.Kind, a.Adapter, a.Allowed) == itemContentHashV1(b.Kind, b.Adapter, b.Allowed) {
		return true
	}
	if a.Kind == "app" {
		str := func(m map[string]any, k string) string { s, _ := m[k].(string); return strings.TrimSpace(s) }
		if s := str(a.Allowed, "sha256"); s != "" && strings.EqualFold(s, str(b.Allowed, "sha256")) {
			return true
		}
		if p := str(a.Allowed, "path"); p != "" && strings.EqualFold(p, str(b.Allowed, "path")) {
			return true
		}
	}
	return false
}

// sameContentGuards returns the published deny and security_review rules that name another item with the same
// content as c, where the rule's scope and c's client overlap. selfID is the item being saved (0 for a new one).
func sameContentGuards(ctx context.Context, q rowQuerier, selfID int64, c catalogItem) ([]itemGuard, error) {
	rows, err := q.Query(ctx, `select r.id, r.name, v.action, r.client_id, i.id, i.kind, coalesce(i.adapter, ''), i.allowed
		from jit_rules r join jit_rule_revisions v on v.rule_id = r.id and v.revision = r.published_revision
		join jit_catalog_items i on v.body->'match'->'item_ids' ? ('c-' || i.id)
		where r.state <> 'archived' and v.action in ('deny', 'security_review') and i.id <> $1 and i.kind = $2
			and (r.client_id is null or $3::bigint is null or r.client_id = $3) order by r.id, i.id`, selfID, c.Kind, c.ClientID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []itemGuard
	for rows.Next() {
		var g itemGuard
		var id int64
		var other catalogItem
		var raw []byte
		if err := rows.Scan(&g.RuleID, &g.RuleName, &g.Action, &g.RuleClient, &id, &other.Kind, &other.Adapter, &raw); err != nil {
			return nil, err
		}
		_ = json.Unmarshal(raw, &other.Allowed)
		if sameContent(c, other) {
			g.ItemID = fmt.Sprintf("c-%d", id)
			out = append(out, g)
		}
	}
	return out, rows.Err()
}

// reportGuards records rule.items_changed for each rule a catalog change touched (and warns when the change was made).
func (m *module) reportGuards(r *http.Request, guards []itemGuard, itemID, why string, made bool) {
	ctx := r.Context()
	for _, g := range guards {
		m.event(ctx, 0, deref(g.RuleClient), 0, "rule.items_changed", techActor(auth.From(ctx)), map[string]any{"rule_id": g.RuleID,
			"action": g.Action, "item_id": g.ItemID, "changed_item_id": itemID, "why": why, "made": made})
		if made {
			m.notify(Notice{Severity: "moderate", Title: "A catalog item named by an admin access rule changed",
				Message:  fmt.Sprintf("Catalog item %s %s, which %s names. Check that the rule still says what was meant.", itemID, why, g.describe()),
				ClientID: deref(g.RuleClient), Link: fmt.Sprintf("/jit/rules/%d", g.RuleID)})
		}
	}
}
