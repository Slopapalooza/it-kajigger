package rmm

// Configurations on devices (docs/agent-protocol.md section 16): the policy section "configurations" with conflicts
// resolved, the secrets agents ask for, configurations_retry, what agents report, their events, and the alert.

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/devices"
)

// PolicyConfiguration is an entry of a policy's configurations list (merged by id, like files).
type PolicyConfiguration struct {
	ID              string `json:"id"`
	ConfigurationID int64  `json:"configuration_id"`
	Disabled        bool   `json:"disabled,omitempty"`
}

// cfgSource says what brought a configuration to a device: a policy, or the device's own overrides.
type cfgSource struct {
	Kind       string `json:"kind"` // policy | device
	PolicyID   int64  `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
}

// cfgOverride is a conflict key a part of a stronger configuration took.
type cfgOverride struct {
	Key             string `json:"key"`
	ConfigurationID int64  `json:"configuration_id"`
	PartID          int64  `json:"part_id"`
	Name            string `json:"name"` // the stronger configuration's name
}

// resolvedPart is one part of a configuration as it applies to one device.
type resolvedPart struct {
	ID            int64
	Type          string
	Scope         string
	Label         string
	SecretVersion int
	Settings      map[string]any
	Keys          []string      // every conflict key it claims, in their given case
	Skip          []string      // the keys a part of a stronger configuration took
	OverriddenBy  []cfgOverride // who took them
	Unsupported   bool          // the device's agent cannot apply it (too old, or does not know the type)
	Overridden    bool          // every key was taken: it is not sent
	Problem       string        // why the server cannot send it to this device (a wallpaper image not available to its client)
	ServerSide    bool          // this server applies it (bitlocker): never in the agent's section
}

// Sent reports whether the part is in the agent's section.
func (rp resolvedPart) Sent() bool { return !rp.ServerSide && rp.Active() }

// Active reports whether the part takes effect on the device, sent to its agent or applied by this server.
func (rp resolvedPart) Active() bool { return !rp.Unsupported && !rp.Overridden && rp.Problem == "" }

// resolvedConfig is a configuration (a bundle of parts) as it applies to one device.
type resolvedConfig struct {
	ID       int64
	Name     string
	Revision int    // the revision this device gets
	Mode     string // apply | report (16.38)
	Pilot    bool   // a pilot runs and this device is in it
	Everyone bool   // a pilot runs and this device is not in it: its parts come from configuration_everyone_parts
	Sources  []cfgSource
	Parts    []resolvedPart
}

// Sent reports whether any part of the configuration is in the agent's section.
func (rc resolvedConfig) Sent() bool {
	for _, p := range rc.Parts {
		if p.Sent() {
			return true
		}
	}
	return false
}

// cfgClass maps a policy device class to a configuration's device_class ("" = configurations never apply).
func cfgClass(class string) string {
	switch class {
	case "windows_workstation":
		return "workstation"
	case "windows_server":
		return "server"
	}
	return ""
}

// decodeSettings reads stored settings, keeping numbers exact.
func decodeSettings(raw []byte) map[string]any {
	var out map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if dec.Decode(&out) != nil || out == nil {
		return map[string]any{}
	}
	return out
}

// cutRunes shortens s to at most n characters.
func cutRunes(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// configSupport says whether a device's agent takes the configurations section, and which types it applies: the
// connected agent's capabilities, or, while it is offline, its last reported version.
func (m *module) configSupport(deviceID int64, agentVersion string) (bool, func(typ string) bool) {
	if c := m.hub.get(deviceID); c != nil {
		return c.caps["configurations"], func(typ string) bool { return c.caps["config."+typ] }
	}
	ok := agentVersion != "" && cmpVersion(agentVersion, configMinAgent) >= 0
	return ok, func(typ string) bool { return ok && cmpVersion(agentVersion, minAgentFor(typ)) >= 0 }
}

// applyConfigurations resolves the configurations the device's policies (and overrides) list, strongest first, with
// conflicts settled, into ep.Configs, and adds the agent's "configurations" section when its agent takes it. A device
// whose agent does not is sent nothing new, so its policy version stays as it was.
func (m *module) applyConfigurations(ctx context.Context, ep *effectivePolicy, deviceID, clientID int64, class, agentVersion string) error {
	supported, typeOK := m.configSupport(deviceID, agentVersion)
	ep.ConfigsSupported = supported
	var err error
	ep.Configs, err = m.resolveConfigs(ctx, ep, clientID, class, typeOK, supported,
		func(p cfgPilot) (bool, error) { return m.inConfigPilot(ctx, deviceID, p) })
	if err != nil || !supported {
		return err
	}
	items := []any{}
	for i := range ep.Configs {
		rc := &ep.Configs[i]
		for j := range rc.Parts {
			rp := &rc.Parts[j]
			if !rp.Sent() {
				continue
			}
			item := cfgItem(rc, rp)
			if rp.Type == "device_name" {
				if ok, err := m.nameDeviceType(ctx, deviceID, item); err != nil {
					return err
				} else if !ok {
					continue
				}
			}
			items = append(items, item)
		}
	}
	ep.AgentCfg["configurations"] = map[string]any{"items": items}
	ep.AgentVer = agentConfigVersion(ep.AgentCfg)
	return nil
}

// nameDeviceType puts the device's type into a device_name item's pattern (16.20). It reports false while the type is not known
// yet: the agent names a device once per revision, so the part waits for the first inventory. The heartbeat after it sends it.
func (m *module) nameDeviceType(ctx context.Context, deviceID int64, item map[string]any) (bool, error) {
	settings, _ := item["settings"].(map[string]any)
	pattern, _ := settings["pattern"].(string)
	if !patternUsesType(pattern) {
		return true, nil
	}
	var deviceType *string
	if err := m.a.DB.QueryRow(ctx, `select `+devices.KnownTypeSQL+` from devices d where d.id = $1`, deviceID).Scan(&deviceType); err != nil {
		return false, err
	}
	if deviceType == nil {
		return false, nil
	}
	settings = maps.Clone(settings)
	settings["pattern"] = fillDeviceType(pattern, *deviceType)
	item["settings"] = settings
	return true, nil
}

// cfgItem is a part as the agent's section carries it (16.1).
func cfgItem(rc *resolvedConfig, rp *resolvedPart) map[string]any {
	skip := rp.Skip
	if skip == nil {
		skip = []string{}
	}
	item := map[string]any{"id": rp.ID, "configuration_id": rc.ID, "revision": rc.Revision, "type": sentType(rp.Type),
		"name": cutRunes(rc.Name+": "+rp.Label, 200), "scope": rp.Scope, "settings": agentSettings(rp), "skip": skip}
	if rc.Mode == "report" {
		item["mode"] = "report"
	}
	// Types with secrets carry secret_version (16.1), except enterprise Wi-Fi networks, which have none (16.26).
	if t := cfgTypes[rp.Type]; t != nil && len(t.Secrets) > 0 && !(rp.Type == "wifi" && wifiEnterprise(rp.Settings)) {
		item["secret_version"] = rp.SecretVersion
	}
	return item
}

// agentSettings is a part's settings as the agent gets them: without the fields only the server reads (an enterprise
// network's roots_on_devices).
func agentSettings(rp *resolvedPart) map[string]any {
	if t := cfgTypes[rp.Type]; t != nil && t.agentSettings != nil {
		return t.agentSettings(rp.Settings)
	}
	eap, _ := rp.Settings["eap"].(map[string]any)
	if rp.Type != "wifi" || eap == nil || eap["roots_on_devices"] == nil {
		return rp.Settings
	}
	s := maps.Clone(rp.Settings)
	e := maps.Clone(eap)
	delete(e, "roots_on_devices")
	s["eap"] = e
	return s
}

// cfgSectionMax is the most a device's configurations section may take: the agent drops frames over 4 MiB, and the
// rest of the policy needs room.
const cfgSectionMax = 3 << 20

// cfgTooLarge is the Problem of a part that does not fit into the device's section.
const cfgTooLarge = "the device's configurations are too large to send"

// capConfigSize keeps the section under cfgSectionMax: parts are counted strongest first, and the first part that does
// not fit, and every weaker part after it, gets a Problem and is not sent. Weaker parts only skip keys of stronger
// ones, so what is sent stays consistent.
func capConfigSize(configs []resolvedConfig) {
	total, full := 0, false
	for i := range configs {
		rc := &configs[i]
		for j := range rc.Parts {
			rp := &rc.Parts[j]
			if !rp.Sent() {
				continue
			}
			if !full {
				b, _ := json.Marshal(cfgItem(rc, rp))
				if total+len(b)+1 <= cfgSectionMax {
					total += len(b) + 1
					continue
				}
				full = true
			}
			rp.Problem = cfgTooLarge
		}
	}
}

// cfgCandidate is a configuration a policy layer lists, with where it stands.
type cfgCandidate struct {
	id    int64
	layer int // the layer that supplied the item (0 = strongest)
	pos   int // its place in the merged list
}

// orderedConfigIDs lists the configurations the merged policy applies, strongest first: by the layer that supplied
// each item (device overrides, then the device's own folder up to the global one, then policy order on a folder),
// then within that layer's policy by its own items before those it inherits from its parent chain, each in list order.
// Sources lists every layer that names each.
func orderedConfigIDs(ep *effectivePolicy) ([]int64, map[int64][]cfgSource) {
	var cands []cfgCandidate
	for pos, it := range ep.Cfg.Configurations {
		if it.Disabled || it.ConfigurationID <= 0 || it.ID == "" {
			continue
		}
		// An item without a known source counts as the weakest (after every layer), never as the device's own.
		layer := len(ep.Layers)
		if l, ok := ep.Sources["configurations["+it.ID+"]"]; ok {
			layer = l
		} else if ep.Sources == nil {
			layer = 0 // a single policy on its own (no layers): its list order decides
		}
		// Within the layer: its policy chain's order when known, else the merged list's (after every known one).
		rank := len(ep.Cfg.Configurations) + pos
		if o, ok := ep.cfgItemOrder[layer][it.ID]; ok {
			rank = o
		}
		cands = append(cands, cfgCandidate{id: it.ConfigurationID, layer: layer, pos: rank})
	}
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].layer != cands[j].layer {
			return cands[i].layer < cands[j].layer
		}
		return cands[i].pos < cands[j].pos
	})
	var ids []int64
	sources := map[int64][]cfgSource{}
	for _, c := range cands {
		if !slices.Contains(ids, c.id) {
			ids = append(ids, c.id)
		}
		src := cfgSource{Kind: "policy", PolicyID: ep.PolicyID, PolicyName: ep.PolicyName}
		if c.layer < len(ep.Layers) && ep.Layers != nil {
			l := ep.Layers[c.layer]
			if l.Kind == "overrides" {
				src = cfgSource{Kind: "device"}
			} else {
				src = cfgSource{Kind: "policy", PolicyID: l.PolicyID, PolicyName: l.PolicyName}
			}
		}
		if !slices.Contains(sources[c.id], src) {
			sources[c.id] = append(sources[c.id], src)
		}
	}
	return ids, sources
}

// resolveConfigs loads the configurations the policy lists that apply to the device (its client is in their scope and
// its class matches), with their parts, and settles conflicts: for each conflict key the strongest part that the agent
// can apply wins (configurations strongest first, parts in bundle order); the others skip it, and a part that loses
// every key is overridden. inPilot says whether the device is in a pilot: while one runs, the other devices keep the
// parts they had when it started, or do not get the configuration yet. A list that could not be read completely is an
// error: the device would undo the configurations missing from it.
func (m *module) resolveConfigs(ctx context.Context, ep *effectivePolicy, clientID int64, class string, typeOK func(string) bool, supported bool,
	inPilot func(cfgPilot) (bool, error)) ([]resolvedConfig, error) {
	ids, sources := orderedConfigIDs(ep)
	devClass := cfgClass(class)
	if len(ids) == 0 || devClass == "" {
		return nil, nil
	}
	rows, err := m.a.DB.Query(ctx, `select c.id, c.name, c.revision, c.mode, c.rollout_stage = 'pilot', c.pilot_percent,
			c.everyone_revision, coalesce(c.everyone_mode, c.mode)
		from configurations c
		where c.id = any($1) and (c.device_class = 'all' or c.device_class = $3) and (c.all_clients or exists(select 1 from configuration_clients cc
			where cc.configuration_id = c.id and cc.client_id = $2))`, ids, clientID, devClass)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type pilotRow struct {
		pilot        cfgPilot
		everyone     *int
		everyoneMode string
	}
	loaded := map[int64]resolvedConfig{}
	pilots := map[int64]pilotRow{}
	for rows.Next() {
		var rc resolvedConfig
		var running bool
		var p pilotRow
		if err := rows.Scan(&rc.ID, &rc.Name, &rc.Revision, &rc.Mode, &running, &p.pilot.Percent, &p.everyone, &p.everyoneMode); err != nil {
			return nil, err
		}
		if running {
			p.pilot.ID = rc.ID
			pilots[rc.ID] = p
		}
		loaded[rc.ID] = rc
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	// Asked after the rows are closed: it may take a query of its own.
	current, everyone := []int64{}, []int64{}
	for id, rc := range loaded {
		if p, ok := pilots[id]; ok {
			in, err := inPilot(p.pilot)
			if err != nil {
				return nil, err
			}
			if in {
				rc.Pilot = true
			} else if p.everyone == nil {
				delete(loaded, id)
				continue
			} else {
				rc.Everyone, rc.Revision, rc.Mode = true, *p.everyone, p.everyoneMode
			}
			loaded[id] = rc
		}
		if rc.Everyone {
			everyone = append(everyone, id)
		} else {
			current = append(current, id)
		}
	}
	prows, err := m.a.DB.Query(ctx, `select configuration_id, id, type, secret_version, settings, position from configuration_parts where configuration_id = any($1)
		union all select configuration_id, part_id, type, secret_version, settings, position from configuration_everyone_parts where configuration_id = any($2)
		order by 1, 6, 2`, current, everyone)
	if err != nil {
		return nil, err
	}
	defer prows.Close()
	for prows.Next() {
		var cid int64
		var rp resolvedPart
		var raw []byte
		var position int
		if err := prows.Scan(&cid, &rp.ID, &rp.Type, &rp.SecretVersion, &raw, &position); err != nil {
			return nil, err
		}
		rc := loaded[cid]
		if t := cfgTypes[rp.Type]; t != nil {
			rp.Settings = decodeSettings(raw)
			rp.Scope = partScope(rp.Type, rp.Settings)
			rp.Label = partLabel(rp.Type, rp.Settings)
			rp.Keys = partKeys(rp.ID, rp.Type, rp.Settings)
			rp.ServerSide = t.serverSide
			rc.Parts = append(rc.Parts, rp)
		}
		loaded[cid] = rc
	}
	prows.Close()
	if err := prows.Err(); err != nil {
		return nil, err
	}
	if err := m.fillWallpaperFiles(ctx, loaded, clientID); err != nil {
		return nil, err
	}
	if err := m.fillClientCode(ctx, loaded, clientID); err != nil {
		return nil, err
	}
	out := settleConflicts(ids, loaded, sources, typeOK, supported)
	capConfigSize(out)
	return out, nil
}

// fillWallpaperFiles fills in the library files wallpaper parts name, in the shape of a library entry (16.11, 15.2), from
// each file's current version: a new version changes the policy without a new revision. A part whose file is not
// available to the client (or no longer an image of at most 50 MiB) gets a Problem and is not sent.
func (m *module) fillWallpaperFiles(ctx context.Context, loaded map[int64]resolvedConfig, clientID int64) error {
	var ids []int64
	for _, rc := range loaded {
		for _, rp := range rc.Parts {
			if rp.Type == "wallpaper" {
				for _, f := range wallpaperFiles(rp.Settings) {
					ids = append(ids, f.FileID)
				}
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	entries, err := m.libraryEntries(ctx, clientID, ids)
	if err != nil {
		return err
	}
	for cid, rc := range loaded {
		for i := range rc.Parts {
			rp := &rc.Parts[i]
			if rp.Type != "wallpaper" {
				continue
			}
			for _, f := range wallpaperFiles(rp.Settings) {
				e, ok := entries[f.FileID]
				if !ok {
					rp.Problem = "the image is not available to this client"
					break
				}
				if p := wallpaperFileProblem(e.Name, e.Size); p != "" {
					rp.Problem = p
					break
				}
				if field, _ := rp.Settings[f.Field].(map[string]any); field != nil {
					field["file"] = map[string]any{"file_id": e.FileID, "version_id": e.VersionID, "name": e.Name, "sha256": e.SHA256, "size": e.Size}
				}
			}
		}
		loaded[cid] = rc
	}
	return nil
}

// fillClientCode adds client_code to device_name parts (16.20): the device's client's abbreviation, uppercase, letters,
// digits, and "-" only. A client without one gets none, and the agent reports a pattern with {client} failed.
func (m *module) fillClientCode(ctx context.Context, loaded map[int64]resolvedConfig, clientID int64) error {
	var code string
	looked := false
	for cid, rc := range loaded {
		for i := range rc.Parts {
			rp := &rc.Parts[i]
			if rp.Type != "device_name" {
				continue
			}
			if !looked {
				var abbr *string
				if err := m.a.DB.QueryRow(ctx, `select abbreviation from clients where id = $1`, clientID).Scan(&abbr); err != nil && !errors.Is(err, pgx.ErrNoRows) {
					return err
				}
				if abbr != nil {
					code = clientCode(*abbr)
				}
				looked = true
			}
			if code != "" {
				rp.Settings["client_code"] = code
			}
		}
		loaded[cid] = rc
	}
	return nil
}

// settleConflicts orders the loaded configurations as ids does and gives each conflict key (compared case-insensitively)
// to the first part that claims it and that the agent can apply. A report-only part leaves the keys it would set to the
// weaker parts that apply them, and skips those a stronger part applies.
func settleConflicts(ids []int64, loaded map[int64]resolvedConfig, sources map[int64][]cfgSource, typeOK func(string) bool, supported bool) []resolvedConfig {
	type owner struct {
		id, part int64
		name     string
	}
	claimed := map[string]owner{}
	var out []resolvedConfig
	for _, id := range ids {
		rc, ok := loaded[id]
		if !ok {
			continue
		}
		rc.Sources = sources[id]
		parts := make([]resolvedPart, len(rc.Parts))
		for i, rp := range rc.Parts {
			rp.Unsupported = !rp.ServerSide && (!supported || !partSupported(typeOK, rp.Type, rp.Settings) || rc.Mode == "report" && !typeOK("report"))
			if !rp.Unsupported && rp.Problem == "" {
				for _, k := range rp.Keys {
					lk := strings.ToLower(k)
					if o, taken := claimed[lk]; taken {
						rp.Skip = append(rp.Skip, k)
						rp.OverriddenBy = append(rp.OverriddenBy, cfgOverride{Key: k, ConfigurationID: o.id, PartID: o.part, Name: o.name})
						continue
					}
					if rc.Mode != "report" {
						claimed[lk] = owner{id: rc.ID, part: rp.ID, name: rc.Name}
					}
				}
				sort.Strings(rp.Skip)
				rp.Overridden = len(rp.Keys) > 0 && len(rp.Skip) == len(rp.Keys)
			}
			parts[i] = rp
		}
		rc.Parts = parts
		out = append(out, rc)
	}
	return out
}

// configFor finds a configuration in a device's resolved list.
func (ep *effectivePolicy) configFor(id int64) *resolvedConfig {
	for i := range ep.Configs {
		if ep.Configs[i].ID == id {
			return &ep.Configs[i]
		}
	}
	return nil
}

// configFileIDs lists the library files the parts sent to the device name (wallpaper images, 16.11).
func (ep *effectivePolicy) configFileIDs() map[int64]bool {
	out := map[int64]bool{}
	for _, rc := range ep.Configs {
		for _, rp := range rc.Parts {
			if rp.Type == "wallpaper" && rp.Sent() {
				for _, f := range wallpaperFiles(rp.Settings) {
					out[f.FileID] = true
				}
			}
		}
	}
	return out
}

// partFor finds a part, and its configuration, in a device's resolved list.
func (ep *effectivePolicy) partFor(partID int64) (*resolvedConfig, *resolvedPart) {
	for i := range ep.Configs {
		for j := range ep.Configs[i].Parts {
			if ep.Configs[i].Parts[j].ID == partID {
				return &ep.Configs[i], &ep.Configs[i].Parts[j]
			}
		}
	}
	return nil, nil
}

// ---------------------------------------------------------------- secrets (16.33)

// cfgSecretLimit is how many secret requests a device may make per configuration in an hour; cfgSecretDeviceLimit
// how many it may make in all.
const (
	cfgSecretLimit       = 10
	cfgSecretDeviceLimit = 30
)

// cfgSecretRequests counts recent requests per device (key {device, 0}) and per device and configuration. Keys
// without a request in the last hour are swept every ten minutes, so the map stays as small as the recent traffic.
var cfgSecretRequests = struct {
	mu    sync.Mutex
	m     map[[2]int64][]time.Time
	swept time.Time
}{m: map[[2]int64][]time.Time{}}

// takeSecretSlot counts a request against key and reports whether it is within limit. Call with the lock held.
func takeSecretSlot(key [2]int64, limit int, now time.Time) bool {
	recent := cfgSecretRequests.m[key][:0]
	for _, t := range cfgSecretRequests.m[key] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= limit {
		cfgSecretRequests.m[key] = recent
		return false
	}
	cfgSecretRequests.m[key] = append(recent, now)
	return true
}

// allowDeviceSecretRequest counts a request against the device's overall limit (and sweeps stale keys).
func allowDeviceSecretRequest(deviceID int64, now time.Time) bool {
	cfgSecretRequests.mu.Lock()
	defer cfgSecretRequests.mu.Unlock()
	if now.Sub(cfgSecretRequests.swept) > 10*time.Minute {
		for k, list := range cfgSecretRequests.m {
			if len(list) == 0 || now.Sub(list[len(list)-1]) >= time.Hour {
				delete(cfgSecretRequests.m, k)
			}
		}
		cfgSecretRequests.swept = now
	}
	return takeSecretSlot([2]int64{deviceID, 0}, cfgSecretDeviceLimit, now)
}

// allowSecretRequest counts a request for one configuration and reports whether it is within the limit.
func allowSecretRequest(deviceID, configID int64, now time.Time) bool {
	cfgSecretRequests.mu.Lock()
	defer cfgSecretRequests.mu.Unlock()
	return takeSecretSlot([2]int64{deviceID, configID}, cfgSecretLimit, now)
}

// cfgCredentialsRefused is the answer to a request for a domain join password a domain refused (16.33).
const cfgCredentialsRefused = "the join account's sign-in was refused on another device; enter the password again"

// openConfigSecrets opens a configuration's stored secrets (nil when none are stored).
func (m *module) openConfigSecrets(enc []byte) (map[string]string, error) {
	if len(enc) == 0 {
		return nil, nil
	}
	plain, err := m.a.Vault.Open(enc)
	if err != nil {
		return nil, err
	}
	var out map[string]string
	if err := json.Unmarshal([]byte(plain), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// sealConfigSecrets seals secrets for storage (nil when there are none).
func (m *module) sealConfigSecrets(s map[string]string) ([]byte, error) {
	if len(s) == 0 {
		return nil, nil
	}
	b, _ := json.Marshal(s)
	return m.a.Vault.Seal(string(b))
}

// onConfigSecretRequest answers an agent's config_secret_request (16.33): only for a part in the device's section right
// now, at its current secret version, within the limits per device and per part, and not for a domain join password a
// domain refused (credentials_refused). A device_name part on a domain-joined device asks with its bundle's domain_join
// part (16.20), which is in the device's section too, so the same rules answer it. Values go only into the answer frame;
// the device's activity records that they were sent.
func (m *module) onConfigSecretRequest(ctx context.Context, c *agentConn, raw []byte) error {
	var req struct {
		ID            string `json:"id"`
		ItemID        int64  `json:"item_id"`
		SecretVersion int    `json:"secret_version"`
	}
	if json.Unmarshal(raw, &req) != nil || !c.approved || !c.caps["configurations"] || req.ItemID <= 0 {
		return nil
	}
	reply := func(fields map[string]any) {
		fields["type"] = "config_secret"
		fields["id"] = truncate(req.ID, 64)
		fields["item_id"] = req.ItemID
		c.push(fields)
	}
	now := time.Now()
	if !allowDeviceSecretRequest(c.deviceID, now) {
		reply(map[string]any{"error": "too many requests"})
		return nil
	}
	// A cheap check first: a part the cached policy does not send is refused without a resolution, and without a
	// counter of its own.
	if ep, err := m.cachedPolicy(ctx, c.deviceID); err != nil {
		return err
	} else if _, rp := ep.partFor(req.ItemID); rp == nil || !rp.Sent() {
		reply(map[string]any{"error": "not assigned to this device"})
		return nil
	}
	if !allowSecretRequest(c.deviceID, req.ItemID, now) {
		reply(map[string]any{"error": "too many requests"})
		return nil
	}
	// Then the policy as it is now, which a change of the last minute may not have reached the cache yet.
	ep, err := m.resolvePolicy(ctx, c.deviceID)
	if err != nil {
		return err
	}
	rc, rp := ep.partFor(req.ItemID)
	if rp == nil || !rp.Sent() {
		reply(map[string]any{"error": "not assigned to this device"})
		return nil
	}
	t := cfgTypes[rp.Type]
	needed := partSecretsNeeded(rp.Type, rp.Settings)
	if t == nil || len(needed) == 0 {
		reply(map[string]any{"error": "this part has no secrets"})
		return nil
	}
	var enc []byte
	var version int
	var refused *int
	// A device outside a running pilot has the parts, and the secrets, from before it.
	from := `configuration_parts where id = $1 and configuration_id = $2`
	if rc.Everyone {
		from = `configuration_everyone_parts where part_id = $1 and configuration_id = $2`
	}
	if err := m.a.DB.QueryRow(ctx, `select secrets_enc, secret_version, refused_secret_version from `+from,
		req.ItemID, rc.ID).Scan(&enc, &version, &refused); err != nil {
		reply(map[string]any{"error": "not assigned to this device"})
		return nil
	}
	if version != req.SecretVersion {
		reply(map[string]any{"error": fmt.Sprintf("secret version %d is not current", req.SecretVersion)})
		return nil
	}
	// The domain refused the join account's sign-in on some device: no device gets this password again until it changes,
	// so a wrong password reaches the domain controller once for the whole fleet (16.19).
	if refused != nil && *refused == version {
		reply(map[string]any{"error": cfgCredentialsRefused})
		return nil
	}
	secrets, err := m.openConfigSecrets(enc)
	if err != nil {
		slog.Error("open configuration secrets", "part", req.ItemID, "err", err)
		reply(map[string]any{"error": "the server could not read the stored secret"})
		return nil
	}
	values := map[string]any{}
	for _, f := range needed {
		if v, ok := secrets[f]; ok {
			values[f] = v
		}
	}
	if len(values) == 0 {
		reply(map[string]any{"error": "no secret is stored"})
		return nil
	}
	reply(map[string]any{"secret_version": version, "values": values})
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "configuration.secret_sent", Severity: "info",
		Message: fmt.Sprintf("Received the %s of %s: %s (version %d)", strings.Join(needed, " and "), rc.Name, rp.Label, version),
		Data:    map[string]any{"configuration_id": rc.ID, "item_id": rp.ID, "secret_version": version}})
	return nil
}

// ---------------------------------------------------------------- reports (16.34)

var (
	cfgItemStates = map[string]bool{"applied": true, "failed": true, "differs": true, "waiting_sign_in": true, "waiting_secret": true,
		"waiting_download": true, "waiting_network": true, "waiting_restart": true, "not_applicable": true, "removing": true}
	cfgKeyStates = map[string]bool{"applied": true, "failed": true, "differs": true, "waiting_sign_in": true, "waiting_secret": true,
		"waiting_download": true, "waiting_network": true, "waiting_restart": true, "not_applicable": true, "removing": true, "contested": true}
	sidPattern = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,15}$`)
)

// cfgLine cleans agent text: control characters become spaces, and it is cut to n characters.
func cfgLine(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return cutRunes(strings.TrimSpace(s), n)
}

type cfgReportItem struct {
	ID               int64             `json:"id"`
	Revision         int               `json:"revision"`
	Type             string            `json:"type"`
	State            string            `json:"state"`
	Mode             string            `json:"mode"`
	Detail           string            `json:"detail"`
	Warnings         []string          `json:"warnings"`
	Keys             []json.RawMessage `json:"keys"`
	Users            []json.RawMessage `json:"users"`
	AppliedAt        *string           `json:"applied_at"`
	CheckedAt        *string           `json:"checked_at"`
	DriftCorrections int               `json:"drift_corrections"`
	LastDriftAt      *string           `json:"last_drift_at"`
	Rotation         json.RawMessage   `json:"rotation"`
	// Set by cleanReportItem: the bounded rotation (admin_password, 16.34), and whether a key carries
	// reason credentials_refused (16.19).
	rotation                 map[string]any
	rotatedAt, checkedAt     *time.Time // as the device's clock has them, for requestMissingPasswords, which compares them
	credentialRefused        string     // that key's detail
	credentialRefusedVersion int        // the secret_version the agent tried (0: not given, and the refusal is ignored)
}

// cleanReportItem bounds one reported item; ok is false for an item to drop.
func cleanReportItem(it cfgReportItem) (cfgReportItem, []map[string]any, []map[string]any, bool) {
	if it.ID <= 0 || !cfgItemStates[it.State] {
		return it, nil, nil, false
	}
	if it.Revision < 0 {
		it.Revision = 0
	}
	it.Type = cfgLine(it.Type, 32)
	if it.Mode != "report" {
		it.Mode = "apply"
	}
	it.Detail = cfgLine(it.Detail, 500)
	var warnings []string
	for _, w := range it.Warnings {
		if len(warnings) < 10 {
			warnings = append(warnings, cfgLine(w, 300))
		}
	}
	it.Warnings = warnings
	keys := []map[string]any{}
	for _, raw := range it.Keys {
		var k struct {
			Key, State, Detail, Reason string
			SecretVersion              int `json:"secret_version"`
		}
		if len(keys) >= 200 || json.Unmarshal(raw, &k) != nil || k.Key == "" || !cfgKeyStates[k.State] {
			continue
		}
		key := map[string]any{"key": cfgLine(k.Key, 220), "state": k.State, "detail": cfgLine(k.Detail, 500)}
		// reason is a fixed word the server acts on (16.34); any other is dropped.
		if k.Reason == "credentials_refused" {
			key["reason"] = k.Reason
			if k.SecretVersion > 0 {
				key["secret_version"] = k.SecretVersion
			}
			if it.credentialRefused == "" && k.SecretVersion > 0 {
				it.credentialRefused = nonEmpty(cfgLine(k.Detail, 500), "the domain refused the join account's sign-in")
				it.credentialRefusedVersion = k.SecretVersion
			}
		}
		keys = append(keys, key)
	}
	it.rotation, it.rotatedAt = cleanRotation(it.Rotation)
	users := []map[string]any{}
	for _, raw := range it.Users {
		var u struct{ SID, Account, State, Detail string }
		if len(users) >= 100 || json.Unmarshal(raw, &u) != nil || !sidPattern.MatchString(u.SID) || !cfgKeyStates[u.State] || u.State == "contested" {
			continue
		}
		users = append(users, map[string]any{"sid": u.SID, "account": cfgLine(u.Account, 256), "state": u.State, "detail": cfgLine(u.Detail, 500)})
	}
	if it.DriftCorrections < 0 {
		it.DriftCorrections = 0
	}
	it.DriftCorrections = min(it.DriftCorrections, 1_000_000)
	it.checkedAt = deviceTime(it.CheckedAt)
	it.AppliedAt, it.CheckedAt, it.LastDriftAt = validTimestamp(it.AppliedAt), checkTimestamp(it.CheckedAt), validTimestamp(it.LastDriftAt)
	return it, keys, users, true
}

// rotationDueAhead is how far ahead the next rotation may be due: every_days is at most 365.
const rotationDueAhead = 366*24*time.Hour + deviceTimeAhead

// cleanRotation bounds an admin_password item's rotation (16.34): account, SID, when it was last rotated and is next
// due. Never a password; anything else is dropped. The time is that of the last rotation as the device's clock has it.
func cleanRotation(raw json.RawMessage) (map[string]any, *time.Time) {
	var r struct {
		Account   string  `json:"account"`
		SID       string  `json:"sid"`
		RotatedAt *string `json:"rotated_at"`
		DueAt     *string `json:"due_at"`
	}
	if len(raw) == 0 || json.Unmarshal(raw, &r) != nil {
		return nil, nil
	}
	out := map[string]any{"account": cfgLine(r.Account, 256), "sid": "", "rotated_at": validTimestamp(r.RotatedAt), "due_at": timestampWithin(r.DueAt, rotationDueAhead)}
	if sidPattern.MatchString(r.SID) {
		out["sid"] = r.SID
	}
	return out, deviceTime(r.RotatedAt)
}

// ingestConfigurations stores the configurations inventory section, one row per part. A report starts a row only for a
// part of a configuration the device's policy applies now; for any other it only updates a row that exists (a part
// being removed), so an agent cannot attach configurations of other clients to its device. Parts the agent left out
// are forgotten.
func (m *module) ingestConfigurations(ctx context.Context, c *agentConn, data json.RawMessage) error {
	var rep struct {
		Items []json.RawMessage `json:"items"`
	}
	if err := json.Unmarshal(data, &rep); err != nil {
		return err
	}
	applies := map[int64]int64{} // part -> its configuration
	piloting := map[int64]bool{} // part -> this device has it as a pilot device
	ep, _ := m.cachedPolicy(ctx, c.deviceID)
	if ep != nil {
		for _, rc := range ep.Configs {
			for _, rp := range rc.Parts {
				if !rp.ServerSide {
					applies[rp.ID], piloting[rp.ID] = rc.ID, rc.Pilot
				}
			}
		}
	}
	var refusals, rotated []cfgReportItem
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		kept := []int64{}
		for i, raw := range rep.Items {
			if i >= 500 {
				break
			}
			var it cfgReportItem
			if json.Unmarshal(raw, &it) != nil {
				continue
			}
			it, keys, users, ok := cleanReportItem(it)
			if !ok || slices.Contains(kept, it.ID) {
				continue
			}
			warnings := it.Warnings
			if warnings == nil {
				warnings = []string{}
			}
			wj, _ := json.Marshal(warnings)
			kj, _ := json.Marshal(keys)
			uj, _ := json.Marshal(users)
			var rotation *string
			if it.rotation != nil {
				b, _ := json.Marshal(it.rotation)
				rotation = new(string)
				*rotation = string(b)
			}
			sql := `update device_configurations set revision = $3, type = $4,
					state_since = case when state = $5 then state_since else now() end, state = $5, detail = $6, warnings = $7::text::jsonb,
					keys = $8::text::jsonb, users = $9::text::jsonb, applied_at = $10::text::timestamptz, checked_at = $11::text::timestamptz,
					drift_corrections = $12, last_drift_at = $13::text::timestamptz, rotation = $15::text::jsonb, mode = $16, pilot = $17,
					updated_at = now()
				where device_id = $1 and part_id = $2 and $14::bigint >= 0`
			cid, applied := applies[it.ID]
			if applied {
				sql = `insert into device_configurations(device_id, part_id, configuration_id, revision, type, state, detail, warnings, keys, users,
					applied_at, checked_at, drift_corrections, last_drift_at, rotation, mode, pilot)
				select $1, $2, $14, $3, $4, $5, $6, $7::text::jsonb, $8::text::jsonb, $9::text::jsonb, $10::text::timestamptz, $11::text::timestamptz, $12,
					$13::text::timestamptz, $15::text::jsonb, $16, $17
				where exists(select 1 from configuration_parts where id = $2 and configuration_id = $14)
					or exists(select 1 from configuration_everyone_parts where part_id = $2 and configuration_id = $14)
				on conflict (device_id, part_id) do update set configuration_id = excluded.configuration_id, revision = excluded.revision, type = excluded.type,
					state_since = case when device_configurations.state = excluded.state then device_configurations.state_since else now() end,
					state = excluded.state, detail = excluded.detail, warnings = excluded.warnings, keys = excluded.keys, users = excluded.users,
					applied_at = excluded.applied_at, checked_at = excluded.checked_at, drift_corrections = excluded.drift_corrections,
					last_drift_at = excluded.last_drift_at, rotation = excluded.rotation, mode = excluded.mode, pilot = excluded.pilot, updated_at = now()`
			}
			tag, err := tx.Exec(ctx, sql, c.deviceID, it.ID, it.Revision, it.Type, it.State, it.Detail, string(wj), string(kj), string(uj),
				it.AppliedAt, it.CheckedAt, it.DriftCorrections, it.LastDriftAt, cid, rotation, it.Mode, piloting[it.ID])
			if err != nil {
				return err
			}
			if tag.RowsAffected() > 0 {
				kept = append(kept, it.ID)
			}
			if applied && it.credentialRefused != "" {
				refusals = append(refusals, it)
			}
			if applied && it.rotation != nil {
				rotated = append(rotated, it)
			}
		}
		if _, err := tx.Exec(ctx, `delete from device_configurations where device_id = $1 and not (part_id = any($2)) and not (type = any($3))`,
			c.deviceID, kept, cfgServerTypes()); err != nil {
			return err
		}
		if err := syncCfgAcks(ctx, tx, c.deviceID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update devices set configurations_reported_at = now() where id = $1`, c.deviceID)
		return err
	})
	if err != nil {
		return err
	}
	for _, it := range refusals {
		m.noteCredentialsRefused(ctx, ep, c.deviceID, it)
	}
	m.noteAccountSIDs(ctx, c.deviceID, ep, rotated)
	m.requestMissingPasswords(ctx, c, ep, rotated)
	m.evalConfigAlert(ctx, c.deviceID)
	return nil
}

// noteCredentialsRefused holds a domain's refusal of a join account's sign-in (a key with reason credentials_refused)
// against the domain_join part whose password was used: the item's own, or for a device_name part the domain_join part
// of its bundle (16.20). From then on no device gets that password (onConfigSecretRequest) until it changes. The
// refusal counts only for the secret_version the key names, and only while that is still the part's version, so a
// late report never locks out a password a technician entered since; a key without a version is ignored.
func (m *module) noteCredentialsRefused(ctx context.Context, ep *effectivePolicy, deviceID int64, it cfgReportItem) {
	if ep == nil {
		return
	}
	rc, rp := ep.partFor(it.ID)
	if rp == nil {
		return
	}
	joinPart := rp
	if rp.Type == "device_name" {
		joinPart = nil
		for i := range rc.Parts {
			if rc.Parts[i].Type == "domain_join" {
				joinPart = &rc.Parts[i]
			}
		}
	}
	if joinPart == nil || joinPart.Type != "domain_join" {
		return
	}
	version := it.credentialRefusedVersion
	if version <= 0 {
		return
	}
	tag, err := m.a.DB.Exec(ctx, `update configuration_parts set refused_secret_version = $2, refused_device_id = $3, refused_at = now(),
			refused_detail = $4
		where id = $1 and secret_version = $2 and refused_secret_version is distinct from $2`, joinPart.ID, version, deviceID, it.credentialRefused)
	if err != nil {
		slog.Warn("record refused join credentials", "part", joinPart.ID, "err", err)
		return
	}
	// While a pilot runs, the other devices may have the same password.
	if _, err := m.a.DB.Exec(ctx, `update configuration_everyone_parts set refused_secret_version = $2 where part_id = $1 and secret_version = $2`,
		joinPart.ID, version); err != nil {
		slog.Warn("record refused join credentials", "part", joinPart.ID, "err", err)
	}
	if tag.RowsAffected() == 0 {
		return
	}
	msg := fmt.Sprintf("The domain refused the join account's sign-in for %s (%s); no device gets this password again until it is changed",
		rc.Name, it.credentialRefused)
	m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "configuration.credentials_refused", Severity: "error", Message: cutRunes(msg, 1000),
		Data: map[string]any{"configuration_id": rc.ID, "item_id": joinPart.ID, "secret_version": version}})
}

// onConfigurationEvent records an agent's configuration event (16.35) in the device's activity.
func (m *module) onConfigurationEvent(ctx context.Context, c *agentConn, severity, message string, data map[string]any) {
	action, _ := data["action"].(string)
	switch action {
	case "applied", "failed", "drift_corrected", "contested", "removed", "rotated", "differs", "firewall_test":
	default:
		action = "event"
	}
	name, _ := data["name"].(string)
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "configuration." + action, Severity: severity,
		Message: nonEmpty(cfgLine(message, 1000), "Configuration "+cfgLine(name, 200)+": "+action), Data: boundEventData(data)})
}

// onConfigurationRestart records a restart a configuration scheduled (a reboot_initiated event with source
// configuration, 16.18): { delay_seconds, reason, source, item_ids }. The activity names the configurations and parts
// that waited for it, as the server knows them (only those of the device's own reports), and when it happens.
func (m *module) onConfigurationRestart(ctx context.Context, c *agentConn, severity, message string, data map[string]any) {
	var ids []int64
	for _, v := range anyList(data["item_ids"]) {
		if n := numInt64(v); n > 0 && len(ids) < 50 && !slices.Contains(ids, n) {
			ids = append(ids, n)
		}
	}
	delay := numInt64(data["delay_seconds"])
	if delay < 0 || delay > 86400 {
		delay = 0
	}
	var names []string
	var parts []map[string]any
	if len(ids) > 0 {
		rows, err := m.a.DB.Query(ctx, `select dc.part_id, dc.configuration_id, c.name, p.type, p.settings
			from device_configurations dc join configurations c on c.id = dc.configuration_id
			left join lateral (select x.type, x.settings from configuration_parts x where x.id = dc.part_id
				union all select x.type, x.settings from configuration_everyone_parts x where x.part_id = dc.part_id limit 1) p on true
			where dc.device_id = $1 and dc.part_id = any($2) order by lower(c.name), dc.part_id`, c.deviceID, ids)
		if err == nil {
			for rows.Next() {
				var pid, cid int64
				var cname string
				var typ *string
				var raw []byte
				if rows.Scan(&pid, &cid, &cname, &typ, &raw) != nil {
					continue
				}
				label := ""
				if typ != nil {
					label = partLabel(*typ, decodeSettings(raw))
				}
				names = append(names, cutRunes(strings.TrimSuffix(cname+": "+label, ": "), 200))
				parts = append(parts, map[string]any{"item_id": pid, "configuration_id": cid, "name": cname, "label": label})
			}
			rows.Close()
		}
	}
	when := "now"
	switch {
	case delay >= 120:
		when = fmt.Sprintf("in %d minutes", delay/60)
	case delay > 0:
		when = fmt.Sprintf("in %d seconds", delay)
	}
	msg := "Restart scheduled by a configuration " + when
	if len(names) > 0 {
		msg += ": " + strings.Join(names, ", ")
	} else if line := cfgLine(message, 500); line != "" {
		msg += ": " + line
	}
	if parts == nil {
		parts = []map[string]any{}
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "configuration.restart_scheduled", Severity: nonEmpty(severity, "info"),
		Message: cutRunes(msg, 1000), Data: map[string]any{"source": "configuration", "reason": "configuration", "delay_seconds": delay,
			"item_ids": emptyIfNil(ids), "parts": parts}})
}

// ---------------------------------------------------------------- alert

// cfgAlertAfter is how long a configuration must fail before the device's alert opens.
const cfgAlertAfter = time.Hour

// evalConfigAlert opens the device's configuration alert when a configuration has failed for an hour without a break,
// and resolves it when none has. Acknowledged failures do not count.
func (m *module) evalConfigAlert(ctx context.Context, deviceID int64) {
	rows, err := m.a.DB.Query(ctx, `select c.name, bool_or(dc.state_since <= now() - $2::interval) from device_configurations dc
		join configurations c on c.id = dc.configuration_id where dc.device_id = $1 and dc.state = 'failed' and dc.mode = 'apply' and not dc.acknowledged
		group by c.id, c.name order by lower(c.name)`,
		deviceID, fmt.Sprintf("%d seconds", int(cfgAlertAfter.Seconds())))
	if err != nil {
		return
	}
	var long []string
	for rows.Next() {
		var name string
		var old bool
		if rows.Scan(&name, &old) == nil && old {
			long = append(long, name)
		}
	}
	rows.Close()
	if len(long) == 0 {
		// Nothing has failed for an hour (a configuration that fails for a shorter while does not keep it open).
		// Read first, so a heartbeat of a device without the alert writes nothing.
		var open bool
		if m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = 'configuration' and status <> 'resolved')`,
			deviceID).Scan(&open) == nil && open {
			m.resolveAlert(ctx, deviceID, "configuration", "No configuration on the device has failed for an hour any longer, apart from acknowledged failures")
		}
		return
	}
	// The title names no configuration, so it stays right while the list changes; Refresh keeps message and data current.
	title := "Configurations have failed for over an hour"
	m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: "configuration", Kind: "configuration", Severity: "minor", Title: title,
		Message: "These configurations have failed for over an hour: " + strings.Join(long, ", ") + ". The device's Configurations tab shows why.",
		Data:    map[string]any{"configurations": long}, Notify: true, Refresh: true})
}

// cfgQueryTimeout bounds the lookups policy validation makes outside a request's context.
const cfgQueryTimeout = 10 * time.Second
