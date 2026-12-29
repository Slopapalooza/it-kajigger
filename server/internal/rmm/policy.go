package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Schedule says when recurring work is due. Times are in the device's time zone (UTC when unknown).
type Schedule struct {
	Type         string `json:"type"`                    // interval | daily | weekly | monthly | once | onboarding | manual
	EveryMinutes int    `json:"every_minutes,omitempty"` // interval
	Time         string `json:"time,omitempty"`          // "HH:MM" for daily/weekly/monthly
	Days         []int  `json:"days,omitempty"`          // weekly: 0 = Sunday
	DayOfMonth   int    `json:"day_of_month,omitempty"`  // monthly: 1-28, or 0 = last day
	At           string `json:"at,omitempty"`            // once: RFC 3339
}

// missedWindow is how far back a daily/weekly/monthly run is still made up on a device's first run of a schedule,
// and for every run of an install window (Schedule.DueNear).
const missedWindow = 24 * time.Hour

// onceWindow is how long after its date a run-once schedule still runs on a device that was offline at the time.
// Without it a task "once on March 3" would run in June on every device enrolled since.
const onceWindow = 7 * 24 * time.Hour

// Due reports whether the schedule should fire now, given when it last ran (zero = never).
func (s Schedule) Due(now, last time.Time, loc *time.Location) bool {
	if loc == nil {
		loc = time.UTC
	}
	now = now.In(loc)
	switch s.Type {
	case "onboarding":
		return last.IsZero()
	case "once":
		at, err := time.Parse(time.RFC3339, s.At)
		return err == nil && last.IsZero() && !now.Before(at) && now.Sub(at) <= onceWindow
	case "interval":
		if s.EveryMinutes < 1 {
			return false
		}
		return last.IsZero() || now.Sub(last) >= time.Duration(s.EveryMinutes)*time.Minute
	case "daily", "weekly", "monthly":
		occ, ok := s.lastOccurrence(now)
		if !ok {
			return false
		}
		if !last.IsZero() {
			return last.Before(occ)
		}
		return now.Sub(occ) <= missedWindow
	}
	return false
}

// DueNear is Due for work that belongs near its scheduled time: installing updates, which may restart the device. A
// daily, weekly, or monthly occurrence is made up only within missedWindow after it, so a laptop that was off all
// weekend does not install (and restart) on Monday morning; it waits for the next occurrence instead. Due itself makes
// up a missed occurrence whenever the device next connects, which suits scripts and scheduled tasks.
func (s Schedule) DueNear(now, last time.Time, loc *time.Location) bool {
	if !s.Due(now, last, loc) {
		return false
	}
	switch s.Type {
	case "daily", "weekly", "monthly":
		if loc == nil {
			loc = time.UTC
		}
		occ, ok := s.lastOccurrence(now.In(loc))
		return ok && now.Sub(occ) <= missedWindow
	}
	return true
}

// lastOccurrence finds the most recent scheduled time at or before now.
func (s Schedule) lastOccurrence(now time.Time) (time.Time, bool) {
	hh, mm := 0, 0
	if t, err := time.Parse("15:04", s.Time); err == nil {
		hh, mm = t.Hour(), t.Minute()
	}
	for back := 0; back <= 62; back++ {
		d := now.AddDate(0, 0, -back)
		occ := time.Date(d.Year(), d.Month(), d.Day(), hh, mm, 0, 0, now.Location())
		if occ.After(now) {
			continue
		}
		switch s.Type {
		case "daily":
			return occ, true
		case "weekly":
			for _, wd := range s.Days {
				if int(occ.Weekday()) == wd {
					return occ, true
				}
			}
		case "monthly":
			dom := s.DayOfMonth
			lastDay := time.Date(d.Year(), d.Month()+1, 0, 0, 0, 0, 0, now.Location()).Day()
			if dom <= 0 || dom > lastDay {
				dom = lastDay
			}
			if occ.Day() == dom {
				return occ, true
			}
		}
	}
	return time.Time{}, false
}

// Condition is a monitor that raises an alert. See docs/api/rmm.md for the parameters of each type.
type Condition struct {
	ID       string         `json:"id"`
	Name     string         `json:"name"`
	Type     string         `json:"type"` // cpu | memory | disk_free | offline | reboot_pending | uptime | av_health | threat | patch_failed | service | process | event_log | script | custom_field
	Params   map[string]any `json:"params"`
	Severity string         `json:"severity"` // none | minor | moderate | major | critical
	// AutoReset resolves the alert when the condition is no longer met.
	AutoReset    *bool `json:"auto_reset,omitempty"`
	Notify       *bool `json:"notify,omitempty"`
	CreateTicket bool  `json:"create_ticket,omitempty"`
	RunScriptID  int64 `json:"run_script_id,omitempty"`
	Disabled     bool  `json:"disabled,omitempty"`
}

func (c Condition) num(key string, def float64) float64 {
	if v, ok := c.Params[key].(float64); ok {
		return v
	}
	return def
}

func (c Condition) str(key, def string) string {
	if v, ok := c.Params[key].(string); ok && v != "" {
		return v
	}
	return def
}

func (c Condition) autoReset() bool { return c.AutoReset == nil || *c.AutoReset }
func (c Condition) notify() bool    { return c.Notify == nil || *c.Notify }

// agentEvaluated lists condition types the agent checks locally (see docs/agent-protocol.md section 4.3).
var agentEvaluated = map[string]bool{"service": true, "process": true, "event_log": true}

// ScheduledScript runs a library script on a schedule on every device under the policy.
type ScheduledScript struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	ScriptID  int64             `json:"script_id"`
	Schedule  Schedule          `json:"schedule"`
	RunAs     string            `json:"run_as,omitempty"`
	Variables map[string]string `json:"variables,omitempty"`
	Disabled  bool              `json:"disabled,omitempty"`
}

// ManagedPackage is a Chocolatey package the policy keeps installed or removed.
type ManagedPackage struct {
	ID       string `json:"id"`
	Package  string `json:"package"`
	Name     string `json:"name,omitempty"`
	Action   string `json:"action"` // install | uninstall
	Version  string `json:"version,omitempty"`
	Disabled bool   `json:"disabled,omitempty"`
}

// PolicyConfig is the typed view of a merged policy that the server acts on. Sections the server only
// forwards to the agent (antivirus, lockdown, tray, agent) stay as raw JSON in the effective map.
type PolicyConfig struct {
	Conditions []Condition       `json:"conditions"`
	Scripts    []ScheduledScript `json:"scripts"`
	Software   struct {
		Packages []ManagedPackage `json:"packages"`
	} `json:"software"`
	ThirdParty struct {
		Enabled  bool     `json:"enabled"`
		Mode     string   `json:"mode"` // all | managed | manual
		Schedule Schedule `json:"schedule"`
		Exclude  []string `json:"exclude"`
		// Proxy is for every Chocolatey run on the device, also while Enabled is off (choco_proxy.go).
		Proxy ChocoProxy `json:"proxy"`
	} `json:"third_party"`
	Patching struct {
		Enabled         bool              `json:"enabled"`
		ScanSchedule    Schedule          `json:"scan_schedule"`
		InstallSchedule Schedule          `json:"install_schedule"`
		Approvals       map[string]string `json:"approvals"` // approval by category and severity: patch_categories.go
		DeferDays       int               `json:"defer_days"`
		Reboot          map[string]any    `json:"reboot"`
		AutoRepair      bool              `json:"auto_repair"` // repairs for updates that keep failing: update_repairs.go
	} `json:"patching"`
	Antivirus struct {
		ASRRules map[string]string `json:"asr_rules"`
		OnThreat struct {
			CreateTicket bool   `json:"create_ticket"`
			Severity     string `json:"alert_severity"`
		} `json:"on_threat"`
	} `json:"antivirus"`
	// Remote is remote access (ITKJ Remote). Read it through remote(), which fills in the defaults.
	Remote struct {
		Enabled      bool   `json:"enabled"`
		Access       string `json:"access"` // unattended | prompt | prompt_if_signed_in
		Clipboard    *bool  `json:"clipboard"`
		FileTransfer *bool  `json:"file_transfer"`
		Audio        *bool  `json:"audio"`
		// Guest is guest access (remote_guest.go). Server-side only: applyRemote does not send it to agents.
		Guest struct {
			Links *bool `json:"links"`
		} `json:"guest"`
	} `json:"remote"`
	AgentUpdate UpdatePolicy `json:"agent_update"`
	// Ghost is Ghost Shell (acted on by the server; not sent to agents). Read it through resolved().
	Ghost GhostPolicy `json:"ghost"`
	// DesktopPreview is desktop previews (docs/agent-protocol.md section 13). Read it through resolved().
	DesktopPreview DesktopPreviewPolicy `json:"desktop_preview"`
	// Jit is the JIT admin module (docs/jit-admin.md 4.1): whether devices get it, and whether it offers QR
	// technician sign-in. The agent's "jit" key is built from it by applyJit.
	Jit jitPolicy `json:"jit"`
	// Files are library files devices under the policy keep (filelib.go). The agent's "library" key is built from
	// them by applyLibrary.
	Files []PolicyFile `json:"files"`
	// Configurations are the configurations devices under the policy apply (configurations.go). The agent's
	// "configurations" key is built from them by applyConfigurations.
	Configurations []PolicyConfiguration `json:"configurations"`
}

// effectivePolicy is a resolved policy for one device.
type effectivePolicy struct {
	PolicyID   int64 // the strongest policy that applies (0 = none); for messages that name "the" policy
	PolicyName string
	Raw        map[string]any // merged config (the policy layers, then device overrides)
	PolicyRaw  map[string]any // the policy layers alone; nil when the device has no overrides
	Overrides  map[string]any // the device's own overrides; nil when it has none
	Cfg        PolicyConfig
	AgentCfg   map[string]any // what is sent to the agent: a subset, plus the remote section for a device (applyRemote)
	AgentVer   int            // hash of AgentCfg; the agent re-applies when it changes
	// Layers lists every policy on the device's folder levels, strongest first, applied or not (and why not); a
	// device with overrides has them as layer 0. Sources maps each setting path to the layer that supplied it.
	Layers  []policyLayer
	Sources map[string]int
	// Configs are the configurations that apply to the device, strongest first, with conflicts settled
	// (applyConfigurations); ConfigsSupported says whether its agent takes them.
	Configs          []resolvedConfig
	ConfigsSupported bool
	// cfgItemOrder gives, per layer, each configurations item's strength within that layer (0 = strongest).
	cfgItemOrder map[int]map[string]int
}

// policyIDs returns the applied policies, strongest first.
func (ep *effectivePolicy) policyIDs() []int64 {
	var ids []int64
	for _, l := range ep.Layers {
		if l.Applied && l.PolicyID != 0 {
			ids = append(ids, l.PolicyID)
		}
	}
	return ids
}

// sourceOf returns the layer that supplied a setting, or the strongest layer that supplied anything under it
// ("antivirus" finds the policy behind antivirus.manage). nil when no layer sets it.
func (ep *effectivePolicy) sourceOf(path string) *policyLayer {
	best := -1
	for p, i := range ep.Sources {
		if p == path || strings.HasPrefix(p, path+".") || strings.HasPrefix(p, path+"[") {
			if best < 0 || i < best {
				best = i
			}
		}
	}
	if best < 0 || best >= len(ep.Layers) {
		return nil
	}
	return &ep.Layers[best]
}

// sourceName names who supplied a setting: "the policy \"X\"" or "this device's overrides".
func (ep *effectivePolicy) sourceName(path string) string {
	if l := ep.sourceOf(path); l != nil {
		if l.Kind == "overrides" {
			return "This device's overrides"
		}
		return fmt.Sprintf("The policy %q", l.PolicyName)
	}
	return fmt.Sprintf("The policy %q", nonEmpty(ep.PolicyName, "Default"))
}

// deviceClass maps a device to the policy class that applies to it.
func deviceClass(osFamily, role string) string {
	switch osFamily {
	case "linux":
		return "linux"
	case "macos":
		return "macos"
	}
	if role == "server" {
		return "windows_server"
	}
	return "windows_workstation"
}

// deviceFolderSQL is the folder of the device d: its own, or its client's root.
const deviceFolderSQL = `coalesce(d.folder_id, (select f.id from device_folders f where f.client_id = d.client_id and f.kind = 'client'))`

// resolvePolicy merges the policies on the device's folder levels, then its overrides, and adds the sections that depend
// on the device. A section that could not be read is an error, never an empty one: the agent takes back what its policy
// no longer lists. After an error nothing is sent, and the device keeps the policy it has.
func (m *module) resolvePolicy(ctx context.Context, deviceID int64) (*effectivePolicy, error) {
	var folderID *int64
	var clientID int64
	var rawOverrides []byte
	var class, osFamily, arch, agentVersion string
	err := m.a.DB.QueryRow(ctx, `select `+deviceFolderSQL+`, `+deviceClassSQL+`, d.policy_overrides, d.os_family, coalesce(d.arch, ''),
		coalesce(d.agent_version, ''), d.client_id from devices d where d.id = $1`, deviceID).Scan(&folderID, &class, &rawOverrides, &osFamily, &arch,
		&agentVersion, &clientID)
	if err != nil {
		return nil, err
	}
	ep, err := m.effectiveForFolder(ctx, deref64(folderID), class)
	if err != nil {
		return nil, err
	}
	// Per-device overrides (for example attack surface reduction rules for one machine) apply last.
	var overrides map[string]any
	if json.Unmarshal(rawOverrides, &overrides) == nil && len(overrides) > 0 {
		policyOnly, layers, sources, itemOrder := ep.Raw, ep.Layers, ep.Sources, ep.cfgItemOrder
		if ep, err = m.buildEffective(ctx, ep.PolicyID, ep.PolicyName, mergeConfig(policyOnly, overrides)); err != nil {
			return nil, err
		}
		ep.PolicyRaw, ep.Overrides = policyOnly, overrides
		// The overrides become layer 0; every policy layer moves down one.
		ep.Layers = append([]policyLayer{{Kind: "overrides", Applied: true}}, layers...)
		ep.Sources = make(map[string]int, len(sources))
		for p, i := range sources {
			ep.Sources[p] = i + 1
		}
		ep.cfgItemOrder = map[int]map[string]int{0: {}}
		for i, o := range itemOrder {
			ep.cfgItemOrder[i+1] = o
		}
		if list, ok := overrides["configurations"].([]any); ok {
			for _, it := range list {
				if mp, ok := it.(map[string]any); ok {
					if id, _ := mp["id"].(string); id != "" {
						if _, seen := ep.cfgItemOrder[0][id]; !seen {
							ep.cfgItemOrder[0][id] = len(ep.cfgItemOrder[0])
						}
					}
				}
			}
		}
		trackSources(ep.Sources, overrides, "", 0)
	}
	// The remote section depends on the instance's settings and the device's platform, not only on the policy.
	if err := m.applyRemote(ctx, ep, deviceID, osFamily, arch); err != nil {
		return nil, fmt.Errorf("remote access: %w", err)
	}
	// So does the JIT module's build, and on the agent's version (which builds it can install).
	if err := m.applyJit(ctx, ep, osFamily, arch, agentVersion); err != nil {
		return nil, fmt.Errorf("JIT admin module: %w", err)
	}
	// And the file library: the client's IT folder and the files available to the client (section 15.2).
	if err := m.applyLibrary(ctx, ep, clientID); err != nil {
		return nil, fmt.Errorf("file library: %w", err)
	}
	// And configurations, which depend on the client's scope, the device's class, and what its agent applies.
	if err := m.applyConfigurations(ctx, ep, deviceID, clientID, class, agentVersion); err != nil {
		return nil, fmt.Errorf("configurations: %w", err)
	}
	return ep, nil
}

// effectiveForFolder merges the policies that apply to a device of one class in one folder (0 = the global root
// alone), without any device's overrides.
func (m *module) effectiveForFolder(ctx context.Context, folderID int64, class string) (*effectivePolicy, error) {
	levels, err := m.folderLevels(ctx, folderID)
	if err != nil {
		return nil, err
	}
	layers := stackLayers(levels, class)
	merged, sources := map[string]any{}, map[string]int{}
	chains := map[int64]map[string]any{}
	orders := map[int64]map[string]int{}
	itemOrder := map[int]map[string]int{}   // layer -> configurations item id -> its strength within the layer
	for i := len(layers) - 1; i >= 0; i-- { // weakest first
		l := layers[i]
		if !l.Applied {
			continue
		}
		cfg, ok := chains[l.PolicyID]
		if !ok {
			var name string
			var order map[string]int
			if cfg, name, order, err = m.chainConfigOrdered(ctx, l.PolicyID); err == nil && name == "" {
				err = pgx.ErrNoRows
			}
			if err != nil {
				return nil, err
			}
			chains[l.PolicyID], orders[l.PolicyID] = cfg, order
		}
		itemOrder[i] = orders[l.PolicyID]
		merged = mergeConfig(merged, cfg)
		trackSources(sources, cfg, "", i)
	}
	var id int64
	name := ""
	for _, l := range layers {
		if l.Applied {
			id, name = l.PolicyID, l.PolicyName
			break
		}
	}
	ep, err := m.buildEffective(ctx, id, name, merged)
	if err != nil {
		return nil, err
	}
	ep.Layers, ep.Sources, ep.cfgItemOrder = layers, sources, itemOrder
	return ep, nil
}

// chainConfig merges a policy with its parent policies (root first, so children override).
func (m *module) chainConfig(ctx context.Context, policyID int64) (map[string]any, error) {
	merged, name, err := m.chainConfigNamed(ctx, policyID)
	if err == nil && name == "" {
		err = pgx.ErrNoRows
	}
	return merged, err
}

func (m *module) chainConfigNamed(ctx context.Context, policyID int64) (map[string]any, string, error) {
	merged, name, _, err := m.chainConfigOrdered(ctx, policyID)
	return merged, name, err
}

// chainConfigOrdered is chainConfigNamed, plus the strength of each configurations item within the chain: the policy's
// own items first (in list order), then its parent's, and so on (configurations_agent.go).
func (m *module) chainConfigOrdered(ctx context.Context, policyID int64) (map[string]any, string, map[string]int, error) {
	rows, err := m.a.DB.Query(ctx, `
		with recursive chain as (
			select id, name, parent_id, config, 0 as depth from policies where id = $1
			union all
			select p.id, p.name, p.parent_id, p.config, c.depth + 1 from policies p join chain c on p.id = c.parent_id where c.depth < 10
		) select name, config, depth from chain order by depth desc`, policyID)
	if err != nil {
		return nil, "", nil, err
	}
	defer rows.Close()
	merged := map[string]any{}
	name := ""
	var lists [][]any // configurations lists, root first
	for rows.Next() {
		var raw []byte
		var depth int
		var n string
		if err := rows.Scan(&n, &raw, &depth); err != nil {
			return nil, "", nil, err
		}
		var cfg map[string]any
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return nil, "", nil, err
		}
		merged = mergeConfig(merged, cfg)
		list, _ := cfg["configurations"].([]any)
		lists = append(lists, list)
		if depth == 0 {
			name = n
		}
	}
	order := map[string]int{}
	for i := len(lists) - 1; i >= 0; i-- { // the policy itself first
		for _, it := range lists[i] {
			if mp, ok := it.(map[string]any); ok {
				if id, _ := mp["id"].(string); id != "" {
					if _, seen := order[id]; !seen {
						order[id] = len(order)
					}
				}
			}
		}
	}
	return merged, name, order, rows.Err()
}

// effectiveByID merges one policy with its ancestors (the policy editor's view of a policy on its own).
func (m *module) effectiveByID(ctx context.Context, policyID int64) (*effectivePolicy, error) {
	merged, name, err := m.chainConfigNamed(ctx, policyID)
	if err != nil {
		return nil, err
	}
	if name == "" {
		return nil, pgx.ErrNoRows
	}
	return m.buildEffective(ctx, policyID, name, merged)
}

func (m *module) buildEffective(ctx context.Context, id int64, name string, merged map[string]any) (*effectivePolicy, error) {
	ep := &effectivePolicy{PolicyID: id, PolicyName: name, Raw: merged}
	b, err := json.Marshal(merged)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &ep.Cfg); err != nil {
		return nil, errors.New("policy config has an invalid shape: " + err.Error())
	}
	// Agent subset.
	ac := map[string]any{}
	for _, k := range []string{"agent", "antivirus", "lockdown"} {
		if v, ok := merged[k]; ok {
			ac[k] = v
		}
	}
	tray, _ := merged["tray"].(map[string]any)
	tray = cloneMap(tray)
	var company map[string]any
	if found, err := m.a.GetSetting(ctx, "company", &company); err != nil && !found {
		return nil, fmt.Errorf("company details: %w", err)
	} else if err == nil {
		for _, pair := range [][2]string{{"company_name", "name"}, {"support_phone", "phone"}, {"support_email", "email"}} {
			if s, _ := tray[pair[0]].(string); s == "" {
				if v, ok := company[pair[1]].(string); ok {
					tray[pair[0]] = v
				}
			}
		}
	}
	ac["tray"] = tray
	var agentConds []Condition
	for _, c := range ep.Cfg.Conditions {
		if agentEvaluated[c.Type] && !c.Disabled {
			agentConds = append(agentConds, Condition{ID: c.ID, Type: c.Type, Params: c.Params})
		}
	}
	if agentConds == nil {
		agentConds = []Condition{}
	}
	ac["conditions"] = agentConds
	// Sent only while previews are on, so policies without them hash exactly as before.
	if dp := ep.Cfg.DesktopPreview.agentSection(); dp != nil {
		ac["desktop_preview"] = dp
	}
	if scan := ep.Cfg.Ghost.scanSection(); scan != nil {
		ac["disk_scan"] = scan
	}
	if choco := ep.Cfg.ThirdParty.Proxy.chocolateySection(); choco != nil {
		ac["chocolatey"] = choco
	}
	ep.AgentCfg = ac
	ep.AgentVer = agentConfigVersion(ac)
	return ep, nil
}

// agentConfigVersion is the policy version an agent is told: a hash of exactly what it is sent, so anything
// that changes the config (a policy edit, the company's contact details, the remote access settings, a new
// remote package) reaches agents as a new version.
func agentConfigVersion(ac map[string]any) int {
	ab, _ := json.Marshal(ac) // map keys marshal sorted, so the hash is stable
	h := fnv.New32a()
	h.Write(ab)
	return int(h.Sum32()&0x7fffffff) | 1 // never 0, which agents report before they have a policy
}

func cloneMap(m map[string]any) map[string]any {
	out := make(map[string]any, len(m)+3)
	for k, v := range m {
		out[k] = v
	}
	return out
}

// mergeConfig overlays child on parent. Objects merge key by key. Lists whose items carry an "id" merge by
// id (a child item replaces the parent's item with the same id); any other list is replaced outright.
func mergeConfig(parent, child map[string]any) map[string]any {
	out := cloneMap(parent)
	for k, cv := range child {
		pv, exists := out[k]
		if !exists {
			out[k] = cv
			continue
		}
		switch c := cv.(type) {
		case map[string]any:
			if p, ok := pv.(map[string]any); ok {
				out[k] = mergeConfig(p, c)
				continue
			}
		case []any:
			if p, ok := pv.([]any); ok && hasIDs(c) && hasIDs(p) {
				out[k] = mergeByID(p, c)
				continue
			}
		}
		out[k] = cv
	}
	return out
}

func hasIDs(list []any) bool {
	if len(list) == 0 {
		return true
	}
	for _, it := range list {
		m, ok := it.(map[string]any)
		if !ok {
			return false
		}
		if s, _ := m["id"].(string); s == "" {
			return false
		}
	}
	return true
}

func mergeByID(parent, child []any) []any {
	index := map[string]int{}
	out := make([]any, 0, len(parent)+len(child))
	for _, it := range parent {
		index[it.(map[string]any)["id"].(string)] = len(out)
		out = append(out, it)
	}
	for _, it := range child {
		id := it.(map[string]any)["id"].(string)
		if i, ok := index[id]; ok {
			out[i] = it
		} else {
			out = append(out, it)
		}
	}
	return out
}

// inheritedKeys reports, for the policy editor, which top-level sections come from ancestors only.
func inheritedKeys(own, effective map[string]any) []string {
	var keys []string
	for k := range effective {
		if _, ok := own[k]; !ok {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys
}
