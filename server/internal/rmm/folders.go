package rmm

// Device folders and layered policies (docs/api/rmm.md, "Device folders").
//
// Levels, weakest first: the global root, the client's root, each folder down to the device's own. Each level has an
// ordered list of policies; the first one listed wins over those below it, and a deeper level wins over the levels
// above it. A policy applies to devices of its class (or every class for "all") while it is enabled. A level with
// "replace inherited" set ignores every level above it for a device that gets at least one policy from it. The
// device's own overrides apply last. Settings merge one by one (mergeConfig).

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
)

// levelPolicy is one policy in a level's list.
type levelPolicy struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	DeviceClass string `json:"device_class"`
	Enabled     bool   `json:"enabled"`
}

// folderLevel is one level of a device's folder path.
type folderLevel struct {
	ID               int64
	Kind             string // global | client | folder
	Name             string // the folder's name; the client's name for a client root
	ReplaceInherited bool
	Policies         []levelPolicy // top (strongest) first
}

// policyLayer is one policy on a device's folder path, or the device's overrides (kind "overrides").
type policyLayer struct {
	Kind       string `json:"kind"` // global | client | folder | overrides
	FolderID   int64  `json:"folder_id,omitempty"`
	FolderName string `json:"folder_name,omitempty"` // "All clients", the client's name, or "Client › Folder › Subfolder"
	PolicyID   int64  `json:"policy_id,omitempty"`
	PolicyName string `json:"policy_name,omitempty"`
	Position   int    `json:"position"` // in its level's list, 0 = top
	Applied    bool   `json:"applied"`
	Reason     string `json:"reason,omitempty"` // why it does not apply: disabled | other_class | replaced
}

// globalFolderName is how the global root is shown.
const globalFolderName = "All clients"

// folderLevels loads the levels from the global root down to a folder (0 = the global root alone).
func (m *module) folderLevels(ctx context.Context, folderID int64) ([]folderLevel, error) {
	rows, err := m.a.DB.Query(ctx, `
		with recursive up as (
			select f.id, f.parent_id, f.kind, f.name, f.client_id, f.replace_inherited, 0 as depth from device_folders f where f.id = $1
			union all
			select f.id, f.parent_id, f.kind, f.name, f.client_id, f.replace_inherited, up.depth + 1
			from device_folders f join up on f.id = up.parent_id where up.depth < 50
		), path as (
			select id, kind, name, client_id, replace_inherited, depth from up
			union all
			select g.id, g.kind, g.name, null, false, 1000 from device_folders g where g.kind = 'global' and g.id is distinct from $1
		)
		select path.id, path.kind, case when path.kind = 'client' then coalesce((select c.name from clients c where c.id = path.client_id), '') else path.name end,
			path.replace_inherited,
			coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'device_class', p.device_class, 'enabled', p.enabled)
				order by fp.position, p.id) from folder_policies fp join policies p on p.id = fp.policy_id where fp.folder_id = path.id), '[]')
		from path order by path.depth desc`, folderID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []folderLevel
	for rows.Next() {
		var l folderLevel
		var raw []byte
		if err := rows.Scan(&l.ID, &l.Kind, &l.Name, &l.ReplaceInherited, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &l.Policies); err != nil {
			return nil, err
		}
		if l.Kind == "global" {
			l.Name = globalFolderName
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// classMatches reports whether a policy of policyClass applies to a device of deviceClass.
func classMatches(policyClass, deviceClass string) bool {
	return policyClass == "all" || policyClass == deviceClass
}

// stackLayers lists the policies on a folder path (levels weakest first, as folderLevels returns them) strongest
// first, and decides which apply to a device of one class.
func stackLayers(levels []folderLevel, class string) []policyLayer {
	// Display names: the global root, then "Client", "Client › Folder", ...
	names := make([]string, len(levels))
	var path []string
	for i, l := range levels {
		if l.Kind == "global" {
			names[i] = globalFolderName
			continue
		}
		path = append(path, l.Name)
		names[i] = strings.Join(path, " › ")
	}
	out := []policyLayer{}
	replaced := false
	for i := len(levels) - 1; i >= 0; i-- { // deepest (strongest) level first
		l := levels[i]
		applied := 0
		for pos, p := range l.Policies {
			layer := policyLayer{Kind: l.Kind, FolderID: l.ID, FolderName: names[i], PolicyID: p.ID, PolicyName: p.Name, Position: pos}
			switch {
			case replaced:
				layer.Reason = "replaced"
			case !p.Enabled:
				layer.Reason = "disabled"
			case !classMatches(p.DeviceClass, class):
				layer.Reason = "other_class"
			default:
				layer.Applied = true
				applied++
			}
			out = append(out, layer)
		}
		if l.ReplaceInherited && applied > 0 {
			replaced = true
		}
	}
	return out
}

// trackSources records layer as the source of every setting cfg sets. Called weakest layer first, so a stronger
// layer's settings replace a weaker one's, the way mergeConfig does: objects key by key, lists of items with ids item
// by item ("conditions[ab12]"), anything else as a whole.
func trackSources(sources map[string]int, cfg map[string]any, prefix string, layer int) {
	for k, v := range cfg {
		path := prefix + k
		switch c := v.(type) {
		case map[string]any:
			delete(sources, path)
			trackSources(sources, c, path+".", layer)
			continue
		case []any:
			// An empty list over items with ids keeps them, as mergeByID does, so their sources stay too.
			if len(c) == 0 && hasItemSources(sources, path) {
				continue
			}
			if len(c) > 0 && hasIDs(c) {
				delete(sources, path)
				for _, it := range c {
					item := path + "[" + it.(map[string]any)["id"].(string) + "]"
					clearUnder(sources, item)
					sources[item] = layer
				}
				continue
			}
		}
		clearUnder(sources, path)
		sources[path] = layer
	}
}

// hasItemSources reports whether a layer already supplied items with ids under path ("files[f1]").
func hasItemSources(sources map[string]int, path string) bool {
	for p := range sources {
		if strings.HasPrefix(p, path+"[") {
			return true
		}
	}
	return false
}

// clearUnder forgets the sources of everything below path, which a whole value at path replaces.
func clearUnder(sources map[string]int, path string) {
	for p := range sources {
		if strings.HasPrefix(p, path+".") || strings.HasPrefix(p, path+"[") {
			delete(sources, p)
		}
	}
}

func deref64(v *int64) int64 {
	if v == nil {
		return 0
	}
	return *v
}

// stackCache resolves effective policies for many devices that share a few folders: one resolution per folder and
// device class.
type stackCache struct {
	m   *module
	eps map[string]*effectivePolicy
}

func (m *module) newStackCache() *stackCache {
	return &stackCache{m: m, eps: map[string]*effectivePolicy{}}
}

func (sc *stackCache) get(ctx context.Context, folderID int64, class string) (*effectivePolicy, error) {
	key := class + ":" + strconv.FormatInt(folderID, 10)
	if ep, ok := sc.eps[key]; ok {
		return ep, nil
	}
	ep, err := sc.m.effectiveForFolder(ctx, folderID, class)
	if err != nil {
		return nil, err
	}
	sc.eps[key] = ep
	return ep, nil
}
