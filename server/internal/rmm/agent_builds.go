package rmm

// Old agent builds (docs/api/rmm.md, "Agent updates").
//
// Superseded: once a newer build's rollout reaches every device and is running, an older build's rollout offers
// nothing any more, because a device always gets the newest rollout that includes it. The overview marks such builds
// with superseded_by, so the page stops showing them as rolling out.
//
// Cleanup: every server update publishes the agent and tray builds it comes with, so builds pile up. The server keeps
// the newest few agent builds per platform (the "agent_updates" setting's keep_builds, 3 unless changed; 0 keeps
// every build) and deletes older ones with their tray builds, unless something still needs the file: a policy or
// device setting that pins the version, an Update now request waiting for it, an update a device is in the middle
// of, or a rollout no newer rollout has replaced. Devices that run a deleted build keep running it. A bundled build
// that was deleted is not published again (bundle.go).

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/httpx"
)

const (
	defaultKeepBuilds = 3
	maxKeepBuilds     = 100
)

func (s agentUpdateSettings) keepBuilds() int {
	if s.KeepBuilds == nil || *s.KeepBuilds < 0 {
		return defaultKeepBuilds
	}
	return *s.KeepBuilds
}

func describeKeepBuilds(keep int) string {
	if keep == 0 {
		return "keep every build"
	}
	if keep == 1 {
		return "keep the newest build per platform"
	}
	return fmt.Sprintf("keep the newest %d builds per platform", keep)
}

// agentBuild is a published agent build and the state of its rollout ("" when it has none).
type agentBuild struct {
	ID                int64
	Version, OS, Arch string
	Active            bool
	Stage, State      string
}

func (b agentBuild) platform() string { return b.OS + "/" + b.Arch }

// supersededBy maps each build to the newest version of its platform whose rollout reaches every device and is
// running, when that version is newer than the build. Builds that nothing supersedes are left out.
func supersededBy(builds []agentBuild) map[int64]string {
	everyone := map[string]string{} // platform -> newest version rolling out to everyone
	for _, b := range builds {
		if b.Active && b.Stage == "all" && b.State == "active" {
			if cur, ok := everyone[b.platform()]; !ok || cmpVersion(b.Version, cur) > 0 {
				everyone[b.platform()] = b.Version
			}
		}
	}
	out := map[int64]string{}
	for _, b := range builds {
		if top, ok := everyone[b.platform()]; ok && cmpVersion(top, b.Version) > 0 {
			out[b.ID] = top
		}
	}
	return out
}

// oldBuilds picks the builds to delete: older than the newest keep of their platform, not needed by a pin, a
// request, or an update in progress (needed holds those versions), and without a rollout still in effect.
func oldBuilds(builds []agentBuild, keep int, needed map[string]bool) []agentBuild {
	if keep <= 0 {
		return nil
	}
	superseded := supersededBy(builds)
	byPlatform := map[string][]agentBuild{}
	for _, b := range builds {
		byPlatform[b.platform()] = append(byPlatform[b.platform()], b)
	}
	var out []agentBuild
	for _, list := range byPlatform {
		slices.SortFunc(list, func(a, b agentBuild) int { return cmpVersion(b.Version, a.Version) })
		for i, b := range list {
			inEffect := b.Stage != "" && superseded[b.ID] == ""
			if i < keep || needed[b.Version] || inEffect {
				continue
			}
			out = append(out, b)
		}
	}
	slices.SortFunc(out, func(a, b agentBuild) int {
		if c := cmpVersion(a.Version, b.Version); c != 0 {
			return c
		}
		return strings.Compare(a.platform(), b.platform())
	})
	return out
}

// loadAgentBuilds reads every published agent build with its rollout.
func (m *module) loadAgentBuilds(ctx context.Context) ([]agentBuild, error) {
	rows, err := m.a.DB.Query(ctx, `select a.id, a.version, a.os, a.arch, a.active, coalesce(r.stage, ''), coalesce(r.state, '')
		from agent_releases a left join agent_rollouts r on r.version = a.version and r.os = a.os and r.arch = a.arch
		where a.component = 'agent'`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []agentBuild
	for rows.Next() {
		var b agentBuild
		if err := rows.Scan(&b.ID, &b.Version, &b.OS, &b.Arch, &b.Active, &b.Stage, &b.State); err != nil {
			return nil, err
		}
		out = append(out, b)
	}
	return out, rows.Err()
}

// pruneOldBuilds deletes the agent builds (with their tray builds) that the keep_builds setting no longer keeps and
// nothing needs, and returns their versions.
func (m *module) pruneOldBuilds(ctx context.Context) []string {
	done, on := m.a.Maint.Begin()
	if on != nil {
		return nil // the files may be going into a backup; the hourly pass deletes them later
	}
	defer done()
	s, err := m.loadAgentUpdateSettings(ctx)
	if err != nil {
		slog.Error("agent update settings", "err", err)
		return nil
	}
	keep := s.keepBuilds()
	if keep == 0 {
		return nil
	}
	builds, err := m.loadAgentBuilds(ctx)
	if err != nil {
		slog.Error("old agent builds", "err", err)
		return nil
	}
	needed, err := m.neededVersions(ctx)
	if err != nil {
		slog.Error("old agent builds", "err", err)
		return nil
	}
	var deleted []string
	for _, b := range oldBuilds(builds, keep, needed) {
		if err := m.deleteAgentBuild(ctx, b); err != nil {
			slog.Error("old agent builds", "version", b.Version, "err", err)
			continue
		}
		if !slices.Contains(deleted, b.Version) {
			deleted = append(deleted, b.Version)
		}
	}
	if len(deleted) == 0 {
		return nil
	}
	m.pruneSigningCertificates(ctx)
	m.signingChanged()
	msg := fmt.Sprintf("Deleted old agent builds and their tray builds: %s. Agent updates is set to %s, and nothing needed them.",
		strings.Join(deleted, ", "), describeKeepBuilds(keep))
	m.a.AuditAs(ctx, 0, "System", "delete", "agent_release", "", msg)
	m.a.LogActivity(ctx, app.Activity{Kind: "agent.builds_pruned", Severity: "info", Message: msg})
	return deleted
}

// neededVersions are the agent versions something still asks for: pinned by a policy or a device's own settings,
// requested with Update now, or offered to or being installed on a device right now.
func (m *module) neededVersions(ctx context.Context) (map[string]bool, error) {
	rows, err := m.a.DB.Query(ctx, `select distinct v from (
			select config -> 'agent_update' ->> 'pin_version' as v from policies
			union all select policy_overrides -> 'agent_update' ->> 'pin_version' from devices
			union all select agent_update_requested from devices
			union all select version from agent_update_attempts where status in ('offered', 'started')
		) x where coalesce(v, '') <> '' and v <> 'latest'`) // "latest": Update now to the newest build, never an old one
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	needed := map[string]bool{}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return nil, err
		}
		needed[v] = true
	}
	return needed, rows.Err()
}

// deleteAgentBuild removes an agent build, the tray build of the same version and platform, their files, and the
// build's rollout.
func (m *module) deleteAgentBuild(ctx context.Context, b agentBuild) error {
	rows, err := m.a.DB.Query(ctx, `delete from agent_releases where component in ('agent', 'tray') and version = $1 and os = $2 and arch = $3
		returning storage_key`, b.Version, b.OS, b.Arch)
	if err != nil {
		return err
	}
	var keys []string
	for rows.Next() {
		var key string
		if rows.Scan(&key) == nil {
			keys = append(keys, key)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	for _, key := range keys {
		_ = os.Remove(filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(key)))
	}
	_, err = m.a.DB.Exec(ctx, `delete from agent_rollouts where version = $1 and os = $2 and arch = $3`, b.Version, b.OS, b.Arch)
	return err
}

// markSuperseded sets superseded_by on each release of the overview: the newer version every device is offered
// instead, or nil.
func markSuperseded(releases []map[string]any) {
	builds := make([]agentBuild, 0, len(releases))
	for _, r := range releases {
		b := agentBuild{}
		b.ID, _ = r["id"].(int64)
		b.Version, _ = r["version"].(string)
		b.OS, _ = r["os"].(string)
		b.Arch, _ = r["arch"].(string)
		b.Active, _ = r["active"].(bool)
		if ro, ok := r["rollout"].(map[string]any); ok {
			b.Stage, _ = ro["stage"].(string)
			b.State, _ = ro["state"].(string)
		}
		builds = append(builds, b)
	}
	by := supersededBy(builds)
	for i, r := range releases {
		r["superseded_by"] = nz(by[builds[i].ID])
	}
}

// devicesBehind lists what approved devices run that is older than the newest build of their platform, as
// "version/os/arch" keys (see versionKeySQL). Devices that never reported a version are not among them.
func (m *module) devicesBehind(ctx context.Context) ([]string, error) {
	rows, err := m.a.QueryMaps(ctx, `select distinct d.agent_version as version, d.os_family as os, `+versionKeyArch+` as arch
		from devices d where d.approval = 'approved' and coalesce(d.agent_version, '') <> ''`)
	if err != nil {
		return nil, err
	}
	newest, behind := map[string]string{}, []string{}
	for _, row := range rows {
		version, _ := row["version"].(string)
		os, _ := row["os"].(string)
		arch, _ := row["arch"].(string)
		platform := os + "/" + arch
		if _, ok := newest[platform]; !ok {
			newest[platform] = m.newestRelease(ctx, os, arch)
		}
		if top := newest[platform]; top != "" && cmpVersion(version, top) < 0 {
			behind = append(behind, version+"/"+platform)
		}
	}
	return behind, nil
}

const (
	versionKeyArch = `coalesce(nullif(d.arch, ''), 'x86_64')`
	versionKeySQL  = `(d.agent_version || '/' || d.os_family || '/' || ` + versionKeyArch + `)`
)

// GET /rmm/agent-updates/devices?version=&behind=&os=&arch=&client_id=&limit=&offset=: the approved devices that run a
// version ("unknown": that never reported one), or with behind=true those that run any version older than the newest
// build of their platform. Online ones first, each with what the server intends for its agent (as on the device page).
func (m *module) listDevicesOnVersion(w http.ResponseWriter, r *http.Request) error {
	version := strings.TrimSpace(r.URL.Query().Get("version"))
	where, args := []string{"d.approval = 'approved'"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	switch {
	case r.URL.Query().Get("behind") == "true":
		behind, err := m.devicesBehind(r.Context())
		if err != nil {
			return err
		}
		add(versionKeySQL+" = any(?)", behind)
	case version == "unknown":
		where = append(where, "coalesce(d.agent_version, '') = ''")
	case version != "":
		add("d.agent_version = ?", version)
	default:
		return httpx.BadRequest("version or behind=true is required")
	}
	if v := r.URL.Query().Get("os"); v != "" {
		add("d.os_family = ?", v)
	}
	if v := r.URL.Query().Get("arch"); v != "" {
		add(versionKeyArch+" = ?", v)
	}
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("d.client_id = ?", v)
	}
	where = append(where, access.FilterArgs(r, "d.client_id", &args, false))
	cond := " where " + strings.Join(where, " and ")
	ctx := r.Context()
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from devices d`+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(ctx, `select d.id, coalesce(d.display_name, d.hostname) as name, d.client_id, d.online, d.last_seen_at, d.agent_version,
			(select c.name from clients c where c.id = d.client_id) as client_name
		from devices d`+cond+` order by d.online desc, lower(coalesce(d.display_name, d.hostname)), d.id
		limit `+strconv.Itoa(httpx.QInt(r, "limit", 25, 1, 100))+` offset `+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	for _, it := range items {
		if id, ok := it["id"].(int64); ok {
			it["agent_update"] = m.deviceUpdateState(ctx, id)
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}
