package rmm

// Device folder API (docs/api/rmm.md, "Device folders"): the folder trees, ordered policies per level, moving
// devices, where new devices land, and the default structure new clients get.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/httpx"
	"kajigger/internal/jit"
)

const (
	maxFolderName     = 100
	maxFolderDepth    = 8 // folders below a client root
	maxLevelPolicies  = 20
	maxTemplateFolder = 100
)

// autoClasses are the device classes a folder can take new devices of.
var autoClasses = map[string]bool{"windows_workstation": true, "windows_server": true, "linux": true, "macos": true}

func (m *module) mountFolders(r chi.Router) {
	h := httpx.H
	r.Get("/device-folders", h(m.listFolders))
	r.Post("/device-folders", h(m.createFolder))
	r.Patch("/device-folders/{id}", h(m.updateFolder))
	r.Delete("/device-folders/{id}", h(m.deleteFolder))
	r.Post("/device-folders/{id}/devices", h(m.moveDevicesToFolder))
	r.Get("/folder-template", h(m.getFolderTemplate))
	r.Put("/folder-template", h(m.putFolderTemplate))
	r.Post("/folder-template/apply", h(m.applyFolderTemplate))
}

func isUniqueViolation(err error) bool {
	var pg *pgconn.PgError
	return errors.As(err, &pg) && pg.Code == "23505"
}

func jsonUnmarshal(raw []byte, v any) error { return json.Unmarshal(raw, v) }

func nilIfZero(v int64) any {
	if v == 0 {
		return nil
	}
	return v
}

// folderPolicyList is the policies of a level as JSON, top first.
const folderPolicyList = `coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'device_class', p.device_class,
	'enabled', p.enabled) order by fp.position, p.id) from folder_policies fp join policies p on p.id = fp.policy_id where fp.folder_id = f.id), '[]')`

// GET /rmm/device-folders?client_id=: the global root and every client's folders (or one client's), each with its
// ordered policies and how many devices sit directly in it.
func (m *module) listFolders(w http.ResponseWriter, r *http.Request) error {
	args := []any{}
	where := []string{"(f.kind = 'global' or c.archived_at is null)", access.FilterArgs(r, "f.client_id", &args, true)}
	if cid, ok := httpx.QInt64(r, "client_id"); ok && cid > 0 {
		args = append(args, cid)
		where = append(where, fmt.Sprintf("(f.client_id is null or f.client_id = $%d)", len(args)))
	}
	items, err := m.a.QueryMaps(r.Context(), `select f.id, f.client_id, c.name as client_name, f.parent_id, f.kind,
			case when f.kind = 'global' then '`+globalFolderName+`' when f.kind = 'client' then c.name else f.name end as name,
			f.position, f.replace_inherited, f.auto_classes, `+folderPolicyList+` as policies,
			(select count(*) from devices d where d.approval = 'approved' and `+deviceFolderSQL+` = f.id) as devices
		from device_folders f left join clients c on c.id = f.client_id
		where `+strings.Join(where, " and ")+`
		order by f.kind = 'global' desc, lower(c.name), f.client_id, f.position, lower(f.name), f.id`, args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// folderInput is a folder as created or changed. Absent fields stay as they are.
type folderInput struct {
	ParentID         *int64    `json:"parent_id"`
	Name             *string   `json:"name"`
	Position         *int      `json:"position"`
	ReplaceInherited *bool     `json:"replace_inherited"`
	AutoClasses      *[]string `json:"auto_classes"`
	PolicyIDs        *[]int64  `json:"policy_ids"`
}

func cleanFolderName(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", httpx.BadRequest("name is required")
	}
	if len([]rune(s)) > maxFolderName {
		return "", httpx.BadRequest(fmt.Sprintf("a folder name can be at most %d characters", maxFolderName))
	}
	return s, nil
}

func cleanAutoClasses(in []string) ([]string, error) {
	out := []string{}
	for _, c := range in {
		if !autoClasses[c] {
			return nil, httpx.BadRequest("auto_classes can hold windows_workstation, windows_server, linux, and macos")
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out, nil
}

// folderRow is what the handlers need to know about a folder.
type folderRow struct {
	ID       int64
	ClientID *int64
	ParentID *int64
	Kind     string
}

func (m *module) loadFolder(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}, id int64) (*folderRow, error) {
	var f folderRow
	err := q.QueryRow(ctx, `select id, client_id, parent_id, kind from device_folders where id = $1`, id).Scan(&f.ID, &f.ClientID, &f.ParentID, &f.Kind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("folder")
	}
	return &f, err
}

// setLevelPolicies replaces a level's ordered policy list.
func setLevelPolicies(ctx context.Context, tx pgx.Tx, folderID int64, ids []int64) error {
	if len(ids) > maxLevelPolicies {
		return httpx.BadRequest(fmt.Sprintf("a folder can have at most %d policies", maxLevelPolicies))
	}
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			return httpx.BadRequest("a policy can be listed only once per folder")
		}
		seen[id] = true
	}
	var n int
	if err := tx.QueryRow(ctx, `select count(*) from policies where id = any($1)`, ids).Scan(&n); err != nil {
		return err
	}
	if n != len(ids) {
		return httpx.BadRequest("one of the policies does not exist")
	}
	if _, err := tx.Exec(ctx, `delete from folder_policies where folder_id = $1`, folderID); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `insert into folder_policies(folder_id, policy_id, position)
		select $1, x.id, x.ord - 1 from unnest($2::bigint[]) with ordinality as x(id, ord)`, folderID, ids)
	return err
}

// folderTreeLock serializes changes to folder trees, so two moves that each look fine cannot together make a loop.
const folderTreeLock = `select pg_advisory_xact_lock(hashtext('kajigger:folder-tree'))`

// POST /rmm/device-folders {parent_id, name, replace_inherited?, auto_classes?, policy_ids?}
func (m *module) createFolder(w http.ResponseWriter, r *http.Request) error {
	var in folderInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.ParentID == nil {
		return httpx.BadRequest("parent_id is required (the client root or another folder)")
	}
	name, err := cleanFolderName(deref(in.Name))
	if err != nil {
		return err
	}
	classes := []string{}
	if in.AutoClasses != nil {
		if classes, err = cleanAutoClasses(*in.AutoClasses); err != nil {
			return err
		}
	}
	ctx := r.Context()
	var id int64
	var clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, folderTreeLock); err != nil {
			return err
		}
		parent, err := m.loadFolder(ctx, tx, *in.ParentID)
		if err != nil {
			return err
		}
		if parent.Kind == "global" {
			return httpx.BadRequest("folders belong to a client: create it under a client")
		}
		clientID = *parent.ClientID
		if err := access.Allowed(r, &clientID, false); err != nil {
			return err
		}
		if depth, err := folderDepth(ctx, tx, parent.ID); err != nil {
			return err
		} else if depth+1 > maxFolderDepth {
			return httpx.BadRequest(fmt.Sprintf("folders can be at most %d levels deep", maxFolderDepth))
		}
		err = tx.QueryRow(ctx, `insert into device_folders(client_id, parent_id, kind, name, position, replace_inherited, auto_classes)
			values($1, $2, 'folder', $3, coalesce($4, (select coalesce(max(position) + 1, 0) from device_folders where parent_id = $2)), coalesce($5, false), $6)
			returning id`, clientID, parent.ID, name, in.Position, in.ReplaceInherited, classes).Scan(&id)
		if isUniqueViolation(err) {
			return httpx.Conflict("a folder with that name already exists here")
		}
		if err != nil {
			return err
		}
		if in.PolicyIDs != nil {
			return setLevelPolicies(ctx, tx, id, *in.PolicyIDs)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "create", "device_folder", id, clientID, name)
	if in.PolicyIDs != nil && len(*in.PolicyIDs) > 0 {
		m.policyLayoutChanged(ctx)
	}
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

// folderDepth counts the folders from a folder up to its client root (a client root is 0).
func folderDepth(ctx context.Context, tx pgx.Tx, id int64) (int, error) {
	var n int
	err := tx.QueryRow(ctx, `with recursive up as (select id, parent_id, kind from device_folders where id = $1
		union all select f.id, f.parent_id, f.kind from device_folders f join up on f.id = up.parent_id)
		select count(*) filter (where kind = 'folder') from up`, id).Scan(&n)
	return n, err
}

// PATCH /rmm/device-folders/{id} {name?, parent_id?, position?, replace_inherited?, auto_classes?, policy_ids?}
func (m *module) updateFolder(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in folderInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	var clientID *int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, folderTreeLock); err != nil {
			return err
		}
		f, err := m.loadFolder(ctx, tx, id)
		if err != nil {
			return err
		}
		clientID = f.ClientID
		if f.Kind == "global" {
			// The global root is shared by every client: technicians limited to some clients cannot change it.
			if access.Limited(r) {
				return httpx.Forbidden("only technicians with every client can change the policies for all clients")
			}
			if in.Name != nil || in.ParentID != nil || in.Position != nil || in.ReplaceInherited != nil || in.AutoClasses != nil {
				return httpx.BadRequest("the global level has only a policy list")
			}
		}
		if f.Kind == "client" && (in.Name != nil || in.ParentID != nil || in.Position != nil || in.AutoClasses != nil) {
			return httpx.BadRequest("a client's root folder has only a policy list and the replace-inherited setting")
		}
		if in.Name != nil {
			name, err := cleanFolderName(*in.Name)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update device_folders set name = $2, updated_at = now() where id = $1`, id, name); err != nil {
				if isUniqueViolation(err) {
					return httpx.Conflict("a folder with that name already exists here")
				}
				return err
			}
		}
		if in.ParentID != nil && (f.ParentID == nil || *in.ParentID != *f.ParentID) {
			parent, err := m.loadFolder(ctx, tx, *in.ParentID)
			if err != nil {
				return err
			}
			if parent.ClientID == nil || *parent.ClientID != *f.ClientID {
				return httpx.BadRequest("a folder can move only within its client")
			}
			var loop bool
			if err := tx.QueryRow(ctx, `with recursive down as (select id from device_folders where id = $1
				union all select c.id from device_folders c join down on c.parent_id = down.id)
				select exists(select 1 from down where id = $2)`, id, parent.ID).Scan(&loop); err != nil {
				return err
			}
			if loop {
				return httpx.BadRequest("a folder cannot move into itself or one of its subfolders")
			}
			var below int
			if err := tx.QueryRow(ctx, `with recursive down as (select id, 0 as d from device_folders where id = $1
				union all select c.id, down.d + 1 from device_folders c join down on c.parent_id = down.id) select max(d) from down`, id).Scan(&below); err != nil {
				return err
			}
			depth, err := folderDepth(ctx, tx, parent.ID)
			if err != nil {
				return err
			}
			if depth+1+below > maxFolderDepth {
				return httpx.BadRequest(fmt.Sprintf("folders can be at most %d levels deep", maxFolderDepth))
			}
			if _, err := tx.Exec(ctx, `update device_folders set parent_id = $2, position = (select coalesce(max(position) + 1, 0)
				from device_folders where parent_id = $2), updated_at = now() where id = $1`, id, parent.ID); err != nil {
				if isUniqueViolation(err) {
					return httpx.Conflict("a folder with that name already exists there")
				}
				return err
			}
			// Admin access rules and guardrails can be scoped to a folder: the devices under it are marked
			// (review W1T3d3-L3).
			if err := jit.MarkFolderDevices(ctx, tx, id); err != nil {
				return err
			}
		}
		if in.Position != nil {
			// Move to that place among its siblings; the others keep their order.
			if _, err := tx.Exec(ctx, `with s as (select id, row_number() over (order by position, lower(name), id) - 1 as pos
					from device_folders where parent_id = (select parent_id from device_folders where id = $1) and id <> $1),
				n as (select id, case when pos >= $2 then pos + 1 else pos end as pos from s union all select $1, $2)
				update device_folders f set position = n.pos from n where f.id = n.id`, id, max(*in.Position, 0)); err != nil {
				return err
			}
		}
		if in.ReplaceInherited != nil {
			if _, err := tx.Exec(ctx, `update device_folders set replace_inherited = $2, updated_at = now() where id = $1`, id, *in.ReplaceInherited); err != nil {
				return err
			}
		}
		if in.AutoClasses != nil {
			classes, err := cleanAutoClasses(*in.AutoClasses)
			if err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `update device_folders set auto_classes = $2, updated_at = now() where id = $1`, id, classes); err != nil {
				return err
			}
		}
		if in.PolicyIDs != nil {
			return setLevelPolicies(ctx, tx, id, *in.PolicyIDs)
		}
		return nil
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "device_folder", id, deref64(clientID), m.folderPath(ctx, id))
	if in.PolicyIDs != nil || in.ReplaceInherited != nil || in.ParentID != nil {
		m.policyLayoutChanged(ctx)
	}
	httpx.OK(w, map[string]any{"id": id})
	return nil
}

// DELETE /rmm/device-folders/{id}: its devices move up to the parent folder. A folder with subfolders is refused.
func (m *module) deleteFolder(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	path := m.folderPath(ctx, id)
	var clientID *int64
	var moved int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, folderTreeLock); err != nil {
			return err
		}
		f, err := m.loadFolder(ctx, tx, id)
		if err != nil {
			return err
		}
		clientID = f.ClientID
		if f.Kind != "folder" {
			return httpx.BadRequest("the global level and client roots cannot be deleted")
		}
		var subs int
		if err := tx.QueryRow(ctx, `select count(*) from device_folders where parent_id = $1`, id).Scan(&subs); err != nil {
			return err
		}
		if subs > 0 {
			return httpx.Conflict("this folder has subfolders; move or delete them first")
		}
		if err := jit.MarkFolderDevices(ctx, tx, id); err != nil { // they move up (review W1T3d3-L3)
			return err
		}
		tag, err := tx.Exec(ctx, `update devices set folder_id = $2, updated_at = now() where folder_id = $1`, id, *f.ParentID)
		if err != nil {
			return err
		}
		moved = tag.RowsAffected()
		if _, err := tx.Exec(ctx, `update enrollment_tokens set folder_id = $2 where folder_id = $1`, id, *f.ParentID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from device_folders where id = $1`, id)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "delete", "device_folder", id, deref64(clientID), fmt.Sprintf("%s (%d devices moved up)", path, moved))
	m.policyLayoutChanged(ctx)
	httpx.OK(w, map[string]any{"ok": true, "devices_moved": moved})
	return nil
}

// POST /rmm/device-folders/{id}/devices {device_ids}: move devices into the folder (they must belong to its client).
func (m *module) moveDevicesToFolder(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		DeviceIDs []int64 `json:"device_ids"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if len(in.DeviceIDs) == 0 || len(in.DeviceIDs) > 1000 {
		return httpx.BadRequest("device_ids must list 1 to 1000 devices")
	}
	ctx := r.Context()
	f, err := m.loadFolder(ctx, m.a.DB, id)
	if err != nil {
		return err
	}
	if f.Kind == "global" {
		return httpx.BadRequest("devices sit in a client's folders, not in the global level")
	}
	var other int
	if err := m.a.DB.QueryRow(ctx, `select count(*) from devices where id = any($1) and client_id <> $2`, in.DeviceIDs, *f.ClientID).Scan(&other); err != nil {
		return err
	}
	if other > 0 {
		return httpx.BadRequest("every device must belong to the folder's client")
	}
	var tag pgconn.CommandTag
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if tag, err = tx.Exec(ctx, `update devices set folder_id = $2, updated_at = now() where id = any($1) and folder_id is distinct from $2`,
			in.DeviceIDs, id); err != nil {
			return err
		}
		return jit.MarkDevices(ctx, tx, in.DeviceIDs) // review W1T3d3-L3
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "device_folder", id, *f.ClientID, fmt.Sprintf("Moved %d device(s) into %s", tag.RowsAffected(), m.folderPath(ctx, id)))
	m.devicesMoved(ctx, in.DeviceIDs)
	httpx.OK(w, map[string]any{"ok": true, "moved": tag.RowsAffected()})
	return nil
}

// ---------------------------------------------------------------- helpers used by device handlers

// policyLayoutChanged sends every connected agent its policy again after folders or their policy lists changed, and
// rebuilds the admin access bundles a folder change marked.
func (m *module) policyLayoutChanged(ctx context.Context) {
	jit.SyncMarked()
	m.policies.clear()
	m.refreshPolicies()
	m.reconcileGhost(context.WithoutCancel(ctx), 0) // open Ghost Shell workspaces keep only what the policies allow now
}

// devicesMoved sends moved devices their new policy, and their admin access bundles (marked with the move).
func (m *module) devicesMoved(ctx context.Context, ids []int64) {
	jit.SyncMarked()
	m.policies.clear()
	for _, id := range ids {
		if c := m.hub.get(id); c != nil {
			m.pushPolicy(ctx, c)
			m.pushSigning(ctx, c) // the policy decides whether the device trusts the signing certificate
			m.considerUpdate(ctx, c)
		}
		m.reconcileGhost(ctx, id)
	}
}

// moveDevice puts one device into a folder of its client (the bulk "move_folder" action).
func (m *module) moveDevice(ctx context.Context, deviceID, folderID int64) error {
	if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// The device's client is read under its row lock, so a move to another client at the same time cannot leave it
		// in a folder of the client it left (review W1P3-N4). FOR NO KEY UPDATE, as strong as the update below and no
		// stronger: it waits for a client change, and does not block a JIT insert for the device, which may hold the
		// broker row that marking the device waits for (review W1M-L1).
		var clientID int64
		if err := tx.QueryRow(ctx, `select client_id from devices where id = $1 for no key update`, deviceID).Scan(&clientID); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return errors.New("device not found")
			}
			return err
		}
		if err := m.checkDeviceFolder(ctx, clientID, folderID); err != nil {
			// Per device: in a bulk move, devices of other clients fail while the folder's own move.
			return errors.New("that folder belongs to another client")
		}
		if _, err := tx.Exec(ctx, `update devices set folder_id = $2, updated_at = now() where id = $1`, deviceID, folderID); err != nil {
			return err
		}
		return jit.MarkDevices(ctx, tx, []int64{deviceID}) // review W1T3d3-L3
	}); err != nil {
		return err
	}
	m.devicesMoved(ctx, []int64{deviceID})
	return nil
}

// checkDeviceFolder refuses a folder that is not one of the client's (its root or a folder under it).
func (m *module) checkDeviceFolder(ctx context.Context, clientID, folderID int64) error {
	var ok bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from device_folders where id = $1 and client_id = $2)`, folderID, clientID).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return httpx.BadRequest("that folder does not belong to the device's client")
	}
	return nil
}

// folderPath names a folder for messages: "All clients", "Client", or "Client › Folder › Subfolder".
func (m *module) folderPath(ctx context.Context, folderID int64) string {
	levels, err := m.folderLevels(ctx, folderID)
	if err != nil || len(levels) == 0 {
		return ""
	}
	var parts []string
	for _, l := range levels {
		if l.Kind != "global" {
			parts = append(parts, l.Name)
		}
	}
	if len(parts) == 0 {
		return globalFolderName
	}
	return strings.Join(parts, " › ")
}

// placeFolder is where a new device of a class lands in a client: the deepest folder that takes the class (the first
// in tree order among equals), else the client root. It also creates the root if the client somehow has none.
func (m *module) placeFolder(ctx context.Context, clientID int64, class string) (int64, error) {
	var id int64
	err := m.a.DB.QueryRow(ctx, `with recursive t as (
			select f.id, 0 as depth, array[]::int[] as path from device_folders f where f.client_id = $1 and f.kind = 'client'
			union all
			select c.id, t.depth + 1, t.path || c.position from device_folders c join t on c.parent_id = t.id where t.depth < 50)
		select coalesce(
			(select t.id from t join device_folders f on f.id = t.id where $2 = any(f.auto_classes) order by t.depth desc, t.path, t.id limit 1),
			(select id from t where depth = 0))`, clientID, class).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && id == 0) {
		if _, err := m.a.DB.Exec(ctx, `select apply_folder_template($1)`, clientID); err != nil {
			return 0, err
		}
		return m.placeFolder(ctx, clientID, class)
	}
	return id, err
}

// placeDevice is where an existing device lands in a client (moving to another client, or the template's
// "place devices" option).
func (m *module) placeDevice(ctx context.Context, clientID, deviceID int64) (int64, error) {
	var class string
	if err := m.a.DB.QueryRow(ctx, `select `+deviceClassSQL+` from devices d where d.id = $1`, deviceID).Scan(&class); err != nil {
		return 0, err
	}
	return m.placeFolder(ctx, clientID, class)
}

// policyReach lists the folders and device classes a policy applies to, among those devices sit in, for the
// devices list's policy_id filter and the policies list's device counts.
func (m *module) policyReach(ctx context.Context, policyID int64) ([]int64, []string, error) {
	counts, err := m.policyDeviceCounts(ctx, false)
	if err != nil {
		return nil, nil, err
	}
	folders, classes := []int64{}, []string{}
	for _, k := range counts.reach[policyID] {
		folders = append(folders, k.folder)
		classes = append(classes, k.class)
	}
	return folders, classes, nil
}

type stackKey struct {
	folder int64
	class  string
}

type policyCounts struct {
	devices map[int64]int64      // policy id -> devices it applies to
	reach   map[int64][]stackKey // policy id -> folder and class pairs it applies to
}

// policyDeviceCounts works out, for every policy, which devices it applies to. Devices sharing a folder and class
// share a stack, so this resolves each pair once. approvedOnly counts approved devices only.
func (m *module) policyDeviceCounts(ctx context.Context, approvedOnly bool) (*policyCounts, error) {
	rows, err := m.a.DB.Query(ctx, `select `+deviceFolderSQL+` as folder, `+deviceClassSQL+` as class, count(*)
		from devices d where (not $1 or d.approval = 'approved') group by 1, 2`, approvedOnly)
	if err != nil {
		return nil, err
	}
	type pair struct {
		k stackKey
		n int64
	}
	var pairs []pair
	for rows.Next() {
		var p pair
		var folder *int64
		if err := rows.Scan(&folder, &p.k.class, &p.n); err != nil {
			rows.Close()
			return nil, err
		}
		p.k.folder = deref64(folder)
		pairs = append(pairs, p)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := &policyCounts{devices: map[int64]int64{}, reach: map[int64][]stackKey{}}
	levels := map[int64][]folderLevel{}
	for _, p := range pairs {
		lv, ok := levels[p.k.folder]
		if !ok {
			if lv, err = m.folderLevels(ctx, p.k.folder); err != nil {
				return nil, err
			}
			levels[p.k.folder] = lv
		}
		for _, l := range stackLayers(lv, p.k.class) {
			if l.Applied {
				out.devices[l.PolicyID] += p.n
				out.reach[l.PolicyID] = append(out.reach[l.PolicyID], p.k)
			}
		}
	}
	return out, nil
}

// ---------------------------------------------------------------- default structure (Settings > Device folders)

// templateFolder is one folder of the default structure, with its subfolders.
type templateFolder struct {
	ID               int64            `json:"id,omitempty"`
	Name             string           `json:"name"`
	ReplaceInherited bool             `json:"replace_inherited"`
	AutoClasses      []string         `json:"auto_classes"`
	PolicyIDs        []int64          `json:"policy_ids"`
	Policies         []levelPolicy    `json:"policies,omitempty"`
	Children         []templateFolder `json:"children"`
}

// GET /rmm/folder-template: the default structure as a tree.
func (m *module) getFolderTemplate(w http.ResponseWriter, r *http.Request) error {
	tree, err := m.loadFolderTemplate(r.Context())
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"folders": tree})
	return nil
}

func (m *module) loadFolderTemplate(ctx context.Context) ([]templateFolder, error) {
	rows, err := m.a.DB.Query(ctx, `select t.id, t.parent_id, t.name, t.replace_inherited, t.auto_classes,
			coalesce((select jsonb_agg(jsonb_build_object('id', p.id, 'name', p.name, 'device_class', p.device_class, 'enabled', p.enabled)
				order by tp.position, p.id) from folder_template_policies tp join policies p on p.id = tp.policy_id where tp.template_id = t.id), '[]')
		from folder_template t order by t.position, lower(t.name), t.id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type node struct {
		f      templateFolder
		parent int64
	}
	var nodes []node
	for rows.Next() {
		var n node
		var parent *int64
		var raw []byte
		if err := rows.Scan(&n.f.ID, &parent, &n.f.Name, &n.f.ReplaceInherited, &n.f.AutoClasses, &raw); err != nil {
			return nil, err
		}
		if err := jsonUnmarshal(raw, &n.f.Policies); err != nil {
			return nil, err
		}
		n.f.PolicyIDs = []int64{}
		for _, p := range n.f.Policies {
			n.f.PolicyIDs = append(n.f.PolicyIDs, p.ID)
		}
		if n.f.AutoClasses == nil {
			n.f.AutoClasses = []string{}
		}
		n.parent = deref64(parent)
		nodes = append(nodes, n)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var build func(parent int64, depth int) []templateFolder
	build = func(parent int64, depth int) []templateFolder {
		out := []templateFolder{}
		if depth > maxFolderDepth {
			return out
		}
		for _, n := range nodes {
			if n.parent == parent {
				f := n.f
				f.Children = build(f.ID, depth+1)
				out = append(out, f)
			}
		}
		return out
	}
	return build(0, 1), nil
}

// PUT /rmm/folder-template {folders: [{name, replace_inherited, auto_classes, policy_ids, children}]}: replaces the
// default structure. Clients that already exist keep their folders until the template is applied to them.
func (m *module) putFolderTemplate(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Folders []templateFolder `json:"folders"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	count := 0
	var check func(fs []templateFolder, depth int) error
	check = func(fs []templateFolder, depth int) error {
		if depth > maxFolderDepth {
			return httpx.BadRequest(fmt.Sprintf("folders can be at most %d levels deep", maxFolderDepth))
		}
		names := map[string]bool{}
		for i := range fs {
			count++
			name, err := cleanFolderName(fs[i].Name)
			if err != nil {
				return err
			}
			if names[strings.ToLower(name)] {
				return httpx.BadRequest(fmt.Sprintf("two folders named %q sit side by side", name))
			}
			names[strings.ToLower(name)] = true
			fs[i].Name = name
			if fs[i].AutoClasses, err = cleanAutoClasses(fs[i].AutoClasses); err != nil {
				return err
			}
			if len(fs[i].PolicyIDs) > maxLevelPolicies {
				return httpx.BadRequest(fmt.Sprintf("a folder can have at most %d policies", maxLevelPolicies))
			}
			if err := check(fs[i].Children, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	if err := check(in.Folders, 1); err != nil {
		return err
	}
	if count > maxTemplateFolder {
		return httpx.BadRequest(fmt.Sprintf("the default structure can have at most %d folders", maxTemplateFolder))
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `delete from folder_template`); err != nil {
			return err
		}
		var save func(fs []templateFolder, parent *int64) error
		save = func(fs []templateFolder, parent *int64) error {
			for i, f := range fs {
				var id int64
				if err := tx.QueryRow(ctx, `insert into folder_template(parent_id, name, position, replace_inherited, auto_classes)
					values($1,$2,$3,$4,$5) returning id`, parent, f.Name, i, f.ReplaceInherited, f.AutoClasses).Scan(&id); err != nil {
					return err
				}
				if len(f.PolicyIDs) > 0 {
					tag, err := tx.Exec(ctx, `insert into folder_template_policies(template_id, policy_id, position)
						select $1, x.id, min(x.ord) - 1 from unnest($2::bigint[]) with ordinality as x(id, ord) join policies p on p.id = x.id group by x.id`, id, f.PolicyIDs)
					if err != nil {
						return err
					}
					if int(tag.RowsAffected()) != len(slices.Compact(slices.Sorted(slices.Values(f.PolicyIDs)))) {
						return httpx.BadRequest("one of the policies does not exist")
					}
				}
				if err := save(f.Children, &id); err != nil {
					return err
				}
			}
			return nil
		}
		return save(in.Folders, nil)
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "folder_template", "", 0, fmt.Sprintf("Default device folders: %d folder(s)", count))
	tree, err := m.loadFolderTemplate(ctx)
	if err != nil {
		return err
	}
	httpx.OK(w, map[string]any{"folders": tree})
	return nil
}

// POST /rmm/folder-template/apply {client_ids?, place_devices?}: gives clients (all active ones when client_ids is
// empty) the template folders they do not have yet. place_devices also moves devices that sit in a client's root
// into the folder a new device of their class would get.
func (m *module) applyFolderTemplate(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		ClientIDs    []int64 `json:"client_ids"`
		PlaceDevices bool    `json:"place_devices"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	ids := in.ClientIDs
	if len(ids) == 0 {
		rows, err := m.a.DB.Query(ctx, `select id from clients where archived_at is null order by id`)
		if err != nil {
			return err
		}
		if ids, err = pgx.CollectRows(rows, pgx.RowTo[int64]); err != nil {
			return err
		}
	}
	var created, placed int64
	for _, cid := range ids {
		var n int64
		if err := m.a.DB.QueryRow(ctx, `select apply_folder_template($1) from clients where id = $1`, cid).Scan(&n); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return httpx.BadRequest(fmt.Sprintf("client %d does not exist", cid))
			}
			return err
		}
		created += n
		if !in.PlaceDevices {
			continue
		}
		rows, err := m.a.DB.Query(ctx, `select d.id, `+deviceClassSQL+` from devices d
			where d.client_id = $1 and (d.folder_id is null or d.folder_id = (select id from device_folders where client_id = $1 and kind = 'client'))`, cid)
		if err != nil {
			return err
		}
		type dc struct {
			id    int64
			class string
		}
		var devs []dc
		for rows.Next() {
			var d dc
			if err := rows.Scan(&d.id, &d.class); err != nil {
				rows.Close()
				return err
			}
			devs = append(devs, d)
		}
		rows.Close()
		for _, d := range devs {
			fid, err := m.placeFolder(ctx, cid, d.class)
			if err != nil {
				return err
			}
			var tag pgconn.CommandTag
			if err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
				var err error
				if tag, err = tx.Exec(ctx, `update devices set folder_id = $2, updated_at = now() where id = $1 and folder_id is distinct from $2`,
					d.id, fid); err != nil || tag.RowsAffected() == 0 {
					return err
				}
				return jit.MarkDevices(ctx, tx, []int64{d.id}) // review W1T3d3-L3
			}); err != nil {
				return err
			}
			placed += tag.RowsAffected()
		}
	}
	m.a.Audit(r, "update", "folder_template", "", 0, fmt.Sprintf("Applied default device folders to %d client(s): %d folder(s) created, %d device(s) placed", len(ids), created, placed))
	if created > 0 || placed > 0 {
		m.policyLayoutChanged(ctx)
	}
	httpx.OK(w, map[string]any{"clients": len(ids), "folders_created": created, "devices_placed": placed})
	return nil
}
