package core

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// ---------------------------------------------------------------- technicians

const userSelect = `select u.id, u.email, u.name, u.role_id, r.name as role_name, r.builtin as role_builtin, r.permissions,
	u.client_access, coalesce(array(select uc.client_id from user_clients uc where uc.user_id = u.id order by 1), '{}') as client_ids,
	u.totp_enabled, u.disabled, u.last_login_at, u.created_at,
	u.password_hash is not null as has_password, u.sso_subject is not null as sso_linked
	from users u join roles r on r.id = u.role_id`

// finishUser adds the derived access level and drops the raw permission list.
func finishUser(row map[string]any) {
	perms := map[string]bool{}
	if list, ok := row["permissions"].([]any); ok {
		for _, p := range list {
			if s, ok := p.(string); ok {
				perms[s] = true
			}
		}
	}
	row["role"] = auth.Level(perms)
	if perms[auth.Admin] {
		row["client_access"] = "all"
	}
	delete(row, "permissions")
}

// publicUserFields are what a technician who is not an administrator sees of the others (assignee pickers): not how
// each account signs in, nor which clients it works with.
var publicUserFields = []string{"id", "name", "email", "role", "role_id", "role_name", "role_builtin", "disabled"}

func (m *module) listUsers(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), userSelect+` order by u.name`)
	if err != nil {
		return err
	}
	admin := auth.From(r.Context()).IsAdmin()
	for i, it := range items {
		finishUser(it)
		if !admin {
			items[i] = publicUser(it)
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

func publicUser(row map[string]any) map[string]any {
	out := make(map[string]any, len(publicUserFields))
	for _, k := range publicUserFields {
		out[k] = row[k]
	}
	return out
}

type userInput struct {
	Name         *string  `json:"name"`
	Email        *string  `json:"email"`
	Password     *string  `json:"password"`
	RoleID       *int64   `json:"role_id"`
	Role         *string  `json:"role"` // a built-in role by key (admin, technician, readonly), for older API callers
	ClientAccess *string  `json:"client_access"`
	ClientIDs    *[]int64 `json:"client_ids"`
	Disabled     *bool    `json:"disabled"`
	ResetTOTP    bool     `json:"reset_totp"`
	UnlinkSSO    bool     `json:"unlink_sso"`
}

// resolveRole turns role_id or a built-in role key into a role id and says whether that role is the administrator's.
func (m *module) resolveRole(ctx context.Context, in *userInput) (int64, bool, error) {
	var id int64
	var builtin *string
	var err error
	switch {
	case in.RoleID != nil:
		err = m.a.DB.QueryRow(ctx, `select id, builtin from roles where id = $1`, *in.RoleID).Scan(&id, &builtin)
	case in.Role != nil:
		err = m.a.DB.QueryRow(ctx, `select id, builtin from roles where builtin = $1`, *in.Role).Scan(&id, &builtin)
	default:
		return 0, false, nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, httpx.BadRequest("that role does not exist")
	}
	return id, builtin != nil && *builtin == "admin", err
}

func (m *module) saveClientAccess(ctx context.Context, tx pgx.Tx, userID int64, in *userInput) error {
	if in.ClientAccess != nil {
		if *in.ClientAccess != "all" && *in.ClientAccess != "selected" {
			return httpx.BadRequest("client_access must be all or selected")
		}
		if _, err := tx.Exec(ctx, `update users set client_access = $2 where id = $1`, userID, *in.ClientAccess); err != nil {
			return err
		}
	}
	if in.ClientIDs != nil {
		if _, err := tx.Exec(ctx, `delete from user_clients where user_id = $1`, userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `insert into user_clients (user_id, client_id)
			select $1, c.id from clients c where c.id = any($2::bigint[]) on conflict do nothing`, userID, *in.ClientIDs); err != nil {
			return err
		}
	}
	return nil
}

func (m *module) createUser(w http.ResponseWriter, r *http.Request) error {
	var in userInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	name, email := strings.TrimSpace(deref(in.Name)), strings.TrimSpace(deref(in.Email))
	if name == "" || !strings.Contains(email, "@") {
		return httpx.BadRequest("name and a valid email are required")
	}
	if in.RoleID == nil && in.Role == nil {
		in.Role = ptr("technician")
	}
	roleID, roleIsAdmin, err := m.resolveRole(r.Context(), &in)
	if err != nil {
		return err
	}
	if roleIsAdmin {
		// A leaked API key must not be able to add an administrator account it then signs in with.
		if err := noAPIKey(auth.From(r.Context())); err != nil {
			return err
		}
	}
	var hash *string
	if pw := deref(in.Password); pw != "" {
		if err := auth.ValidatePassword(pw); err != nil {
			return err
		}
		h, err := auth.HashPassword(pw)
		if err != nil {
			return err
		}
		hash = &h
	} else {
		cfg, err := m.ssoConfig(r.Context())
		if err != nil {
			return err
		}
		if !cfg.Enabled {
			return httpx.BadRequest("a password is required (single sign-on is not set up)")
		}
	}
	tx, err := m.a.DB.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	var id int64
	if err := tx.QueryRow(r.Context(), `insert into users(email, name, password_hash, role_id, preferences) values($1,$2,$3,$4,$5::text::jsonb) returning id`,
		email, name, hash, roleID, newUserPreferences()).Scan(&id); err != nil {
		return err
	}
	if err := m.saveClientAccess(r.Context(), tx, id, &in); err != nil {
		return err
	}
	created, err := userSnapshot(r.Context(), tx, id)
	if err != nil {
		return err
	}
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	m.a.Audit(r, "create", "user", id, 0, fmt.Sprintf("%s (%s): role %s, %s", name, created.Email, created.Role, created.access()))
	httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
	return nil
}

func (m *module) updateUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in userInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Email != nil && strings.TrimSpace(*in.Email) != "" && !strings.Contains(*in.Email, "@") {
		return httpx.BadRequest("enter a valid email")
	}
	me := auth.From(r.Context())
	roleID, roleIsAdmin, err := m.resolveRole(r.Context(), &in)
	if err != nil {
		return err
	}
	resetPassword := in.Password != nil && *in.Password != ""
	resetTOTP, unlinkSSO := in.ResetTOTP, in.UnlinkSSO
	security := resetPassword || resetTOTP || unlinkSSO
	if id == me.ID {
		if (roleID != 0 && !roleIsAdmin) || (in.Disabled != nil && *in.Disabled) {
			return httpx.BadRequest("you cannot remove your own administrator access")
		}
		// Your own password and two-factor change under My account, which asks for the current password.
		if security {
			return httpx.BadRequest("change your own password and two-factor authentication under My account")
		}
	}
	// API keys cannot change account security or hand out administrator access.
	if security || roleIsAdmin {
		if err := noAPIKey(me); err != nil {
			return err
		}
	}
	var hash *string
	if in.Password != nil && *in.Password != "" {
		if err := auth.ValidatePassword(*in.Password); err != nil {
			return err
		}
		h, err := auth.HashPassword(*in.Password)
		if err != nil {
			return err
		}
		hash = &h
	}
	var rid *int64
	if roleID != 0 {
		rid = &roleID
	}
	tx, err := m.a.DB.Begin(r.Context())
	if err != nil {
		return err
	}
	defer tx.Rollback(r.Context())
	before, err := userSnapshot(r.Context(), tx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("user")
	}
	if err != nil {
		return err
	}
	// Single sign-on finds an account that is not linked yet by its email, so changing one is account security too.
	if e := strings.TrimSpace(deref(in.Email)); e != "" && !strings.EqualFold(e, before.Email) {
		if err := noAPIKey(me); err != nil {
			return err
		}
	}
	tag, err := tx.Exec(r.Context(), `update users set
			name = coalesce(nullif(trim($2), ''), name), email = coalesce(nullif(trim($3), ''), email), role_id = coalesce($4, role_id),
			disabled = coalesce($5, disabled), password_hash = coalesce($6, password_hash),
			totp_enabled = case when $7 then false else totp_enabled end,
			totp_secret_enc = case when $7 then null else totp_secret_enc end,
			sso_issuer = case when $8 then null else sso_issuer end,
			sso_subject = case when $8 then null else sso_subject end,
			updated_at = now()
		where id = $1`, id, in.Name, in.Email, rid, in.Disabled, hash, in.ResetTOTP, in.UnlinkSSO)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("user")
	}
	if err := m.saveClientAccess(r.Context(), tx, id, &in); err != nil {
		return err
	}
	after, err := userSnapshot(r.Context(), tx, id)
	if err != nil {
		return err
	}
	if err := tx.Commit(r.Context()); err != nil {
		return err
	}
	// Disabling an account or resetting how it signs in ends everything signed in with the old credentials:
	// sessions and API keys made by whoever had them.
	if (in.Disabled != nil && *in.Disabled) || security {
		_, _ = m.a.DB.Exec(r.Context(), `delete from sessions where user_id = $1 and $1 <> $2`, id, me.ID)
	}
	if security {
		_, _ = m.a.DB.Exec(r.Context(), `delete from api_keys where user_id = $1 and $1 <> $2`, id, me.ID)
	}
	m.a.Audit(r, "update", "user", id, 0, userChangeSummary(before, after, in, resetPassword))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func (m *module) deleteUser(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if id == auth.From(r.Context()).ID {
		return httpx.BadRequest("you cannot delete your own account")
	}
	// Ghost Shell workspaces belong to their technician and go with them (with every recorded change on the devices),
	// so a technician who used Ghost Shell is disabled rather than deleted.
	var ghost bool
	if err := m.a.DB.QueryRow(r.Context(), `select exists (select 1 from ghost_workspaces where user_id = $1)`, id).Scan(&ghost); err != nil {
		return err
	}
	if ghost {
		return httpx.Conflict("this technician has Ghost Shell history, which deleting would erase; disable the account instead")
	}
	tag, err := m.a.DB.Exec(r.Context(), `delete from users where id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return httpx.NotFound("user")
	}
	m.a.Audit(r, "delete", "user", id, 0, "Deleted user")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// ---------------------------------------------------------------- roles

func (m *module) listRoles(w http.ResponseWriter, r *http.Request) error {
	items, err := m.a.QueryMaps(r.Context(), `select r.id, r.name, r.description, r.permissions, r.builtin, r.updated_at,
		(select count(*) from users u where u.role_id = r.id) as users
		from roles r order by case r.builtin when 'admin' then 0 when 'technician' then 1 when 'readonly' then 2 else 3 end, lower(r.name)`)
	if err != nil {
		return err
	}
	for _, it := range items {
		perms := map[string]bool{}
		if list, ok := it["permissions"].([]any); ok {
			for _, p := range list {
				if s, ok := p.(string); ok {
					perms[s] = true
				}
			}
		}
		it["level"] = auth.Level(perms)
	}
	httpx.OK(w, map[string]any{"items": items, "total": len(items), "permissions": auth.Permissions})
	return nil
}

func (m *module) saveRole(w http.ResponseWriter, r *http.Request) error {
	var id int64
	if chi.URLParam(r, "id") != "" {
		v, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		id = v
	}
	var in struct {
		Name        *string   `json:"name"`
		Description *string   `json:"description"`
		Permissions *[]string `json:"permissions"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Permissions != nil {
		clean := []string{}
		for _, p := range *in.Permissions {
			if !auth.KnownPermission(p) {
				return httpx.BadRequest("unknown permission: " + p)
			}
			if !slices.Contains(clean, p) {
				clean = append(clean, p)
			}
		}
		if slices.Contains(clean, auth.Admin) {
			return httpx.BadRequest("only the Administrator role has the administrator permission")
		}
		in.Permissions = &clean
	}
	if id == 0 {
		name := strings.TrimSpace(deref(in.Name))
		if name == "" {
			return httpx.BadRequest("name is required")
		}
		perms := []string{}
		if in.Permissions != nil {
			perms = *in.Permissions
		}
		if err := m.a.DB.QueryRow(r.Context(), `insert into roles (name, description, permissions) values ($1, nullif(trim($2), ''), $3) returning id`,
			name, deref(in.Description), perms).Scan(&id); err != nil {
			return err
		}
		m.a.Audit(r, "create", "role", id, 0, fmt.Sprintf("%s: permissions %s", name, permList(perms)))
		httpx.JSON(w, http.StatusCreated, map[string]any{"id": id})
		return nil
	}
	var builtin *string
	var oldName string
	var oldPerms []string
	if err := m.a.DB.QueryRow(r.Context(), `select builtin, name, permissions from roles where id = $1`, id).Scan(&builtin, &oldName, &oldPerms); err != nil {
		return err
	}
	if builtin != nil && *builtin == "admin" && in.Permissions != nil {
		return httpx.BadRequest("the Administrator role always has every permission")
	}
	if in.Name != nil && strings.TrimSpace(*in.Name) == "" {
		return httpx.BadRequest("name cannot be empty")
	}
	if _, err := m.a.DB.Exec(r.Context(), `update roles set name = coalesce(nullif(trim($2), ''), name),
		description = case when $3::text is null then description else nullif(trim($3), '') end,
		permissions = coalesce($4, permissions), updated_at = now() where id = $1`,
		id, in.Name, in.Description, in.Permissions); err != nil {
		return err
	}
	m.a.Audit(r, "update", "role", id, 0, roleChangeSummary(oldName, in.Name, oldPerms, in.Permissions))
	httpx.OK(w, map[string]any{"ok": true, "id": id})
	return nil
}

func (m *module) deleteRole(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var builtin *string
	var users int
	if err := m.a.DB.QueryRow(r.Context(), `select builtin, (select count(*) from users where role_id = roles.id) from roles where id = $1`, id).Scan(&builtin, &users); err != nil {
		return err
	}
	if builtin != nil {
		return httpx.Conflict("built-in roles cannot be deleted")
	}
	if users > 0 {
		return httpx.Conflict("give the technicians with this role another role first")
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from roles where id = $1`, id); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "role", id, 0, "Deleted role")
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

func deref[T any](p *T) T {
	var zero T
	if p == nil {
		return zero
	}
	return *p
}

func ptr[T any](v T) *T { return &v }

// userSnap is what the audit log compares before and after a technician changes: who the account is, its role, and
// which clients it works with.
type userSnap struct {
	Email, Name, Role, Access string
	Clients                   []int64
}

func userSnapshot(ctx context.Context, tx pgx.Tx, id int64) (userSnap, error) {
	var u userSnap
	err := tx.QueryRow(ctx, `select u.email::text, u.name, r.name, case when 'admin' = any(r.permissions) then 'all' else u.client_access end,
		coalesce(array(select uc.client_id from user_clients uc where uc.user_id = u.id order by 1), '{}')
		from users u join roles r on r.id = u.role_id where u.id = $1`, id).Scan(&u.Email, &u.Name, &u.Role, &u.Access, &u.Clients)
	return u, err
}

// access describes the client access for the audit log: "all clients" or "clients 3, 7".
func (u userSnap) access() string {
	if u.Access == "all" {
		return "all clients"
	}
	if len(u.Clients) == 0 {
		return "no clients"
	}
	return "clients " + idList(u.Clients)
}

func idList(ids []int64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		parts[i] = strconv.FormatInt(id, 10)
	}
	return strings.Join(parts, ", ")
}

// userChangeSummary names what a technician update changed for the audit log: name, email, role, client access
// (with the clients added and removed), sign-in, and resets.
func userChangeSummary(before, after userSnap, in userInput, password bool) string {
	var parts []string
	if before.Name != after.Name {
		parts = append(parts, fmt.Sprintf("name %q → %q", before.Name, after.Name))
	}
	if !strings.EqualFold(before.Email, after.Email) {
		parts = append(parts, fmt.Sprintf("email %s → %s", before.Email, after.Email))
	}
	if before.Role != after.Role {
		parts = append(parts, fmt.Sprintf("role %s → %s", before.Role, after.Role))
	}
	if before.Access != after.Access {
		parts = append(parts, fmt.Sprintf("client access %s → %s", before.Access, after.Access))
	}
	if after.Access != "all" {
		var added, removed []int64
		for _, c := range after.Clients {
			if !slices.Contains(before.Clients, c) {
				added = append(added, c)
			}
		}
		for _, c := range before.Clients {
			if !slices.Contains(after.Clients, c) {
				removed = append(removed, c)
			}
		}
		if len(added) > 0 {
			parts = append(parts, "clients added "+idList(added))
		}
		if len(removed) > 0 {
			parts = append(parts, "clients removed "+idList(removed))
		}
	}
	if in.Disabled != nil {
		if *in.Disabled {
			parts = append(parts, "sign-in disabled")
		} else {
			parts = append(parts, "sign-in enabled")
		}
	}
	if password {
		parts = append(parts, "password reset (sessions and API keys ended)")
	}
	if in.ResetTOTP {
		parts = append(parts, "two-factor reset (sessions and API keys ended)")
	}
	if in.UnlinkSSO {
		parts = append(parts, "single sign-on unlinked (sessions and API keys ended)")
	}
	if len(parts) == 0 {
		return "Updated user"
	}
	return "Updated user: " + strings.Join(parts, ", ")
}

func permList(perms []string) string {
	if len(perms) == 0 {
		return "none"
	}
	return strings.Join(perms, ", ")
}

// roleChangeSummary names a role's new name and the permissions added and removed, for the audit log.
func roleChangeSummary(oldName string, newName *string, oldPerms []string, newPerms *[]string) string {
	var parts []string
	if newName != nil && strings.TrimSpace(*newName) != oldName {
		parts = append(parts, fmt.Sprintf("name %q → %q", oldName, strings.TrimSpace(*newName)))
	}
	if newPerms != nil {
		var added, removed []string
		for _, p := range *newPerms {
			if !slices.Contains(oldPerms, p) {
				added = append(added, p)
			}
		}
		for _, p := range oldPerms {
			if !slices.Contains(*newPerms, p) {
				removed = append(removed, p)
			}
		}
		if len(added) > 0 {
			parts = append(parts, "permissions added "+strings.Join(added, ", "))
		}
		if len(removed) > 0 {
			parts = append(parts, "permissions removed "+strings.Join(removed, ", "))
		}
	}
	if len(parts) == 0 {
		return "Updated role " + oldName
	}
	return "Updated role " + oldName + ": " + strings.Join(parts, "; ")
}
