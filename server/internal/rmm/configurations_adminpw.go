package rmm

// Local administrator passwords that admin_password parts rotate (docs/agent-protocol.md 16.21 and 16.35, docs/api/rmm.md
// "Local administrator passwords"). The agent escrows each new password here before it sets it; the server seals it,
// commits it, reads it back, and opens it again before it answers stored: true, as for BitLocker recovery keys
// (bitlocker.go). The agent then confirms set, not_set, or unknown. Passwords are returned only by the audited reveal
// endpoints, never logged, and never part of an error. Like recovery keys they outlive the device record (device_id
// null), with its name, serial, and client kept, and are found then through GET /rmm/admin-passwords.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

var (
	rotationIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	localAccountSID   = regexp.MustCompile(`^S-1-5-21-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}-[0-9]{1,10}$`)
)

// adminPasswordKeep is how long a replaced password is kept (16.21).
const adminPasswordKeep = 30 * 24 * time.Hour

// adminPwLimits counts escrows per device (20 an hour: a rotation is at most every 5 minutes per part, and repeats of
// one rotation are cheap), rotate requests per device and part (one per 5 minutes, as the agent allows), and those of
// them this server made by itself (one an hour).
var adminPwLimits = struct {
	mu      sync.Mutex
	escrows map[int64][]time.Time
	rotates map[[2]int64]time.Time
	own     map[[2]int64]time.Time
}{escrows: map[int64][]time.Time{}, rotates: map[[2]int64]time.Time{}, own: map[[2]int64]time.Time{}}

func allowEscrow(deviceID int64, now time.Time) bool {
	adminPwLimits.mu.Lock()
	defer adminPwLimits.mu.Unlock()
	if len(adminPwLimits.escrows) > 50_000 {
		clear(adminPwLimits.escrows)
	}
	recent := adminPwLimits.escrows[deviceID][:0]
	for _, t := range adminPwLimits.escrows[deviceID] {
		if now.Sub(t) < time.Hour {
			recent = append(recent, t)
		}
	}
	if len(recent) >= 20 {
		adminPwLimits.escrows[deviceID] = recent
		return false
	}
	adminPwLimits.escrows[deviceID] = append(recent, now)
	return true
}

func allowRotate(deviceID, partID int64, now time.Time) bool {
	adminPwLimits.mu.Lock()
	defer adminPwLimits.mu.Unlock()
	if len(adminPwLimits.rotates) > 50_000 {
		clear(adminPwLimits.rotates)
	}
	k := [2]int64{deviceID, partID}
	if t, ok := adminPwLimits.rotates[k]; ok && now.Sub(t) < 5*time.Minute {
		return false
	}
	adminPwLimits.rotates[k] = now
	return true
}

// allowOwnRotate is allowRotate for a request no technician made: a rotation that fails is asked for again, but not at
// every report.
func allowOwnRotate(deviceID, partID int64, now time.Time) bool {
	k := [2]int64{deviceID, partID}
	adminPwLimits.mu.Lock()
	if len(adminPwLimits.own) > 50_000 {
		clear(adminPwLimits.own)
	}
	t, asked := adminPwLimits.own[k]
	adminPwLimits.mu.Unlock()
	if (asked && now.Sub(t) < time.Hour) || !allowRotate(deviceID, partID, now) {
		return false
	}
	adminPwLimits.mu.Lock()
	adminPwLimits.own[k] = now
	adminPwLimits.mu.Unlock()
	return true
}

// ---------------------------------------------------------------- agent messages

// onAdminPasswordEscrow stores a password an agent is about to set (admin_password_escrow) and answers whether it is
// stored. The answer is stored: true only after the sealed password was committed, read back, and opened again: the
// agent changes the account's password on the strength of it.
func (m *module) onAdminPasswordEscrow(ctx context.Context, c *agentConn, raw []byte) error {
	var in struct {
		ItemID     int64  `json:"item_id"`
		RotationID string `json:"rotation_id"`
		Account    struct {
			SID     string `json:"sid"`
			Name    string `json:"name"`
			Builtin bool   `json:"builtin"`
		} `json:"account"`
		Password string `json:"password"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return errors.New("admin_password_escrow could not be parsed")
	}
	rid := strings.ToLower(strings.TrimSpace(in.RotationID))
	reply := func(stored bool, why string) {
		ack := map[string]any{"type": "admin_password_escrow_ack", "item_id": in.ItemID, "rotation_id": rid, "stored": stored, "error": nil}
		if why != "" {
			ack["error"] = why
		}
		c.push(ack)
	}
	if !rotationIDPattern.MatchString(rid) || in.ItemID <= 0 {
		reply(false, "the escrow is not well formed")
		return nil
	}
	if !allowEscrow(c.deviceID, time.Now()) {
		reply(false, "too many requests")
		return nil
	}
	name := cfgLine(in.Account.Name, 256)
	// A named account that does not exist yet has no SID: the agent makes it once its password is stored here.
	newAccount := in.Account.SID == "" && !in.Account.Builtin
	if (!newAccount && !localAccountSID.MatchString(in.Account.SID)) || name == "" || !validAdminPassword(in.Password) {
		reply(false, "the escrow is not well formed")
		return nil
	}
	if in.Account.Builtin != strings.HasSuffix(in.Account.SID, "-500") {
		reply(false, "the account does not match the part")
		return nil
	}
	ep, err := m.resolvePolicy(ctx, c.deviceID)
	if err != nil {
		reply(false, "the server could not store the password")
		return err
	}
	rc, rp := ep.partFor(in.ItemID)
	if rp == nil || !rp.Sent() || rp.Type != "admin_password" {
		reply(false, "not assigned to this device")
		return nil
	}
	if want := rp.Settings["account"] == "builtin"; want != in.Account.Builtin {
		reply(false, "the account does not match the part")
		return nil
	}
	if wantName, _ := rp.Settings["name"].(string); !in.Account.Builtin && !strings.EqualFold(wantName, name) {
		reply(false, "the account does not match the part")
		return nil
	}

	// A repeated escrow of one rotation stores nothing new; it is stored when it is the same password.
	var existing []byte
	err = m.a.DB.QueryRow(ctx, `select password_enc from admin_passwords where device_id = $1 and rotation_id = $2::text::uuid`, c.deviceID, rid).Scan(&existing)
	switch {
	case err == nil:
		if opened, err := m.a.Vault.Open(existing); err != nil || opened != in.Password {
			reply(false, "this rotation is escrowed with another password")
			return nil
		}
		reply(true, "")
		return nil
	case !errors.Is(err, pgx.ErrNoRows):
		reply(false, "the server could not store the password")
		return err
	}

	sealed, err := m.a.Vault.Seal(in.Password)
	if err != nil {
		reply(false, "the server could not store the password")
		return fmt.Errorf("seal local administrator password: %w", err)
	}
	if opened, err := m.a.Vault.Open(sealed); err != nil || opened != in.Password {
		reply(false, "the server could not store the password")
		return errors.New("a sealed local administrator password did not open again")
	}
	var rowID, clientID int64
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `insert into admin_passwords(device_id, client_id, device_name, serial, part_id, configuration_id, rotation_id,
				account_name, account_sid, builtin, password_enc, state)
			select d.id, d.client_id, coalesce(d.display_name, d.hostname), d.serial, $2, (select id from configurations where id = $3), $4::text::uuid,
				$5, $6, $7, $8, 'pending'
			from devices d where d.id = $1
			returning id, client_id`,
			c.deviceID, in.ItemID, rc.ID, rid, name, in.Account.SID, in.Account.Builtin, sealed).Scan(&rowID, &clientID); err != nil {
			return err
		}
		return refreshAdminPasswordDevice(ctx, tx, c.deviceID)
	})
	if err != nil {
		reply(false, "the server could not store the password")
		return fmt.Errorf("store local administrator password: %w", err)
	}
	// Read back what was committed.
	var stored []byte
	if err := m.a.DB.QueryRow(ctx, `select password_enc from admin_passwords where id = $1`, rowID).Scan(&stored); err != nil {
		reply(false, "the server could not store the password")
		return fmt.Errorf("read back local administrator password: %w", err)
	}
	if opened, err := m.a.Vault.Open(stored); err != nil || opened != in.Password {
		reply(false, "the stored password did not read back correctly")
		return errors.New("a stored local administrator password did not read back correctly")
	}
	summary := fmt.Sprintf("Stored a new local administrator password for %s before the device sets it (%s: %s)", name, rc.Name, rp.Label)
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "device.admin_password_escrowed", Severity: "info", Message: summary,
		Data: map[string]any{"configuration_id": rc.ID, "item_id": rp.ID, "admin_password_id": rowID}})
	m.a.AuditMetaAs(ctx, 0, "", clientID, "escrow", "admin_password", rowID, summary,
		map[string]any{"device_id": c.deviceID, "item_id": rp.ID, "rotation_id": rid})
	reply(true, "")
	return nil
}

// onAdminPasswordSet settles a rotation (admin_password_set): set makes its password current and every older one of the
// part replaced; not_set discards it; unknown keeps it next to the current one. It is answered whatever the part's state,
// so a rotation in flight always settles.
func (m *module) onAdminPasswordSet(ctx context.Context, c *agentConn, raw []byte) error {
	var in struct {
		ItemID     int64   `json:"item_id"`
		RotationID string  `json:"rotation_id"`
		Result     string  `json:"result"`
		Error      *string `json:"error"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return errors.New("admin_password_set could not be parsed")
	}
	rid := strings.ToLower(strings.TrimSpace(in.RotationID))
	if !rotationIDPattern.MatchString(rid) || (in.Result != "set" && in.Result != "not_set" && in.Result != "unknown") {
		return nil
	}
	ack := func() {
		c.push(map[string]any{"type": "admin_password_set_ack", "item_id": in.ItemID, "rotation_id": rid})
	}
	var (
		id, partID int64
		state      string
		account    string
		escrowedAt time.Time
	)
	err := m.a.DB.QueryRow(ctx, `select id, part_id, state, account_name, escrowed_at from admin_passwords where device_id = $1 and rotation_id = $2::text::uuid`,
		c.deviceID, rid).Scan(&id, &partID, &state, &account, &escrowedAt)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && partID != in.ItemID) {
		ack() // nothing was stored for it (an escrow that failed): nothing to settle
		return nil
	}
	if err != nil {
		return err
	}
	if state != "pending" {
		ack() // settled already: a repeat
		return nil
	}
	var msg, severity string
	switch in.Result {
	case "set":
		err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `update admin_passwords set state = 'current', set_at = now() where id = $1`, id); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, `update admin_passwords set state = 'replaced', replaced_at = now()
				where device_id = $1 and part_id = $2 and id <> $3 and escrowed_at <= $4 and state <> 'replaced'`, c.deviceID, partID, id, escrowedAt)
			return err
		})
		msg, severity = "Local administrator password of "+account+" rotated; the stored password is current", "success"
	case "not_set":
		_, err = m.a.DB.Exec(ctx, `delete from admin_passwords where id = $1`, id)
		detail := ""
		if in.Error != nil {
			detail = cfgLine(*in.Error, 300)
		}
		msg, severity = "Local administrator password of "+account+" was not changed"+map[bool]string{true: ": " + detail, false: ""}[detail != ""]+
			"; the stored password stays current", "warning"
	case "unknown":
		_, err = m.a.DB.Exec(ctx, `update admin_passwords set state = 'unknown' where id = $1`, id)
		msg, severity = "The device could not tell whether the local administrator password of "+account+
			" changed; one of the stored passwords works until the next rotation settles it", "warning"
	}
	if err != nil {
		return err
	}
	if err := refreshAdminPasswordDevice(ctx, m.a.DB, c.deviceID); err != nil {
		slog.Warn("refresh stored local administrator passwords", "device", c.deviceID, "err", err)
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "device.admin_password_" + in.Result, Severity: severity, Message: msg,
		Data: map[string]any{"item_id": partID, "admin_password_id": id}})
	ack()
	return nil
}

// noteAccountSIDs puts the SID a report names on the newest stored password of the part. The password of a new account is
// stored before the account exists, so only a report can name it.
func (m *module) noteAccountSIDs(ctx context.Context, deviceID int64, ep *effectivePolicy, items []cfgReportItem) {
	rotating := rotatingParts(ep)
	for _, it := range items {
		sid, _ := it.rotation["sid"].(string)
		if rotating[it.ID] == nil || !localAccountSID.MatchString(sid) {
			continue
		}
		if _, err := m.a.DB.Exec(ctx, `update admin_passwords set account_sid = $3 where account_sid = '' and id = (select id from admin_passwords
			where device_id = $1 and part_id = $2 and state <> 'replaced' order by escrowed_at desc, id desc limit 1)`, deviceID, it.ID, sid); err != nil {
			slog.Warn("name the account of a stored local administrator password", "device", deviceID, "err", err)
		}
	}
}

// passwordAgeSlack is how much older than the device's last rotation the newest stored password has to be before the
// server takes it for an earlier one.
const passwordAgeSlack = time.Hour

// passwordOutdated reports whether a password last touched here at held is older than the rotation a device reports.
// rotated and checked (the time of the report) are by the device's clock, held and now by the server's. The rotation has
// to be later than the password, and also more recent: the first alone is true for a device whose clock is ahead, the
// second alone for a report that was on its way for long. So a clock that is wrong by any constant amount asks for
// nothing, and one that was corrected since the rotation asks once: the new password is as old here as there.
func passwordOutdated(rotated, checked, held, now time.Time) bool {
	return rotated.Sub(held) > passwordAgeSlack && now.Sub(held)-checked.Sub(rotated) > passwordAgeSlack
}

// requestMissingPasswords asks the agent to rotate a local administrator password that its report says it set and this
// server does not hold: the agent brought its record of the rotation along to a new device record (a copied computer that
// was added as a separate device, a record that was removed), or this server was restored from a backup made before the
// rotation. Otherwise the server would have the password only at the next rotation, up to a year later. Only for parts
// that are applied: a part that fails says so itself. A rotation on its way needs no exception, because the agent sets a
// password, and reports it, only after this server stored it.
func (m *module) requestMissingPasswords(ctx context.Context, c *agentConn, ep *effectivePolicy, items []cfgReportItem) {
	if !c.caps["config.admin_password"] {
		return
	}
	now, rotating := time.Now(), rotatingParts(ep)
	for _, it := range items {
		rp := rotating[it.ID]
		rotated, checked := reportTime(it.rotation["rotated_at"]), reportTime(it.CheckedAt)
		if rp == nil || it.Mode != "apply" || it.State != "applied" || rotated == nil {
			continue
		}
		var held *time.Time
		if err := m.a.DB.QueryRow(ctx, `select max(greatest(escrowed_at, set_at)) from admin_passwords
			where device_id = $1 and part_id = $2 and state in ('current', 'pending', 'unknown')`, c.deviceID, it.ID).Scan(&held); err != nil {
			slog.Warn("compare stored local administrator passwords", "device", c.deviceID, "err", err)
			return
		}
		why := "the server holds none for it"
		if held != nil {
			if checked == nil || !passwordOutdated(*rotated, *checked, *held, now) {
				continue
			}
			why = "the one the server holds is older than the device's"
		}
		if !allowOwnRotate(c.deviceID, it.ID, now) {
			continue
		}
		c.push(map[string]any{"type": "admin_password_rotate", "id": newUUID(), "item_id": it.ID})
		summary := fmt.Sprintf("Asked the device for a new local administrator password for %s: %s", adminPasswordAccount(rp.Settings), why)
		m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "device.admin_password_rotate", Severity: "info", Message: summary,
			Data: map[string]any{"item_id": it.ID}})
		m.a.AuditMetaAs(ctx, 0, "", c.clientID, "rotate_password", "device", c.deviceID, summary, map[string]any{"item_id": it.ID})
	}
}

// reportTime is a time of a report item that validTimestamp let through.
func reportTime(v any) *time.Time {
	s, _ := v.(*string)
	if s == nil {
		return nil
	}
	t, err := time.Parse(time.RFC3339Nano, *s)
	if err != nil {
		return nil
	}
	return &t
}

// refreshAdminPasswordDevice keeps the device's name, serial, and client on its stored passwords current, so they can be
// found by them after the device record is gone.
func refreshAdminPasswordDevice(ctx context.Context, q interface {
	Exec(context.Context, string, ...any) (pgconn.CommandTag, error)
}, deviceID int64) error {
	_, err := q.Exec(ctx, `update admin_passwords p set client_id = d.client_id, device_name = coalesce(d.display_name, d.hostname), serial = d.serial
		from devices d where d.id = $1 and p.device_id = d.id and (p.client_id is distinct from d.client_id
			or p.device_name is distinct from coalesce(d.display_name, d.hostname) or p.serial is distinct from d.serial)`, deviceID)
	return err
}

// pruneAdminPasswords deletes replaced passwords after 30 days.
func (m *module) pruneAdminPasswords(ctx context.Context) {
	if _, err := m.a.DB.Exec(ctx, `delete from admin_passwords where state = 'replaced' and replaced_at < now() - $1::interval`,
		fmt.Sprintf("%d seconds", int(adminPasswordKeep.Seconds()))); err != nil {
		slog.Warn("prune local administrator passwords", "err", err)
	}
}

// ---------------------------------------------------------------- API

// mountAdminPasswords adds the routes below /rmm (the DELETE routes are mounted for administrators in rmm.go).
func (m *module) mountAdminPasswords(r chi.Router) {
	h := httpx.H
	r.Get("/devices/{id}/admin-passwords", h(m.listAdminPasswords))
	r.Post("/devices/{id}/admin-passwords/rotate", h(m.rotateAdminPassword))
	r.Post("/devices/{id}/admin-passwords/{pid}/reveal", h(m.revealAdminPassword))
	r.Get("/admin-passwords", h(m.findAdminPasswords))
	r.Post("/admin-passwords/{pid}/reveal", h(m.revealAdminPassword))
}

// rotatingParts lists the admin_password parts the device's policy sends now, by part id.
func rotatingParts(ep *effectivePolicy) map[int64]*resolvedPart {
	out := map[int64]*resolvedPart{}
	if ep == nil {
		return out
	}
	for i := range ep.Configs {
		for j := range ep.Configs[i].Parts {
			if rp := &ep.Configs[i].Parts[j]; rp.Type == "admin_password" && rp.Sent() {
				out[rp.ID] = rp
			}
		}
	}
	return out
}

// GET /rmm/devices/{id}/admin-passwords: the device's stored passwords (never the passwords themselves) and the
// rotation each admin_password part reported.
func (m *module) listAdminPasswords(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var exists bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from devices where id = $1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return httpx.NotFound("device")
	}
	items, err := m.a.QueryMaps(ctx, `select p.id, p.part_id, p.configuration_id, c.name as configuration_name, p.account_name, p.account_sid, p.builtin,
			p.state, p.escrowed_at, p.set_at, p.replaced_at,
			case when p.state = 'replaced' then p.replaced_at + $2::interval end as delete_after
		from admin_passwords p left join configurations c on c.id = p.configuration_id where p.device_id = $1
		order by case p.state when 'pending' then 0 when 'current' then 1 when 'unknown' then 2 else 3 end, p.escrowed_at desc`,
		id, fmt.Sprintf("%d seconds", int(adminPasswordKeep.Seconds())))
	if err != nil {
		return err
	}
	ep, _ := m.cachedPolicy(ctx, id)
	rotating := rotatingParts(ep)
	for _, it := range items {
		pid, _ := it["part_id"].(int64)
		it["rotated"] = rotating[pid] != nil
	}
	parts, err := m.a.QueryMaps(ctx, `select dc.part_id, dc.configuration_id, c.name as configuration_name, dc.state, dc.detail, dc.rotation
		from device_configurations dc join configurations c on c.id = dc.configuration_id
		where dc.device_id = $1 and dc.type = 'admin_password' order by dc.part_id`, id)
	if err != nil {
		return err
	}
	for _, p := range parts {
		pid, _ := p["part_id"].(int64)
		p["rotated"] = rotating[pid] != nil
	}
	httpx.OK(w, map[string]any{"items": items, "total": len(items), "parts": parts, "connected": m.hub.online(id)})
	return nil
}

// adminPasswordRow is a stored password's record, without the password: by its id alone (GET /rmm/admin-passwords and
// its reveal and delete, also after the device record is gone), or with the device it must belong to.
type adminPasswordRow struct {
	sealed                     []byte
	deviceID, clientID         *int64
	partID                     int64
	account, state, deviceName string
}

func (m *module) loadAdminPassword(r *http.Request, pid int64) (*adminPasswordRow, error) {
	var row adminPasswordRow
	args := []any{pid}
	cond := "p.id = $1"
	if chi.URLParam(r, "id") != "" {
		did, err := httpx.ID(r, "id")
		if err != nil {
			return nil, err
		}
		args = append(args, did)
		cond += " and p.device_id = $2"
	}
	err := m.a.DB.QueryRow(r.Context(), `select p.password_enc, p.device_id, coalesce(d.client_id, p.client_id), p.part_id, p.account_name, p.state,
			coalesce(d.display_name, d.hostname, p.device_name)
		from admin_passwords p left join devices d on d.id = p.device_id where `+cond, args...).
		Scan(&row.sealed, &row.deviceID, &row.clientID, &row.partID, &row.account, &row.state, &row.deviceName)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, httpx.NotFound("password")
	}
	return &row, err
}

func derefID(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// POST /rmm/devices/{id}/admin-passwords/{pid}/reveal and POST /rmm/admin-passwords/{pid}/reveal: one stored password.
// Every reveal is audited and shows on the device's activity (the client's once the device record is gone).
func (m *module) revealAdminPassword(w http.ResponseWriter, r *http.Request) error {
	pid, err := httpx.ID(r, "pid")
	if err != nil {
		return err
	}
	ctx := r.Context()
	row, err := m.loadAdminPassword(r, pid)
	if err != nil {
		return err
	}
	password, err := m.a.Vault.Open(row.sealed)
	if err != nil {
		return fmt.Errorf("local administrator password %d could not be opened: %w", pid, err)
	}
	summary := fmt.Sprintf("Viewed the %s local administrator password of %s on %s", row.state, row.account, row.deviceName)
	m.a.Audit(r, "view_secret", "admin_password", pid, derefID(row.clientID), summary)
	m.a.LogActivity(ctx, app.Activity{ClientID: derefID(row.clientID), DeviceID: derefID(row.deviceID), UserID: auth.From(ctx).ID,
		Kind: "device.admin_password_viewed", Severity: "warning", Message: summary, Data: map[string]any{"admin_password_id": pid}})
	httpx.OK(w, map[string]any{"id": pid, "account_name": row.account, "state": row.state, "device_name": row.deviceName, "password": password})
	return nil
}

// GET /rmm/admin-passwords?q=&client_id=&device_id=&state=&orphaned=: stored passwords across devices, also those whose
// device record was deleted (orphaned=1), found by device name, serial, account, or client. No passwords.
func (m *module) findAdminPasswords(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("coalesce(d.client_id, p.client_id) = ?", v)
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("p.device_id = ?", v)
	}
	if v := q.Get("state"); v != "" {
		if v != "pending" && v != "current" && v != "unknown" && v != "replaced" {
			return httpx.BadRequest("state must be pending, current, unknown, or replaced")
		}
		add("p.state = ?", v)
	}
	if q.Get("orphaned") == "1" {
		where = append(where, "p.device_id is null")
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(p.device_name ilike '%' || ? || '%' or p.serial ilike '%' || ? || '%' or p.account_name ilike '%' || ? || '%' or c.name ilike '%' || ? || '%')", v)
	}
	// The live device's client first, as the access check does.
	where = append(where, access.FilterArgs(r, "coalesce(d.client_id, p.client_id)", &args, false))
	cond := " where " + strings.Join(where, " and ")
	from := ` from admin_passwords p left join devices d on d.id = p.device_id left join clients c on c.id = coalesce(d.client_id, p.client_id)
		left join configurations g on g.id = p.configuration_id`
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*)`+from+cond, args...).Scan(&total); err != nil {
		return err
	}
	args = append(args, fmt.Sprintf("%d seconds", int(adminPasswordKeep.Seconds())))
	items, err := m.a.QueryMaps(r.Context(), `select p.id, p.device_id, coalesce(d.client_id, p.client_id) as client_id, c.name as client_name, coalesce(d.display_name, d.hostname, p.device_name) as device_name,
			p.serial, p.part_id, p.configuration_id, g.name as configuration_name, p.account_name, p.account_sid, p.builtin, p.state, p.escrowed_at,
			p.set_at, p.replaced_at, case when p.state = 'replaced' then p.replaced_at + $`+strconv.Itoa(len(args))+`::interval end as delete_after,
			(d.id is not null) as device_exists, d.online as device_online`+from+cond+
		` order by lower(coalesce(d.display_name, d.hostname, p.device_name)), case p.state when 'pending' then 0 when 'current' then 1 when 'unknown' then 2 else 3 end,
			p.escrowed_at desc limit `+strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// POST /rmm/devices/{id}/admin-passwords/rotate { part_id? }: asks the connected agent to rotate now (every
// admin_password part the device's policy sends, or the one named). At most once per 5 minutes per part.
func (m *module) rotateAdminPassword(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		PartID *int64 `json:"part_id"`
	}
	if r.ContentLength != 0 {
		if err := httpx.Decode(r, &in); err != nil {
			return err
		}
	}
	ctx := r.Context()
	var clientID int64
	var dev string
	if err := m.a.DB.QueryRow(ctx, `select client_id, coalesce(display_name, hostname) from devices where id = $1`, id).Scan(&clientID, &dev); err != nil {
		return notFoundErr(err, "device")
	}
	c := m.hub.get(id)
	if c == nil {
		return httpx.Conflict("the device is offline; ask again once it is online")
	}
	if !c.caps["config.admin_password"] {
		return httpx.Conflict("the device's agent does not rotate local administrator passwords")
	}
	ep, err := m.resolvePolicy(ctx, id)
	if err != nil {
		return err
	}
	var targets []*resolvedPart
	for pid, rp := range rotatingParts(ep) {
		if in.PartID == nil || *in.PartID == pid {
			targets = append(targets, rp)
		}
	}
	if len(targets) == 0 {
		if in.PartID != nil {
			return httpx.BadRequest("part_id: no local administrator password part with that id applies to this device")
		}
		return httpx.Conflict("no local administrator password part applies to this device")
	}
	now := time.Now()
	requested := []map[string]any{}
	var names []string
	for _, rp := range targets {
		if !allowRotate(id, rp.ID, now) {
			continue
		}
		c.push(map[string]any{"type": "admin_password_rotate", "id": newUUID(), "item_id": rp.ID})
		requested = append(requested, map[string]any{"part_id": rp.ID, "label": rp.Label})
		names = append(names, adminPasswordAccount(rp.Settings))
	}
	if len(requested) == 0 {
		return httpx.Conflict("a rotation was asked for less than 5 minutes ago; the device's report shows whether it happened")
	}
	summary := fmt.Sprintf("Asked %s to rotate the local administrator password of %s", dev, strings.Join(names, " and "))
	m.a.Audit(r, "rotate_password", "device", id, clientID, summary)
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: id, UserID: auth.From(ctx).ID, Kind: "device.admin_password_rotate",
		Severity: "info", Message: summary})
	httpx.OK(w, map[string]any{"requested": requested})
	return nil
}

// adminPasswordAccount names the account an admin_password part manages.
func adminPasswordAccount(s map[string]any) string {
	if name, _ := s["name"].(string); s["account"] == "named" && name != "" {
		return name
	}
	return "the built-in Administrator"
}

// DELETE /rmm/devices/{id}/admin-passwords/{pid} and DELETE /rmm/admin-passwords/{pid} (admin): forget a password that
// is no longer needed: a replaced one, any one of a part that no longer rotates the device's password, or any one whose
// device record is gone. The one the device uses now is kept while its part still applies.
func (m *module) deleteAdminPassword(w http.ResponseWriter, r *http.Request) error {
	pid, err := httpx.ID(r, "pid")
	if err != nil {
		return err
	}
	ctx := r.Context()
	row, err := m.loadAdminPassword(r, pid)
	if err != nil {
		return err
	}
	if row.state != "replaced" && row.deviceID != nil {
		ep, err := m.resolvePolicy(ctx, *row.deviceID)
		if err != nil {
			return err
		}
		if rotatingParts(ep)[row.partID] != nil {
			return httpx.Conflict("this password may be the one the device uses now; it can be deleted once a later rotation replaces it, " +
				"or once the configuration no longer rotates it")
		}
	}
	if _, err := m.a.DB.Exec(ctx, `delete from admin_passwords where id = $1`, pid); err != nil {
		return err
	}
	m.a.Audit(r, "delete", "admin_password", pid, derefID(row.clientID), fmt.Sprintf("Deleted the stored %s local administrator password of %s on %s",
		row.state, row.account, row.deviceName))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}

// adminPasswordSummary is GET /rmm/devices/{id}'s admin_password: whether a configuration rotates the device's local
// administrator password, whether the server holds one, and when it was last rotated and is next due.
func (m *module) adminPasswordSummary(ctx context.Context, id int64, ep *effectivePolicy) map[string]any {
	out := map[string]any{"managed": len(rotatingParts(ep)) > 0, "has_password": false, "account": nil, "last_rotated_at": nil, "due_at": nil,
		"unconfirmed": false}
	var account *string
	var last *time.Time
	var has, unknown bool
	if err := m.a.DB.QueryRow(ctx, `select (select account_name from admin_passwords where device_id = $1 and state = 'current' order by set_at desc limit 1),
			(select max(set_at) from admin_passwords where device_id = $1 and state = 'current'),
			exists(select 1 from admin_passwords where device_id = $1 and state in ('current', 'unknown')),
			exists(select 1 from admin_passwords where device_id = $1 and state = 'unknown')`, id).Scan(&account, &last, &has, &unknown); err != nil {
		slog.Warn("admin password summary", "device", id, "err", err)
		return out
	}
	out["has_password"], out["unconfirmed"] = has, unknown
	if account != nil {
		out["account"] = *account
	}
	if last != nil {
		out["last_rotated_at"] = *last
	}
	var due *string
	_ = m.a.DB.QueryRow(ctx, `select min(rotation->>'due_at') from device_configurations where device_id = $1 and type = 'admin_password'
		and rotation ? 'due_at' and jsonb_typeof(rotation->'due_at') = 'string'`, id).Scan(&due)
	if due != nil {
		out["due_at"] = *due
	}
	return out
}
