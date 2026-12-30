package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Disk encryption status and BitLocker recovery key escrow.
//
// The agent's `encryption` inventory lists each volume and, when the policy allows it, the recovery password
// of every recovery-password protector. Passwords are sealed into recovery_keys and are returned only by the
// audited reveal endpoint; the copy of the inventory kept on the device row never contains them.

var (
	protectorIDRe      = regexp.MustCompile(`^[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}$`)
	recoveryPasswordRe = regexp.MustCompile(`^\d{6}(-\d{6}){7}$`)
	mountPointRe       = regexp.MustCompile(`^[\w :\\/.{}()-]{1,260}$`)
)

type encryptionVolume struct {
	MountPoint   string   `json:"mount_point"`
	Label        string   `json:"label"`
	VolumeType   string   `json:"volume_type"`
	Protection   string   `json:"protection"`
	Status       string   `json:"status"`
	Percent      int      `json:"percent"`
	Method       string   `json:"method"`
	Locked       bool     `json:"locked"`
	AutoUnlock   bool     `json:"auto_unlock"`
	CapacityGB   float64  `json:"capacity_gb"`
	Protectors   []string `json:"protectors"`
	RecoveryKeys []struct {
		ID       string `json:"id"`
		Password string `json:"password,omitempty"`
	} `json:"recovery_keys,omitempty"`
	// Stored form: the IDs of the volume's recovery-password protectors.
	RecoveryKeyIDs []string `json:"recovery_key_ids"`
}

type encryptionDoc struct {
	Supported bool               `json:"supported"`
	Escrow    bool               `json:"escrow"`
	Reason    string             `json:"reason,omitempty"`
	Volumes   []encryptionVolume `json:"volumes"`
	// Whether BitLocker can be turned on for the Windows drive (agents that can turn it on; see bitlocker.go).
	Readiness *encryptionReadiness `json:"readiness,omitempty"`
}

func clip(s string, n int) string {
	s = strings.TrimSpace(s)
	if len(s) > n {
		return s[:n]
	}
	return s
}

// ingestEncryption stores the volume status and puts new recovery passwords into escrow.
func (m *module) ingestEncryption(ctx context.Context, deviceID int64, data json.RawMessage) error {
	var doc encryptionDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		return err
	}
	if len(doc.Volumes) > 64 {
		doc.Volumes = doc.Volumes[:64]
	}
	type incoming struct {
		id, password, mount, label, volumeType string
	}
	var keys []incoming
	seen := map[string]bool{}
	volumes := make([]encryptionVolume, 0, len(doc.Volumes))
	for _, v := range doc.Volumes {
		v.MountPoint = clip(v.MountPoint, 260)
		if !mountPointRe.MatchString(v.MountPoint) {
			continue
		}
		v.Label, v.Method, v.Status = clip(v.Label, 64), clip(v.Method, 64), clip(v.Status, 40)
		v.VolumeType, v.Protection = clip(v.VolumeType, 16), clip(v.Protection, 16)
		if len(v.Protectors) > 16 {
			v.Protectors = v.Protectors[:16]
		}
		v.RecoveryKeyIDs = []string{}
		for i, k := range v.RecoveryKeys {
			id := strings.ToUpper(strings.Trim(strings.TrimSpace(k.ID), "{}"))
			if i >= 16 || !protectorIDRe.MatchString(id) || seen[id] {
				continue
			}
			seen[id] = true
			v.RecoveryKeyIDs = append(v.RecoveryKeyIDs, id)
			pw := strings.TrimSpace(k.Password)
			if !recoveryPasswordRe.MatchString(pw) {
				pw = ""
			}
			keys = append(keys, incoming{id: id, password: pw, mount: v.MountPoint, label: v.Label, volumeType: v.VolumeType})
		}
		v.RecoveryKeys = nil // the passwords go to recovery_keys only
		volumes = append(volumes, v)
	}
	doc.Volumes, doc.Reason, doc.Readiness = volumes, clip(doc.Reason, 300), doc.Readiness.cleaned()
	stored, err := json.Marshal(doc)
	if err != nil {
		return err
	}

	var added, conflicting []string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var clientID int64
		var name string
		var serial *string
		if err := tx.QueryRow(ctx, `update devices set encryption = $2::text::jsonb, encryption_at = now() where id = $1
			returning client_id, coalesce(display_name, hostname), serial`, deviceID, string(stored)).Scan(&clientID, &name, &serial); err != nil {
			return err
		}
		ids := make([]string, 0, len(keys))
		for _, k := range keys {
			ids = append(ids, k.id)
			var rowID int64
			var sealed []byte
			err := tx.QueryRow(ctx, `select id, password_enc from recovery_keys where device_id = $1 and protector_id = $2 for update`, deviceID, k.id).Scan(&rowID, &sealed)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
				if k.password == "" {
					continue // escrow is off for this device, or the agent could not read the password
				}
				enc, err := m.a.Vault.Seal(k.password)
				if err != nil {
					return err
				}
				if _, err := tx.Exec(ctx, `insert into recovery_keys(device_id, client_id, device_name, serial, mount_point, volume_label, volume_type, protector_id, password_enc)
					values($1,$2,$3,$4,$5,nullif($6,''),nullif($7,''),$8,$9)`, deviceID, clientID, name, serial, k.mount, k.label, k.volumeType, k.id, enc); err != nil {
					return err
				}
				added = append(added, k.mount)
			case err != nil:
				return err
			default:
				// Known key: refresh where it lives. BitLocker never changes the password of an existing protector,
				// so a different one is corrupt or forged: the stored password is kept (it is what unlocks the drive)
				// and the mismatch is logged. Only a stored password that no longer opens is replaced.
				var enc []byte
				if k.password != "" {
					current, err := m.a.Vault.Open(sealed)
					switch {
					case err != nil:
						if enc, err = m.a.Vault.Seal(k.password); err != nil {
							return err
						}
					case current != k.password:
						conflicting = append(conflicting, k.id)
					}
				}
				if _, err := tx.Exec(ctx, `update recovery_keys set active = true, last_seen_at = now(), client_id = $2, device_name = $3, serial = $4,
					mount_point = $5, volume_label = nullif($6,''), volume_type = nullif($7,''), password_enc = coalesce($8, password_enc) where id = $1`,
					rowID, clientID, name, serial, k.mount, k.label, k.volumeType, enc); err != nil {
					return err
				}
			}
		}
		// A failed or unsupported collection says nothing about which protectors still exist.
		if doc.Supported {
			if _, err := tx.Exec(ctx, `update recovery_keys set active = false where device_id = $1 and active and not (protector_id = any($2))`, deviceID, ids); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, mount := range added {
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "device.recovery_key_stored", Severity: "success",
			Message: "BitLocker recovery key stored for " + mount})
	}
	for _, id := range conflicting {
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "device.recovery_key_mismatch", Severity: "warning",
			Message: "The agent reported a different recovery password for BitLocker key " + id[:8] + "; the stored password was kept",
			Data:    map[string]any{"protector_id": id}})
	}
	m.noteEncryptionReport(ctx, deviceID)
	return nil
}

const recoveryKeySelect = `select k.id, k.device_id, k.client_id, k.device_name, k.serial, k.mount_point, k.volume_label, k.volume_type, k.protector_id,
	k.active, k.first_seen_at, k.last_seen_at, c.name as client_name, (d.id is not null) as device_exists, d.online as device_online
	from recovery_keys k left join clients c on c.id = k.client_id left join devices d on d.id = k.device_id`

// GET /rmm/devices/{id}/encryption: volumes as last reported, the device's recovery keys (never the passwords), and
// whether BitLocker can be turned on for the Windows drive, or resumed when its protection is suspended: the agent's
// checks (readiness), this server's checks, and the newest job that turned it on or resumed it.
func (m *module) deviceEncryption(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var raw []byte
	var at any
	if err := m.a.DB.QueryRow(ctx, `select encryption, encryption_at from devices where id = $1`, id).Scan(&raw, &at); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("device")
		}
		return err
	}
	var doc encryptionDoc
	_ = json.Unmarshal(raw, &doc)
	if doc.Volumes == nil {
		doc.Volumes = []encryptionVolume{}
	}
	keys, err := m.a.QueryMaps(ctx, recoveryKeySelect+` where k.device_id = $1 order by k.active desc, k.mount_point, k.last_seen_at desc`, id)
	if err != nil {
		return err
	}
	resume := doc.suspended()
	serverChecks, err := m.bitlockerServerChecks(ctx, id, resume, true)
	if err != nil {
		return err
	}
	job, err := m.latestBitlockerJob(ctx, id)
	if err != nil {
		return err
	}
	canEnable := doc.Readiness != nil && (doc.Readiness.Ready || resume) && firstFailure(serverChecks) == nil
	httpx.OK(w, map[string]any{"reported": at != nil, "reported_at": at, "supported": doc.Supported, "escrow": doc.Escrow, "reason": doc.Reason,
		"volumes": doc.Volumes, "keys": keys, "readiness": doc.shownReadiness(), "server_checks": serverChecks, "can_enable": canEnable, "enable_job": job})
	return nil
}

// GET /rmm/recovery-keys?q=&client_id=&device_id=&active=: find a key by the Key ID a recovery screen shows
// (the first eight characters are enough), by device name, or by serial number.
func (m *module) listRecoveryKeys(w http.ResponseWriter, r *http.Request) error {
	where, args := []string{"true"}, []any{}
	add := func(expr string, v any) {
		args = append(args, v)
		where = append(where, strings.ReplaceAll(expr, "?", "$"+strconv.Itoa(len(args))))
	}
	q := r.URL.Query()
	if v, ok := httpx.QInt64(r, "client_id"); ok {
		add("k.client_id = ?", v)
	}
	if v, ok := httpx.QInt64(r, "device_id"); ok {
		add("k.device_id = ?", v)
	}
	switch q.Get("active") {
	case "1":
		where = append(where, "k.active")
	case "0":
		where = append(where, "not k.active")
	}
	if q.Get("orphaned") == "1" {
		where = append(where, "k.device_id is null")
	}
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		add("(k.protector_id like upper(trim(both '{}' from ?)) || '%' or k.device_name ilike '%' || ? || '%' or k.serial ilike '%' || ? || '%' or c.name ilike '%' || ? || '%')", v)
	}
	where = append(where, access.FilterArgs(r, "k.client_id", &args, false))
	cond := " where " + strings.Join(where, " and ")
	var total int64
	if err := m.a.DB.QueryRow(r.Context(), `select count(*) from recovery_keys k left join clients c on c.id = k.client_id`+cond, args...).Scan(&total); err != nil {
		return err
	}
	items, err := m.a.QueryMaps(r.Context(), recoveryKeySelect+cond+" order by k.active desc, k.device_name, k.mount_point, k.last_seen_at desc limit "+
		strconv.Itoa(httpx.QInt(r, "limit", 50, 1, 500))+" offset "+strconv.Itoa(httpx.QInt(r, "offset", 0, 0, 1<<30)), args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// POST /rmm/recovery-keys/{id}/reveal: the recovery password. Every reveal is audited and shows on the
// device's activity.
func (m *module) revealRecoveryKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var (
		sealed            []byte
		deviceID, client  *int64
		name, mount, prot string
	)
	err = m.a.DB.QueryRow(ctx, `select password_enc, device_id, client_id, device_name, mount_point, protector_id from recovery_keys where id = $1`, id).
		Scan(&sealed, &deviceID, &client, &name, &mount, &prot)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("recovery key")
	}
	if err != nil {
		return err
	}
	password, err := m.a.Vault.Open(sealed)
	if err != nil {
		return fmt.Errorf("recovery key %d could not be opened: %w", id, err)
	}
	var clientID, devID int64
	if client != nil {
		clientID = *client
	}
	if deviceID != nil {
		devID = *deviceID
	}
	summary := fmt.Sprintf("Viewed the BitLocker recovery key for %s on %s (key ID %s)", mount, name, prot[:8])
	m.a.Audit(r, "view_secret", "recovery_key", id, clientID, summary)
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: devID, UserID: auth.From(ctx).ID, Kind: "device.recovery_key_viewed",
		Severity: "warning", Message: summary})
	httpx.OK(w, map[string]any{"id": id, "protector_id": prot, "mount_point": mount, "device_name": name, "recovery_password": password})
	return nil
}

// DELETE /rmm/recovery-keys/{id} (admin): forget a key that is no longer on any volume. A key that is still
// in use cannot be deleted; it would only come back at the next inventory.
func (m *module) deleteRecoveryKey(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var client *int64
	var name, mount, prot string
	var active bool
	err = m.a.DB.QueryRow(r.Context(), `select client_id, device_name, mount_point, protector_id, active and device_id is not null from recovery_keys where id = $1`, id).
		Scan(&client, &name, &mount, &prot, &active)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("recovery key")
	}
	if err != nil {
		return err
	}
	if active {
		return httpx.Conflict("this key still protects a volume on the device; it can be deleted once BitLocker no longer uses it")
	}
	if _, err := m.a.DB.Exec(r.Context(), `delete from recovery_keys where id = $1`, id); err != nil {
		return err
	}
	var clientID int64
	if client != nil {
		clientID = *client
	}
	m.a.Audit(r, "delete", "recovery_key", id, clientID, fmt.Sprintf("Deleted the stored BitLocker recovery key for %s on %s (key ID %s)", mount, name, prot[:8]))
	httpx.OK(w, map[string]any{"ok": true})
	return nil
}
