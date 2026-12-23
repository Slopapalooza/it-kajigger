package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// Turning BitLocker on for a device's Windows drive (docs/agent-protocol.md section 3, job bitlocker_enable).
//
// The agent's encryption inventory says whether the drive can be encrypted (readiness, a list of checks). A
// technician with devices.encrypt starts the job. The agent adds a recovery password and sends it here
// (bitlocker_escrow); it starts encryption only after this server answers that it sealed, stored, and read the key
// back (bitlocker_escrow_ack). Without that answer the agent removes the new key again.

const bitlockerJobKind = "bitlocker_enable"

var (
	driveRe          = regexp.MustCompile(`^[A-Za-z]:$`)
	bitlockerMethods = map[string]string{"XtsAes128": "XTS-AES 128", "XtsAes256": "XTS-AES 256", "Aes128": "AES-CBC 128", "Aes256": "AES-CBC 256"}
	readinessStates  = map[string]bool{"ready": true, "blocked": true, "protected": true, "in_progress": true, "pending_restart": true}
	checkStatuses    = map[string]bool{"pass": true, "warn": true, "fail": true, "info": true}
)

// readinessCheck is one prerequisite, from the agent or from this server.
type readinessCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Status string `json:"status"` // pass | warn | fail | info
	Detail string `json:"detail"`
	Fix    string `json:"fix,omitempty"`
}

// encryptionReadiness is the readiness part of the encryption inventory.
type encryptionReadiness struct {
	MountPoint          string           `json:"mount_point"`
	State               string           `json:"state"` // ready | blocked | protected | in_progress | pending_restart
	Ready               bool             `json:"ready"`
	PolicyMethod        string           `json:"policy_method,omitempty"`
	PolicyUsedSpaceOnly *bool            `json:"policy_used_space_only,omitempty"`
	Checks              []readinessCheck `json:"checks"`
}

// cleaned bounds what the agent sent; nil when it is not usable.
func (r *encryptionReadiness) cleaned() *encryptionReadiness {
	if r == nil {
		return nil
	}
	out := &encryptionReadiness{MountPoint: strings.ToUpper(clip(r.MountPoint, 4)), State: clip(r.State, 20), PolicyUsedSpaceOnly: r.PolicyUsedSpaceOnly,
		Checks: []readinessCheck{}}
	if !driveRe.MatchString(out.MountPoint) || !readinessStates[out.State] {
		return nil
	}
	out.Ready = r.Ready && out.State == "ready"
	if _, ok := bitlockerMethods[r.PolicyMethod]; ok {
		out.PolicyMethod = r.PolicyMethod
	}
	for i, c := range r.Checks {
		if i >= 24 {
			break
		}
		c.ID, c.Label, c.Detail, c.Fix = clip(c.ID, 40), clip(c.Label, 80), clip(c.Detail, 600), clip(c.Fix, 600)
		if !checkStatuses[c.Status] {
			c.Status = "info"
		}
		if c.Status == "fail" {
			out.Ready = false
		}
		out.Checks = append(out.Checks, c)
	}
	return out
}

// escrowAllowed reports whether the device's policy keeps recovery keys on this server (the default).
func (m *module) escrowAllowed(ctx context.Context, deviceID int64) (bool, error) {
	ep, err := m.resolvePolicy(ctx, deviceID)
	if err != nil {
		return false, err
	}
	if agent, ok := ep.Raw["agent"].(map[string]any); ok {
		if v, ok := agent["escrow_recovery_keys"].(bool); ok {
			return v, nil
		}
	}
	return true, nil
}

// bitlockerServerChecks are the conditions this server adds to the agent's checks. All must pass before the job
// is created.
func (m *module) bitlockerServerChecks(ctx context.Context, deviceID int64) ([]readinessCheck, error) {
	var approval string
	if err := m.a.DB.QueryRow(ctx, `select approval from devices where id = $1`, deviceID).Scan(&approval); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, httpx.NotFound("device")
		}
		return nil, err
	}
	pass := func(id, label, detail string) readinessCheck {
		return readinessCheck{ID: id, Label: label, Status: "pass", Detail: detail}
	}
	fail := func(id, label, detail, fix string) readinessCheck {
		return readinessCheck{ID: id, Label: label, Status: "fail", Detail: detail, Fix: fix}
	}
	var checks []readinessCheck

	c := m.hub.get(deviceID)
	switch {
	case approval != "approved":
		checks = append(checks, fail("agent", "Agent", "The device is not approved.", "Approve the device first."))
	case c == nil:
		checks = append(checks, fail("agent", "Agent", "The device is offline.",
			"Turn BitLocker on while the device is online, so its recovery key can be stored here right away."))
	case c.safeMode:
		checks = append(checks, fail("agent", "Agent", "The agent runs in safe mode, which never turns BitLocker on.", "Run the agent without --safe."))
	case !c.caps[bitlockerJobKind]:
		checks = append(checks, fail("agent", "Agent", fmt.Sprintf("Agent %s cannot turn BitLocker on.", nonEmpty(c.version, "on this device")),
			"Update the agent to a version that can."))
	default:
		checks = append(checks, pass("agent", "Agent", "Online, and able to turn BitLocker on."))
	}

	escrow, err := m.escrowAllowed(ctx, deviceID)
	if err != nil {
		return nil, err
	}
	if escrow {
		checks = append(checks, pass("escrow", "Recovery key storage", "The device's policy stores recovery keys here."))
	} else {
		checks = append(checks, fail("escrow", "Recovery key storage", "The device's policy does not store recovery keys here.",
			`Turn on "Store BitLocker recovery keys" under Agent and tray in the device's policy.`))
	}

	var running int64
	err = m.a.DB.QueryRow(ctx, `select id from jobs where device_id = $1 and kind = $2 and status in ('queued','sent','running') order by id desc limit 1`,
		deviceID, bitlockerJobKind).Scan(&running)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
	case err != nil:
		return nil, err
	default:
		checks = append(checks, fail("job", "Job", fmt.Sprintf("BitLocker is already being turned on (job %d).", running), "Wait until that job finishes."))
	}
	return checks, nil
}

func firstFailure(checks []readinessCheck) *readinessCheck {
	for i := range checks {
		if checks[i].Status == "fail" {
			return &checks[i]
		}
	}
	return nil
}

// encryptedByWindows finds the drive when Windows encrypted it already but nothing protects it yet (Windows 11
// often does this on its own and waits for a protector). A drive with protectors whose protection is off is
// suspended instead, and the readiness checks stop that case before this is asked.
func encryptedByWindows(volumes []encryptionVolume, mount string) (encryptionVolume, bool) {
	for _, v := range volumes {
		if strings.EqualFold(v.MountPoint, mount) && v.Status == "fully_encrypted" && v.Protection != "on" && len(v.Protectors) == 0 {
			return v, true
		}
	}
	return encryptionVolume{}, false
}

// storedEncryption reads the device's last reported encryption document (volumes and readiness).
func (m *module) storedEncryption(ctx context.Context, deviceID int64) (*encryptionDoc, error) {
	var raw []byte
	if err := m.a.DB.QueryRow(ctx, `select encryption from devices where id = $1`, deviceID).Scan(&raw); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, httpx.NotFound("device")
		}
		return nil, err
	}
	var doc encryptionDoc
	_ = json.Unmarshal(raw, &doc)
	return &doc, nil
}

// latestBitlockerJob is the newest bitlocker_enable job of a device, or nil.
func (m *module) latestBitlockerJob(ctx context.Context, deviceID int64) (map[string]any, error) {
	row, err := m.a.QueryMap(ctx, `select id, status, error, result, payload, created_at, started_at, finished_at,
		(select u.name from users u where u.id = j.created_by) as created_by_name
		from jobs j where device_id = $1 and kind = $2 order by id desc limit 1`, deviceID, bitlockerJobKind)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return row, err
}

// bitlockerRequest asks for BitLocker on a device's Windows drive.
type bitlockerRequest struct {
	MountPoint       string
	EncryptionMethod string
	UsedSpaceOnly    *bool
	HardwareTest     bool
	// Auto: a configuration asks (agent protocol 16.40), not a technician. What group policy on the device decides then
	// wins over the choices, instead of being refused.
	Auto      bool
	SourceRef string // the configuration, for an automatic start
	UserID    int64
}

// startBitLocker checks that BitLocker can be turned on for the device's Windows drive and queues the job. summary says
// what was started, for the audit log and the device's activity.
func (m *module) startBitLocker(ctx context.Context, dev *deviceBrief, in bitlockerRequest) (jobID int64, summary string, err error) {
	id := dev.ID
	doc, err := m.storedEncryption(ctx, id)
	if err != nil {
		return 0, "", err
	}
	ready := doc.Readiness
	if ready == nil {
		return 0, "", httpx.Conflict("the device has not reported whether BitLocker can be turned on; update its agent or refresh its inventory")
	}
	mount := strings.ToUpper(strings.TrimSpace(in.MountPoint))
	if mount == "" {
		mount = ready.MountPoint
	}
	if !driveRe.MatchString(mount) {
		return 0, "", httpx.BadRequest("mount_point must be a drive such as C:")
	}
	if mount != ready.MountPoint {
		return 0, "", httpx.BadRequest("BitLocker can only be turned on here for the Windows drive (" + ready.MountPoint + ")")
	}
	if !ready.Ready {
		if f := firstFailure(ready.Checks); f != nil {
			return 0, "", httpx.Conflict("BitLocker cannot be turned on: " + f.Label + ": " + f.Detail)
		}
		return 0, "", httpx.Conflict("BitLocker cannot be turned on for " + mount + " (" + strings.ReplaceAll(ready.State, "_", " ") + ")")
	}
	checks, err := m.bitlockerServerChecks(ctx, id)
	if err != nil {
		return 0, "", err
	}
	if f := firstFailure(checks); f != nil {
		return 0, "", httpx.Conflict(f.Detail + " " + f.Fix)
	}

	method := strings.TrimSpace(in.EncryptionMethod)
	usedSpaceOnly := true
	pre, preEncrypted := encryptedByWindows(doc.Volumes, mount)
	if preEncrypted {
		// Windows encrypted the drive already and waits for a protector ("waiting for activation"). Turning BitLocker
		// on only protects it: the drive keeps its method, nothing is encrypted again, and Windows runs no hardware
		// test. The choices in the request do not apply.
		method, usedSpaceOnly, in.HardwareTest = "XtsAes128", false, false
		if _, ok := bitlockerMethods[pre.Method]; ok {
			method = pre.Method
		}
	} else {
		if in.Auto && ready.PolicyMethod != "" {
			method = ready.PolicyMethod
		}
		if in.Auto && ready.PolicyUsedSpaceOnly != nil {
			in.UsedSpaceOnly = ready.PolicyUsedSpaceOnly
		}
		if method == "" {
			method = nonEmpty(ready.PolicyMethod, "XtsAes128")
		}
		if _, ok := bitlockerMethods[method]; !ok {
			return 0, "", httpx.BadRequest("encryption_method must be XtsAes128, XtsAes256, Aes128, or Aes256")
		}
		if ready.PolicyMethod != "" && method != ready.PolicyMethod {
			return 0, "", httpx.BadRequest("group policy on the device requires " + bitlockerMethods[ready.PolicyMethod])
		}
		if ready.PolicyUsedSpaceOnly != nil {
			usedSpaceOnly = *ready.PolicyUsedSpaceOnly
		}
		if in.UsedSpaceOnly != nil {
			if ready.PolicyUsedSpaceOnly != nil && *in.UsedSpaceOnly != *ready.PolicyUsedSpaceOnly {
				return 0, "", httpx.BadRequest("group policy on the device decides whether only used space is encrypted")
			}
			usedSpaceOnly = *in.UsedSpaceOnly
		}
	}

	spec := jobSpec{DeviceID: id, Kind: bitlockerJobKind, Name: "Turn on BitLocker (" + mount + ")",
		Payload:   map[string]any{"mount_point": mount, "encryption_method": method, "used_space_only": usedSpaceOnly, "hardware_test": in.HardwareTest},
		CreatedBy: in.UserID, Timeout: 600, ExpiresIn: 15 * time.Minute}
	if in.Auto {
		spec.Source, spec.SourceRef = "policy", in.SourceRef
	}
	jobID, err = m.createJob(ctx, spec)
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return 0, "", httpx.Conflict("BitLocker is already being turned on for this device")
	}
	if err != nil {
		return 0, "", err
	}
	if preEncrypted {
		return jobID, fmt.Sprintf("Started turning on BitLocker for %s on %s (Windows had already encrypted it with %s)", mount, dev.Name,
			nonEmpty(bitlockerMethods[pre.Method], pre.Method)), nil
	}
	space := "used space only"
	if !usedSpaceOnly {
		space = "full drive"
	}
	summary = fmt.Sprintf("Started turning on BitLocker for %s on %s (%s, %s)", mount, dev.Name, bitlockerMethods[method], space)
	if in.HardwareTest {
		summary += ", after a hardware test at the next restart"
	}
	return jobID, summary, nil
}

// POST /rmm/devices/{id}/bitlocker: turn BitLocker on for the Windows drive.
// Body: { mount_point: "C:", encryption_method: "XtsAes128", used_space_only: true, hardware_test: false }.
func (m *module) enableBitLocker(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		MountPoint       string `json:"mount_point"`
		EncryptionMethod string `json:"encryption_method"`
		UsedSpaceOnly    *bool  `json:"used_space_only"`
		HardwareTest     bool   `json:"hardware_test"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	uid := auth.From(ctx).ID
	jobID, summary, err := m.startBitLocker(ctx, dev, bitlockerRequest{MountPoint: in.MountPoint, EncryptionMethod: in.EncryptionMethod,
		UsedSpaceOnly: in.UsedSpaceOnly, HardwareTest: in.HardwareTest, UserID: uid})
	if err != nil {
		return err
	}
	m.a.Audit(r, "bitlocker_enable", "device", id, dev.ClientID, summary)
	m.a.LogActivity(ctx, app.Activity{ClientID: dev.ClientID, DeviceID: id, UserID: uid, Kind: "device.bitlocker_enable",
		Severity: "info", Message: summary, Data: map[string]any{"job_id": jobID}})
	httpx.JSON(w, http.StatusCreated, map[string]any{"job_id": jobID, "online": m.hub.online(id)})
	return nil
}

// onBitLockerEscrow stores the recovery password a running bitlocker_enable job just added, and answers whether it
// is stored. The answer is "stored" only after the sealed key was committed and read back and opened again. The
// password is never logged and never part of an error.
func (m *module) onBitLockerEscrow(ctx context.Context, c *agentConn, raw []byte) error {
	var in struct {
		JobID       int64  `json:"job_id"`
		MountPoint  string `json:"mount_point"`
		ProtectorID string `json:"protector_id"`
		Password    string `json:"password"`
	}
	if err := json.Unmarshal(raw, &in); err != nil {
		return errors.New("bitlocker_escrow could not be parsed")
	}
	keyID := strings.ToUpper(strings.Trim(strings.TrimSpace(in.ProtectorID), "{}"))
	reply := func(stored bool, why string) {
		ack := map[string]any{"type": "bitlocker_escrow_ack", "job_id": in.JobID, "protector_id": keyID, "stored": stored}
		if why != "" {
			ack["error"] = why
		}
		c.push(ack)
	}
	password := strings.TrimSpace(in.Password)
	mount := strings.ToUpper(strings.TrimSpace(in.MountPoint))
	if !protectorIDRe.MatchString(keyID) || !recoveryPasswordRe.MatchString(password) || !driveRe.MatchString(mount) {
		reply(false, "the key is not well formed")
		return nil
	}

	var jobMount string
	err := m.a.DB.QueryRow(ctx, `select upper(coalesce(payload->>'mount_point', '')) from jobs
		where id = $1 and device_id = $2 and kind = $3 and status in ('sent','running')`, in.JobID, c.deviceID, bitlockerJobKind).Scan(&jobMount)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && jobMount != mount) {
		reply(false, "no BitLocker job for this drive is running on this device")
		return nil
	}
	if err != nil {
		reply(false, "the server could not store the key")
		return err
	}

	sealed, err := m.a.Vault.Seal(password)
	if err != nil {
		reply(false, "the server could not store the key")
		return fmt.Errorf("seal recovery key: %w", err)
	}
	if opened, err := m.a.Vault.Open(sealed); err != nil || opened != password {
		reply(false, "the server could not store the key")
		return errors.New("a sealed recovery key did not open again")
	}
	doc, err := m.storedEncryption(ctx, c.deviceID)
	if err != nil {
		reply(false, "the server could not store the key")
		return err
	}
	label := ""
	for _, v := range doc.Volumes {
		if strings.EqualFold(v.MountPoint, mount) {
			label = v.Label
		}
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var clientID int64
		var name string
		var serial *string
		if err := tx.QueryRow(ctx, `select client_id, coalesce(display_name, hostname), serial from devices where id = $1`, c.deviceID).
			Scan(&clientID, &name, &serial); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into recovery_keys(device_id, client_id, device_name, serial, mount_point, volume_label, volume_type, protector_id, password_enc)
			values($1,$2,$3,$4,$5,nullif($6,''),'os',$7,$8)
			on conflict (device_id, protector_id) do update set password_enc = excluded.password_enc, active = true, last_seen_at = now(),
				client_id = excluded.client_id, device_name = excluded.device_name, serial = excluded.serial, mount_point = excluded.mount_point,
				volume_label = coalesce(excluded.volume_label, recovery_keys.volume_label), volume_type = excluded.volume_type`,
			c.deviceID, clientID, name, serial, mount, label, keyID, sealed)
		return err
	})
	if err != nil {
		reply(false, "the server could not store the key")
		return fmt.Errorf("store recovery key: %w", err)
	}
	// Read back what was committed: the agent encrypts the drive on the strength of this answer.
	var stored []byte
	if err := m.a.DB.QueryRow(ctx, `select password_enc from recovery_keys where device_id = $1 and protector_id = $2`, c.deviceID, keyID).Scan(&stored); err != nil {
		reply(false, "the server could not store the key")
		return fmt.Errorf("read back recovery key: %w", err)
	}
	if opened, err := m.a.Vault.Open(stored); err != nil || opened != password {
		reply(false, "the stored key did not read back correctly")
		return errors.New("a stored recovery key did not read back correctly")
	}
	m.a.LogActivity(ctx, app.Activity{DeviceID: c.deviceID, Kind: "device.recovery_key_stored", Severity: "success",
		Message: fmt.Sprintf("BitLocker recovery key stored for %s before encryption (key ID %s)", mount, keyID[:8]),
		Data:    map[string]any{"job_id": in.JobID}})
	reply(true, "")
	return nil
}
