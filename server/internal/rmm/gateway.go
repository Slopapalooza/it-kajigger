package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/coder/websocket"
	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/antivirus"
	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit"
	"kajigger/internal/psa"
)

const (
	heartbeatDefault = 60 * time.Second
	wsReadLimit      = 4 << 20
)

func agentErr(status int, code, msg string) *httpx.Error {
	return &httpx.Error{Status: status, Code: code, Message: msg}
}

// POST /agent/v1/enroll
func (m *module) enroll(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Token        string `json:"token"`
		DeployID     string `json:"deploy_id"`
		Reenroll     bool   `json:"reenroll"`
		MachineID    string `json:"machine_id"`
		Hostname     string `json:"hostname"`
		OSFamily     string `json:"os_family"`
		OSName       string `json:"os_name"`
		OSVersion    string `json:"os_version"`
		OSBuild      string `json:"os_build"`
		Arch         string `json:"arch"`
		AgentVersion string `json:"agent_version"`
		RoleHint     string `json:"role_hint"`
		IsVirtual    bool   `json:"is_virtual"`
		Manufacturer string `json:"manufacturer"`
		Model        string `json:"model"`
		Serial       string `json:"serial"`
		Domain       string `json:"domain"`
		// PreviousKey is the device key the agent holds, when it has one, and EarlierKeys the ones before it: proof that
		// this is the known device (gateway_enroll.go). Optional; agents before 0.1.44 do not send them.
		PreviousKey string   `json:"previous_key"`
		EarlierKeys []string `json:"earlier_keys"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.MachineID, in.Hostname = strings.TrimSpace(in.MachineID), strings.TrimSpace(in.Hostname)
	in.DeployID = strings.TrimSpace(in.DeployID)
	// An agent from before deployment IDs, installed with --token <deployment ID>, sends the ID as its token.
	if t := strings.TrimSpace(in.Token); in.DeployID == "" && !strings.HasPrefix(t, "kje_") {
		if _, err := uuid.Parse(t); err == nil {
			in.DeployID, in.Token = t, ""
		}
	}
	if (in.Token == "") == (in.DeployID == "") || in.MachineID == "" || in.Hostname == "" || len(in.MachineID) > 200 || len(in.Hostname) > 255 {
		return httpx.BadRequest("a token or a deploy_id (one of them), machine_id, and hostname are required")
	}
	if in.OSFamily != "linux" && in.OSFamily != "macos" {
		in.OSFamily = "windows"
	}
	ctx := r.Context()
	var (
		tokenID, clientID int64
		tokenRole         string
		tokenFolder       *int64
		expires, revoked  *time.Time
		maxUses           *int
		uses              int
		approvalMode      string
	)
	var err error
	if in.DeployID != "" {
		// A deployment ID names a client root or one of its folders (migration 0170). It is permanent and not a
		// secret: the client's device approval setting decides whether new devices wait for a technician.
		id, perr := uuid.Parse(in.DeployID)
		if perr != nil {
			return agentErr(http.StatusUnauthorized, "invalid_deploy_id", "deployment ID is not valid")
		}
		var folderID int64
		var kind string
		err = m.a.DB.QueryRow(ctx, `select f.id, f.kind, f.client_id, c.device_approval from device_folders f join clients c on c.id = f.client_id
			where f.deploy_id = $1::text::uuid and f.kind in ('client', 'folder') and c.archived_at is null`, id.String()).Scan(&folderID, &kind, &clientID, &approvalMode)
		if errors.Is(err, pgx.ErrNoRows) {
			// An ID lost in a restore and given back to a client (restore.go) enrolls into that client's root.
			err = m.a.DB.QueryRow(ctx, `select f.id, f.kind, f.client_id, c.device_approval from deploy_id_aliases d
				join device_folders f on f.client_id = d.client_id and f.kind = 'client' join clients c on c.id = f.client_id
				where d.deploy_id = $1::text::uuid and c.archived_at is null`, id.String()).Scan(&folderID, &kind, &clientID, &approvalMode)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			if in.Reenroll {
				m.noteUnknownDeployID(ctx, id.String(), in.MachineID, in.Hostname, httpx.ClientIP(r))
			}
			return agentErr(http.StatusUnauthorized, "invalid_deploy_id", "deployment ID is not valid")
		}
		if err != nil {
			return err
		}
		tokenRole = "auto"
		if kind == "folder" {
			tokenFolder = &folderID
		}
	} else {
		err = m.a.DB.QueryRow(ctx, `select t.id, t.client_id, t.device_role, t.folder_id, t.expires_at, t.revoked_at, t.max_uses, t.uses, c.device_approval
		from enrollment_tokens t join clients c on c.id = t.client_id where t.token_hash = $1 and c.archived_at is null`,
			auth.HashToken(in.Token)).Scan(&tokenID, &clientID, &tokenRole, &tokenFolder, &expires, &revoked, &maxUses, &uses, &approvalMode)
	}
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return agentErr(http.StatusUnauthorized, "invalid_token", "enrollment token is not valid")
	case err != nil:
		return err
	case revoked != nil:
		return agentErr(http.StatusUnauthorized, "invalid_token", "enrollment token has been revoked")
	case expires != nil && expires.Before(time.Now()):
		return agentErr(http.StatusForbidden, "token_expired", "enrollment token has expired")
	case maxUses != nil && uses >= *maxUses:
		return agentErr(http.StatusForbidden, "token_exhausted", "enrollment token has no uses left")
	}
	errExhausted := agentErr(http.StatusForbidden, "token_exhausted", "enrollment token has no uses left")
	errRemoved := agentErr(http.StatusForbidden, "device_removed", "this device was removed; install the agent again to enroll it")
	role := tokenRole
	if role == "auto" {
		role = "workstation"
		if in.RoleHint == "server" {
			role = "server"
		}
	}
	approval := "approved"
	if approvalMode == "manual" {
		approval = "pending"
	}
	// A new device goes into the token's folder, else the deepest folder that takes its class, else the client root.
	folderID := deref64(tokenFolder)
	if folderID == 0 {
		if folderID, err = m.placeFolder(ctx, clientID, deviceClass(in.OSFamily, role)); err != nil {
			return err
		}
	}
	var deviceID int64
	var inserted bool
	var key, copyOf string
	var readmitted *app.Restore // a removal from before a restored backup that this enrollment got past
	var storedMachine string
	var claim *newClaim // an enrollment for a known device that does not prove its key (enroll_claims.go)
	// Count the use only while one is left: two installs racing for the last use of a token must not both enroll.
	countUse := func(tx pgx.Tx) error {
		if in.DeployID != "" {
			return nil
		}
		tag, err := tx.Exec(ctx, `update enrollment_tokens set uses = uses + 1
			where id = $1 and revoked_at is null and (max_uses is null or uses < max_uses)`, tokenID)
		if err == nil && tag.RowsAffected() == 0 {
			return errExhausted
		}
		return err
	}
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		machineID, other, err := m.enrollIdentity(ctx, tx, clientID, in.MachineID, in.Hostname, in.Serial)
		if err != nil {
			return err
		}
		copyOf, storedMachine = other, machineID
		// What the enrollment would replace. A new device counts against the enrollment bounds; a known one gets a new
		// key only for an enrollment that may replace it, and any other waits for a technician. The row stays locked,
		// so an enrollment and a technician's decision are settled one after the other.
		var known knownDevice
		switch err := tx.QueryRow(ctx, `select id, approval, agent_key_hash, previous_key_hash, key_changed_at, key_used_at, created_at,
				coalesce(folder_id, 0), ended_key_hash, key_ended_at
			from devices where client_id = $1 and machine_id = $2 for no key update`, clientID, machineID).
			Scan(&known.ID, &known.Approval, &known.KeyHash, &known.PrevHash, &known.Changed, &known.Used, &known.Created,
				&known.FolderID, &known.EndedHash, &known.EndedAt); {
		case errors.Is(err, pgx.ErrNoRows):
			credential := in.DeployID
			if credential == "" {
				credential = fmt.Sprintf("token:%d", tokenID)
			}
			if !allowNewDevice(httpx.ClientIP(r), credential, time.Now()) {
				return errEnrollLimited
			}
		case err != nil:
			return err
		default:
			offered := proofHashes(in.PreviousKey, in.EarlierKeys)
			ok, heldUntil := known.mayReplaceKey(offered, newRecord{Approval: approval, FolderID: folderID}, time.Now())
			if ok {
				break
			}
			claim = &newClaim{DeviceID: known.ID, ClientID: clientID, HeldKeyUntil: heldUntil, Offered: offered, Address: httpx.ClientIP(r),
				Hostname: in.Hostname, OSName: in.OSName, OSVersion: in.OSVersion, OSBuild: in.OSBuild, Arch: in.Arch, AgentVersion: in.AgentVersion,
				IsVirtual: in.IsVirtual, Manufacturer: in.Manufacturer, Model: in.Model, Serial: in.Serial, Domain: in.Domain}
			if err := m.storeClaim(ctx, tx, claim, time.Now()); err != nil {
				return err
			}
			return countUse(tx)
		}
		// A technician removed this device: its agent's own re-enrollment is refused, an explicit install clears it.
		if in.Reenroll {
			var removedAt time.Time
			err := tx.QueryRow(ctx, `select removed_at from removed_devices where client_id = $1 and machine_id = $2`,
				clientID, machineID).Scan(&removedAt)
			switch {
			case errors.Is(err, pgx.ErrNoRows):
			case err != nil:
				return err
			default:
				// After a restore, the removal may be one an installation cleared after the backup (restore.go).
				if readmitted = m.readmitAfterRestore(ctx, removedAt); readmitted == nil {
					return errRemoved
				}
				if _, err := tx.Exec(ctx, `delete from removed_devices where client_id = $1 and machine_id = $2`, clientID, machineID); err != nil {
					return err
				}
			}
		} else if _, err := tx.Exec(ctx, `delete from removed_devices where client_id = $1 and machine_id = $2`, clientID, machineID); err != nil {
			return err
		}
		// A re-enrolling machine keeps its id, role, policy, and approval; only the key and facts change.
		if err := tx.QueryRow(ctx, `insert into devices(client_id, machine_id, agent_key_hash, hostname, role, os_family, os_name, os_version,
				os_build, arch, agent_version, is_virtual, manufacturer, model, serial, domain, approval, folder_id)
			values($1,$2,'',$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)
			on conflict (client_id, machine_id) do update set hostname = excluded.hostname, os_name = excluded.os_name,
				os_version = excluded.os_version, os_build = excluded.os_build, arch = excluded.arch,
				agent_version = excluded.agent_version, updated_at = now()
			returning id, (xmax = 0)`,
			clientID, machineID, in.Hostname, role, in.OSFamily, nz(in.OSName), nz(in.OSVersion), nz(in.OSBuild), nz(in.Arch),
			nz(in.AgentVersion), in.IsVirtual, nz(in.Manufacturer), nz(in.Model), nz(in.Serial), nz(in.Domain), approval, folderID,
		).Scan(&deviceID, &inserted); err != nil {
			return err
		}
		secret, _ := auth.NewToken("")
		key = fmt.Sprintf("kjd_%d_%s", deviceID, secret)
		// The key it replaces is remembered only if it was in use: one that never was proves nothing later.
		if _, err := tx.Exec(ctx, `update devices set agent_key_hash = $1, key_used_at = null,
				previous_key_hash = case when key_used_at is null then previous_key_hash else agent_key_hash end,
				key_changed_at = case when key_used_at is null then key_changed_at else now() end
			where id = $2`, auth.HashToken(key), deviceID); err != nil {
			return err
		}
		return countUse(tx)
	})
	if err != nil {
		return err
	}
	if claim != nil {
		return m.answerClaim(w, r, claim, clientID)
	}
	if err := m.a.DB.QueryRow(ctx, `select approval from devices where id = $1`, deviceID).Scan(&approval); err != nil {
		return err
	}
	msg, severity := "Agent enrolled: "+in.Hostname, "success"
	switch {
	case copyOf != "":
		msg, severity = fmt.Sprintf("Agent enrolled as a separate device: %s has the same Windows machine ID as %s (computers copied from one disk image)",
			in.Hostname, copyOf), "warning"
	case !inserted:
		msg = "Agent re-enrolled: " + in.Hostname
	}
	if readmitted != nil {
		msg, severity = "Agent re-enrolled after the server was restored from a backup, although it was removed before that backup: "+in.Hostname+
			". Remove it again if it should stay removed (Administration > Server backups).", "warning"
		m.noteReadmitted(ctx, readmitted, in.DeployID, clientID, deviceID, storedMachine, in.Hostname, httpx.ClientIP(r))
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: deviceID, Kind: "device.enrolled", Severity: severity, Message: msg})
	if inserted {
		sharedID := ""
		if copyOf != "" {
			sharedID = in.MachineID
		}
		m.noteNewBesideLockdown(ctx, newComputer{ID: deviceID, ClientID: clientID, Hostname: in.Hostname, Serial: in.Serial, Virtual: in.IsVirtual}, sharedID)
	}
	m.revokeConn(deviceID) // the old key is no longer valid
	go m.syncNetBox(deviceID)
	answer := map[string]any{"device_id": deviceID, "device_key": key, "approval": approval, "server_time": time.Now().UTC()}
	if s := m.signingForEnrollment(ctx); s != nil {
		answer["signing"] = s // the agent pins the signed publisher list from here (section 10)
	}
	// install creates and locks the client's IT folder before the service starts (section 15.1).
	// Left out when it could not be read: the agent then gets it with its policy.
	if folder, err := m.itFolderFor(ctx, clientID); err == nil {
		answer["it_folder"] = folder
	} else {
		slog.Warn("read the IT folder", "device", deviceID, "err", err)
	}
	httpx.OK(w, answer)
	return nil
}

// enrollIdentity picks the machine ID an enrolling computer is stored under. Windows' machine ID (MachineGuid) is
// copied with a disk image, so computers installed from one image can report the same one. Matched on it alone, each
// took the other's device record and key in turn, and both enrolled again every few seconds for as long as they ran.
//
// A computer that reports a known machine ID but is evidently another computer gets a record of its own, stored under
// the machine ID plus its host name, and finds that record again when it enrolls again (by that name, or by the host
// name the record has now if the computer was renamed). Evidently another computer: both have serial numbers and they
// differ, or the record's agent is connected (or was in the last two minutes) under another host name. A reinstall
// keeps the serial number and host name, and a renamed computer's old agent is no longer connected. Equal serial
// numbers prove nothing, and so do not name records: some boards ship with the same placeholder.
//
// A computer a technician chose to add as a separate device (enroll_claims.go) gets its own record as well.
//
// It returns the machine ID to store and, when that is a new record of its own, the host name of the record it shares
// the machine ID with.
func (m *module) enrollIdentity(ctx context.Context, tx pgx.Tx, clientID int64, machineID, hostname, serial string) (string, string, error) {
	own := machineID + "#host:" + strings.ToLower(hostname)
	var found string
	err := tx.QueryRow(ctx, `select machine_id from devices where client_id = $1
			and (machine_id = $2 or (starts_with(machine_id, $3) and lower(hostname) = lower($4)))
		order by machine_id = $2 desc, id limit 1`, clientID, own, machineID+"#host:", hostname).Scan(&found)
	switch {
	case err == nil:
		return found, "", nil // a record of its own from an earlier enrollment
	case !errors.Is(err, pgx.ErrNoRows):
		return "", "", err
	}
	serial = strings.ToLower(strings.TrimSpace(serial))
	var (
		id         int64
		host       string
		oldSerial  *string
		recentSeen bool
	)
	// Locked as the upsert below would lock it, so two computers enrolling at once are decided one after the other.
	err = tx.QueryRow(ctx, `select id, hostname, serial, coalesce(last_seen_at > now() - interval '2 minutes', false)
		from devices where client_id = $1 and machine_id = $2 for no key update`, clientID, machineID).Scan(&id, &host, &oldSerial, &recentSeen)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return machineID, "", nil
	case err != nil:
		return "", "", err
	}
	known := ""
	if oldSerial != nil {
		known = strings.ToLower(strings.TrimSpace(*oldSerial))
	}
	otherSerial := serial != "" && known != "" && serial != known
	otherHost := !strings.EqualFold(strings.TrimSpace(host), hostname)
	separate := false // decided by a technician
	if otherHost && !recentSeen && !m.hub.online(id) {
		if err := tx.QueryRow(ctx, `select exists(select 1 from enrollment_claims where device_id = $1 and state = 'separate' and lower(hostname) = lower($2))`,
			id, hostname).Scan(&separate); err != nil {
			return "", "", err
		}
		otherHost = separate
	}
	if otherSerial || otherHost {
		return own, host, nil
	}
	return machineID, "", nil
}

func nz(s string) *string {
	if s = strings.TrimSpace(s); s == "" {
		return nil
	}
	// Cut by bytes at a character boundary: half a multi-byte character is invalid UTF-8, which PostgreSQL refuses.
	s = truncate(s, 500)
	return &s
}

// agentDevice is the authenticated device behind an agent request.
type agentDevice struct {
	ID, ClientID int64
	Approval     string
	Hostname     string
	Isolation    bool
	IsoReason    *string
	keyHash      string
	// ClaimID is set when the key belongs to an enrollment that waits for a technician (enroll_claims.go): the caller is
	// then not the device, and gets nothing that is the device's.
	ClaimID int64
}

// authDevice validates "Authorization: Bearer kjd_<id>_<secret>" for a request that only the device may make.
func (m *module) authDevice(r *http.Request) (*agentDevice, error) {
	d, err := m.authKey(r)
	if err != nil {
		return nil, err
	}
	if d.ClaimID != 0 {
		return nil, agentErr(http.StatusForbidden, "pending", "a technician has to confirm this computer first")
	}
	return d, nil
}

// authKey finds whose key a request carries: a device's, or that of an enrollment that waits for a technician.
func (m *module) authKey(r *http.Request) (*agentDevice, error) {
	key := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	parts := strings.SplitN(key, "_", 3)
	if len(parts) != 3 || parts[0] != "kjd" {
		return nil, agentErr(http.StatusUnauthorized, "unauthorized", "device key required")
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, agentErr(http.StatusUnauthorized, "unauthorized", "device key required")
	}
	d := &agentDevice{ID: id, keyHash: auth.HashToken(key)}
	err = m.a.DB.QueryRow(r.Context(), `select client_id, approval, hostname, isolation_desired, isolation_reason from devices
		where id = $1 and agent_key_hash = $2 and ended_key_hash is distinct from agent_key_hash`, id, d.keyHash).Scan(&d.ClientID, &d.Approval, &d.Hostname, &d.Isolation, &d.IsoReason)
	if errors.Is(err, pgx.ErrNoRows) {
		return m.authClaim(r.Context(), id, d.keyHash)
	}
	if err != nil {
		return nil, err
	}
	if d.Approval == "rejected" {
		return nil, agentErr(http.StatusForbidden, "rejected", "this device was rejected")
	}
	return d, nil
}

// GET /agent/v1/ws
func (m *module) agentSocket(w http.ResponseWriter, r *http.Request) {
	dev, err := m.authKey(r)
	if err != nil {
		httpx.Fail(w, r, err)
		return
	}
	if dev.ClaimID != 0 {
		m.claimSocket(w, r, dev)
		return
	}
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(wsReadLimit)

	// The request context ends when the handler returns; the session uses its own.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// First frame must be hello.
	hctx, hcancel := context.WithTimeout(ctx, 30*time.Second)
	_, raw, err := ws.Read(hctx)
	hcancel()
	if err != nil {
		return
	}
	var hello struct {
		Type            string   `json:"type"`
		AgentVersion    string   `json:"agent_version"`
		Hostname        string   `json:"hostname"`
		PolicyVersion   int      `json:"policy_version"`
		IsolationActual bool     `json:"isolation_actual"`
		SafeMode        bool     `json:"safe_mode"`
		Capabilities    []string `json:"capabilities"`
		ServerURL       string   `json:"server_url"` // agent 0.1.26 and later
	}
	if json.Unmarshal(raw, &hello) != nil || hello.Type != "hello" {
		ws.Close(websocket.StatusPolicyViolation, "expected hello")
		return
	}
	hello.AgentVersion = truncate(hello.AgentVersion, 64)
	c := &agentConn{deviceID: dev.ID, clientID: dev.ClientID, approved: dev.Approval == "approved", safeMode: hello.SafeMode, version: hello.AgentVersion,
		caps: map[string]bool{}, send: make(chan []byte, 256), done: make(chan struct{}), connected: time.Now(),
		serverURL: agentServerURL(hello.ServerURL)}
	for _, name := range hello.Capabilities[:min(len(hello.Capabilities), 64)] {
		c.caps[name] = true
	}
	c.policyVer.Store(int64(hello.PolicyVersion))
	m.hub.add(c)
	if hello.IsolationActual && !dev.Isolation {
		m.keepLockdown(ctx, dev) // before the key counts as used below
	}
	// The key was checked before the hello, which may take its time. A key that was replaced since closed the
	// connections it found; this one registered after that, so it looks again.
	if tag, err := m.a.DB.Exec(ctx, `update devices set key_used_at = coalesce(key_used_at, now()) where id = $1 and agent_key_hash = $2
			and ended_key_hash is distinct from agent_key_hash`,
		dev.ID, dev.keyHash); err != nil || tag.RowsAffected() == 0 {
		c.revoke()
		m.hub.remove(c)
		return
	}
	// The public address the agent connects from: the internet line the device is behind, which Chocolatey jobs take
	// turns on (choco_pacing.go). A private address clears it: the device is now on the server's own network.
	_, _ = m.a.DB.Exec(ctx, `update devices set online = true, last_seen_at = now(), agent_version = coalesce(nullif($2,''), agent_version),
		isolation_actual = $3, agent_server_url = $4, public_ip = nullif($5, ''), `+antivirus.NoteConnectedSQL+` where id = $1`,
		dev.ID, hello.AgentVersion, hello.IsolationActual, c.serverURL, publicAddress(httpx.ClientIP(r)))
	slog.Info("agent connected", "device", dev.ID, "host", dev.Hostname, "version", hello.AgentVersion)

	welcome := map[string]any{"type": "welcome", "server_time": time.Now().UTC(), "device_id": dev.ID, "approval": dev.Approval,
		"policy_version": hello.PolicyVersion, "isolation_desired": dev.Isolation, "isolation_reason": dev.IsoReason}
	// The client's deployment ID: the agent keeps it, in place of an enrollment token, for enrolling again if the
	// server ever stops knowing its key (docs/agent-protocol.md section 1). The client root's, not the device's
	// folder's, so a deleted folder never leaves an agent holding an ID that no longer works.
	var deployID string
	if err := m.a.DB.QueryRow(ctx, `select deploy_id::text from device_folders where client_id = $1 and kind = 'client'`,
		dev.ClientID).Scan(&deployID); err == nil {
		welcome["deploy_id"] = deployID
	}
	// Which publishers the agent accepts signed builds from (docs/agent-protocol.md section 10). Later
	// changes reach a connected agent as a "signing" message with the same content.
	if body, ver, ok := m.signingFor(ctx, c); ok {
		welcome["signing"] = body
		c.signingVer.Store(ver)
	}
	c.push(welcome)
	if c.approved {
		m.pushPolicy(ctx, c)
		if dev.Isolation != hello.IsolationActual {
			c.push(map[string]any{"type": "state", "isolation_desired": dev.Isolation, "isolation_reason": dev.IsoReason})
		} else if dev.Isolation {
			m.noteLockdownAtConnect(ctx, dev)
		}
		// The version it reports settles any update in progress (jobs wait while one is), then jobs go
		// out, then see whether another update is due.
		m.noteAgentVersion(ctx, dev.ID, hello.AgentVersion)
		m.requeueLost(ctx, dev.ID)
		m.dispatch(ctx, dev.ID)
		m.considerUpdate(ctx, c)
		m.ghostResume(ctx, c)
		m.pushSNMPRelay(ctx, c)
		m.offerAddress(c)
		if c.caps["jit"] {
			jit.AgentConnected(dev.ID)
		}
	}
	m.resolveAlert(ctx, dev.ID, "offline", "Device is back online")
	m.recomputeHealth(ctx, dev.ID)

	// Writer.
	go func() {
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			var frame []byte
			select {
			case <-c.done:
				ws.Close(websocket.StatusNormalClosure, "")
				cancel()
				return
			case frame = <-c.send:
			case <-ping.C:
				frame = []byte(`{"type":"ping"}`)
			}
			wctx, wcancel := context.WithTimeout(ctx, 20*time.Second)
			err := ws.Write(wctx, websocket.MessageText, frame)
			wcancel()
			if err != nil {
				c.close()
				cancel()
				return
			}
		}
	}()

	// Reader.
	heard := time.Now()
	for {
		rctx, rcancel := context.WithTimeout(ctx, 3*heartbeatDefault+30*time.Second)
		_, raw, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			break
		}
		if c.revoked.Load() {
			break
		}
		heard = time.Now()
		jit.AgentFrame(c.deviceID) // the JIT in-use alert counts the time the agent was demonstrably connected
		m.handleFrame(ctx, c, raw)
	}
	c.close()
	if m.hub.remove(c) {
		// Use a fresh context: ctx is being canceled.
		bg, bcancel := context.WithTimeout(context.Background(), 10*time.Second)
		// The last contact is the last frame of any kind; the last heartbeat can be up to an hour older.
		_, _ = m.a.DB.Exec(bg, `update devices set online = false, last_seen_at = greatest(last_seen_at, now() - make_interval(secs => $2)) where id = $1`,
			dev.ID, time.Since(heard).Seconds())
		m.ghostOffline(bg, dev.ID)
		m.recomputeHealth(bg, dev.ID)
		bcancel()
		slog.Info("agent disconnected", "device", dev.ID, "host", dev.Hostname)
	}
}

// handleFrame routes one agent frame. A bad frame is logged and skipped; it never ends the session.
func (m *module) handleFrame(ctx context.Context, c *agentConn, raw []byte) {
	defer func() {
		if rec := recover(); rec != nil {
			slog.Error("agent frame handler panicked", "device", c.deviceID, "panic", rec)
		}
	}()
	var head struct {
		Type    string `json:"type"`
		Section string `json:"section"`
	}
	if json.Unmarshal(raw, &head) != nil {
		return
	}
	// While approval is pending an agent sends only heartbeats and system inventory (docs/agent-protocol.md
	// section 2.2); anything else from it is dropped, so an unapproved machine cannot raise alerts, log events,
	// or fill in software, patches, and threats.
	if !c.approved && head.Type != "heartbeat" && (head.Type != "inventory" || head.Section != "system") {
		return
	}
	raw = app.StorableNumbers(raw)
	var err error
	switch head.Type {
	case "heartbeat":
		err = m.onHeartbeat(ctx, c, raw)
	case "inventory":
		err = m.onInventory(ctx, c, raw)
	case "job_update":
		err = m.onJobUpdate(ctx, c, raw)
	case "event":
		err = m.onEvent(ctx, c, raw)
	case "remote_state":
		if c.approved {
			err = m.onRemoteState(ctx, c, raw)
		}
	case "ghost_state":
		if c.approved {
			err = m.onGhostState(ctx, c, raw)
		}
	case "ghost_result":
		if c.approved {
			err = m.onGhostResult(ctx, c, raw)
		}
	case "ghost_term_out":
		if c.approved {
			err = m.onGhostTermOut(ctx, c, raw)
		}
	case "ghost_file_out":
		if c.approved {
			err = m.onGhostFileOut(ctx, c, raw)
		}
	case "snmp_trap":
		if c.approved {
			err = m.onSNMPTrap(ctx, c, raw)
		}
	case "snmp_relay_state":
		if c.approved {
			err = m.onSNMPRelayState(ctx, c, raw)
		}
	case "bitlocker_escrow":
		if c.approved {
			err = m.onBitLockerEscrow(ctx, c, raw)
		}
	case "software_icons":
		if c.approved {
			err = m.onSoftwareIcons(ctx, c, raw)
		}
	case "desktop_preview":
		if c.approved {
			err = m.onDesktopPreview(ctx, c, raw)
		}
	case "config_secret_request":
		if c.approved {
			err = m.onConfigSecretRequest(ctx, c, raw)
		}
	case "admin_password_escrow":
		if c.approved {
			err = m.onAdminPasswordEscrow(ctx, c, raw)
		}
	case "admin_password_set":
		if c.approved {
			err = m.onAdminPasswordSet(ctx, c, raw)
		}
	case "jit_up":
		// JIT admin envelopes, relayed unchanged from the broker (docs/jit-admin.md section 4.3). The jit package
		// verifies each with the broker's own key; the agent is only the courier.
		if c.approved {
			jit.HandleUp(ctx, c.deviceID, c.clientID, raw)
		}
	case "pong", "hello":
	}
	if err != nil {
		slog.Warn("agent frame failed", "device", c.deviceID, "type", head.Type, "err", err)
	}
}

// pushPolicy sends the effective policy when the agent's version differs. A policy that could not be read completely is
// not sent: the device keeps the one it has, and its next heartbeat asks again.
func (m *module) pushPolicy(ctx context.Context, c *agentConn) {
	if _, err := m.sendPolicy(ctx, c, false); err != nil {
		slog.Warn("resolve policy", "device", c.deviceID, "err", err)
	}
}

// sendPolicy is pushPolicy's work; with again, a policy the agent already has goes out as well, and the agent applies
// all of it again. It reports whether one was sent.
func (m *module) sendPolicy(ctx context.Context, c *agentConn, again bool) (bool, error) {
	ep, err := m.resolvePolicy(ctx, c.deviceID)
	if err != nil {
		return false, err
	}
	if !again && int64(ep.AgentVer) == c.policyVer.Load() {
		return false, nil
	}
	if !c.push(map[string]any{"type": "policy", "version": ep.AgentVer, "config": ep.AgentCfg}) {
		return false, nil
	}
	c.policyVer.Store(int64(ep.AgentVer))
	_, _ = m.a.DB.Exec(ctx, `update devices set policy_version_applied = $2 where id = $1`, c.deviceID, ep.AgentVer)
	return true, nil
}

// policyRefreshLimit is how long refreshPolicies spends on one device at most.
const policyRefreshLimit = 30 * time.Second

// pushPolicies sends each of these agents its policy and signing list, where they changed, and returns how many it got
// to. Each device has the time limit to itself, so the last ones of a large fleet are not cut off. When three in a row
// run out of it, the database does not answer: the rest get their policy with their next heartbeat.
func (m *module) pushPolicies(conns []*agentConn, limit time.Duration) int {
	late := 0
	for i, c := range conns {
		ctx, cancel := context.WithTimeout(context.Background(), limit)
		if c.approved {
			m.pushPolicy(ctx, c)
		}
		// The policy decides whether the device trusts the instance's signing certificate.
		m.pushSigning(ctx, c)
		expired := ctx.Err() != nil
		cancel()
		if !expired {
			late = 0
		} else if late++; late == 3 {
			slog.Warn("stopped sending policies: the database does not answer in time; devices ask again with their next heartbeat")
			return i + 1
		}
	}
	return len(conns)
}

// refreshPolicies re-evaluates every connected agent's policy after a policy or assignment change.
func (m *module) refreshPolicies() {
	go func() {
		m.pushPolicies(m.hub.all(), policyRefreshLimit)
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		// Update settings (automatic, pinned version, window) may have changed too.
		m.offerUpdatesToAll()
		// Previews of devices whose policy no longer takes them are deleted now.
		m.sweepPreviews(ctx)
		// Open Ghost Shell workspaces keep only what their device's policy still allows.
		m.reconcileGhost(ctx, 0)
	}()
}

// POST /agent/v1/tickets: help request from the tray (multipart, optional screenshot).
func (m *module) agentTicket(w http.ResponseWriter, r *http.Request) error {
	dev, err := m.authDevice(r)
	if err != nil {
		return err
	}
	if dev.Approval != "approved" {
		return agentErr(http.StatusForbidden, "pending", "device is awaiting approval")
	}
	httpx.TrustBody(r) // the screenshot may take a while over a slow line
	r.Body = http.MaxBytesReader(w, r.Body, 12<<20)
	if err := r.ParseMultipartForm(2 << 20); err != nil {
		return httpx.BadRequest("invalid form or request too large (10 MiB limit)")
	}
	defer r.MultipartForm.RemoveAll()
	// truncate keeps whole characters: a subject cut inside a multi-byte character would make the insert fail.
	clip := func(s string, n int) string { return truncate(strings.TrimSpace(s), n) }
	subject := clip(r.FormValue("subject"), 300)
	if subject == "" {
		return httpx.BadRequest("subject is required")
	}
	userName, email, phone := clip(r.FormValue("user_name"), 200), clip(r.FormValue("user_email"), 200), clip(r.FormValue("phone"), 60)
	ctx := r.Context()
	if err := m.helpRequestBudget(ctx, dev.ID, dev.ClientID); err != nil {
		return err
	}
	// The address is what the user typed. Store it only when it is one plain, valid address; otherwise keep the text in
	// the footer so a technician still sees it.
	typedEmail := ""
	if email != "" && !validRequesterEmail(email) {
		typedEmail, email = email, ""
	}
	details := clip(r.FormValue("description"), 20000)
	details += "\n\n---\nSubmitted from the IT-Kajigger tray on **" + markdownText(dev.Hostname) + "**"
	if userName != "" {
		details += " by " + markdownText(userName) + " (name typed by the user)"
	}
	if typedEmail != "" {
		details += "; email typed: " + markdownText(typedEmail) + " (not a valid address, not stored)"
	}
	if phone != "" {
		details += " (phone " + markdownText(phone) + ")"
	}
	id, number, err := psa.CreateTicket(ctx, m.a, psa.TicketInput{ClientID: dev.ClientID, DeviceID: dev.ID, Subject: subject, Details: details,
		Source: "agent", RequesterName: userName, RequesterEmail: email})
	if err != nil {
		return err
	}
	if f, hdr, err := r.FormFile("screenshot"); err == nil {
		defer f.Close()
		head := make([]byte, 512)
		n, _ := io.ReadFull(f, head)
		mime := http.DetectContentType(head[:n])
		if mime == "image/png" || mime == "image/jpeg" {
			ext := map[string]string{"image/png": ".png", "image/jpeg": ".jpg"}[mime]
			_, ferr := psa.SaveFile(ctx, m.a, psa.FileInput{ClientID: dev.ClientID, EntityType: "ticket", EntityID: id,
				Name: "screenshot" + ext, Mime: mime, Content: io.MultiReader(strings.NewReader(string(head[:n])), io.LimitReader(f, 10<<20))})
			if ferr != nil {
				slog.Warn("save ticket screenshot", "ticket", id, "err", ferr)
			}
		} else {
			slog.Warn("ignored non-image screenshot", "ticket", id, "name", hdr.Filename, "mime", mime)
		}
	}
	m.a.LogActivity(ctx, app.Activity{ClientID: dev.ClientID, DeviceID: dev.ID, Kind: "ticket.created",
		Message: fmt.Sprintf("Help request #%d submitted from the tray: %s", number, subject), Data: map[string]any{"ticket_id": id}})
	httpx.OK(w, map[string]any{"ticket_id": id, "number": number})
	return nil
}

// GET /agent/v1/download/{component}
func (m *module) agentDownload(w http.ResponseWriter, r *http.Request) error {
	component := chi.URLParam(r, "component")
	if !releaseComponents[component] {
		return httpx.NotFound("agent build")
	}
	return m.serveRelease(w, r, component)
}

// serveRelease sends the newest active build of a component for the os and arch in the query (default windows,
// x86_64), or the version the query names.
func (m *module) serveRelease(w http.ResponseWriter, r *http.Request, component string) error {
	osName, arch := r.URL.Query().Get("os"), r.URL.Query().Get("arch")
	if osName == "" {
		osName = "windows"
	}
	if arch == "" {
		arch = "x86_64"
	}
	// Updates name the version they want; installs take the newest build.
	want := r.URL.Query().Get("version")
	if want != "" && !versionRe.MatchString(want) {
		return httpx.BadRequest("invalid version")
	}
	var version, key, sum string
	var signed bool
	// A build whose rollout halted itself is not handed to new installs; it can still be asked for by version.
	err := m.a.DB.QueryRow(r.Context(), `select a.version, a.storage_key, a.sha256, coalesce(a.signature->>'signed' = 'true', false) from agent_releases a
		where a.component = $1 and a.os = $2 and a.arch = $3 and a.active and ($4 = '' or a.version = $4)
			and ($4 <> '' or not exists (select 1 from agent_rollouts r where r.version = a.version and r.os = a.os and r.arch = a.arch and r.state = 'halted'))
		order by a.created_at desc limit 1`, component, osName, arch, want).Scan(&version, &key, &sum, &signed)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("agent build")
	}
	if err != nil {
		return err
	}
	f, err := os.Open(filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(key)))
	if err != nil {
		return httpx.NotFound("agent build file")
	}
	defer f.Close()
	name := releaseFileName(component, osName)
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Kajigger-Version", version)
	w.Header().Set("X-Kajigger-SHA256", sum)
	if signed {
		// The file carries an Authenticode signature the agent checks against its publisher list.
		w.Header().Set("X-Kajigger-Signed", "1")
	}
	st, _ := f.Stat()
	http.ServeContent(w, r, name, st.ModTime(), f)
	return nil
}

const installScript = `# ITKJ Endpoint Agent installer. Run in an elevated PowerShell:
#   & ([scriptblock]::Create((irm '{{SERVER}}/agent/v1/install.ps1'))) -Deploy '<deployment ID>'
# -Deploy takes the deployment ID of a client or folder (Add device); -Token an older enrollment token.
# Where the agent is already installed, the script changes nothing, so the same command can run on every computer (from
# a logon script, say). -Force reinstalls it there and enrolls it again with this server and deployment ID.
# Against an http:// server the agent refuses to install unless -AllowHttp is added: anyone on the network path
# could then read and change what the agent receives.
param([string]$Deploy, [string]$Token, [switch]$AllowHttp, [switch]$Force)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($Deploy) -eq [string]::IsNullOrWhiteSpace($Token)) { throw 'Give -Deploy with a deployment ID (or -Token with an enrollment token).' }
# The agent's service, under its name or the one agents had before they were renamed (they keep it until reinstalled).
$installed = Get-Service -Name '{{SERVICE}}', '{{LEGACY_SERVICE}}' -ErrorAction SilentlyContinue | Select-Object -First 1
if ($installed -and -not $Force) {
    Write-Host "ITKJ Endpoint Agent is already installed on this computer (service $($installed.Name), $($installed.Status)). Nothing was changed."
    Write-Host 'To reinstall it and enroll it again with this server and deployment ID, add -Force to the command.'
    return
}
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
$server = '{{SERVER}}'
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Run this command in an elevated PowerShell (Run as administrator), or as SYSTEM.' }
# The downloads are staged in a new folder that only SYSTEM and Administrators can use, never in the temporary folder: run
# as SYSTEM (a startup script, a scheduled task) that is C:\Windows\Temp, where any user may add files, and a DLL
# placed beside the agent would be loaded into it.
$dir = Join-Path $env:ProgramFiles ('ITKJ-Install-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $dir | Out-Null
try {
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
        $who = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($who, 'FullControl', 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    Set-Acl -LiteralPath $dir -AclObject $acl
    if (@(Get-ChildItem -LiteralPath $dir -Force).Count -ne 0) { throw "Something was added to the staging folder $dir before it was closed to users; nothing was installed." }
    foreach ($component in 'agent', 'tray') {
        $out = Join-Path $dir "itkj-$component.exe"
        try {
            $resp = Invoke-WebRequest -UseBasicParsing -Uri "$server/agent/v1/download/$($component)?os=windows&arch=x86_64" -OutFile $out -PassThru
        } catch {
            if ($component -eq 'tray') { Write-Warning 'Tray helper is not published on this server; continuing without it.'; continue }
            throw
        }
        $expected = [string]$resp.Headers['X-Kajigger-SHA256']
        $actual = (Get-FileHash -Algorithm SHA256 -Path $out).Hash.ToLower()
        if ($expected -and ($expected.ToLower() -ne $actual)) { throw "Checksum mismatch for the $component download." }
    }
    if ($Deploy) { $installArgs = @('install', '--server', $server, '--deploy', $Deploy.Trim()) }
    else { $installArgs = @('install', '--server', $server, '--token', $Token) }
    if ($AllowHttp) { $installArgs += '--allow-http' }
    & (Join-Path $dir 'itkj-agent.exe') @installArgs
    if ($LASTEXITCODE -ne 0) { throw "Agent install failed with exit code $LASTEXITCODE." }
    Write-Host 'ITKJ Endpoint Agent installed.'
} finally {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
}
`

// The Windows service names of the agent (SERVICE_NAME and legacy::SERVICE_NAME in agent/crates/common/src/paths.rs),
// which tell the install script that the agent is already installed.
const (
	agentServiceName       = "ITKJEndpointAgent"
	legacyAgentServiceName = "KajiggerAgent"
)

// GET /agent/v1/install.ps1
func (m *module) installPS1(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	_, _ = w.Write([]byte(installScriptFor(m.a.PublicURL())))
}

// installScriptFor is the install script for the server at base.
func installScriptFor(base string) string {
	return strings.NewReplacer("{{SERVER}}", base, "{{SERVICE}}", agentServiceName, "{{LEGACY_SERVICE}}", legacyAgentServiceName).Replace(installScript)
}
