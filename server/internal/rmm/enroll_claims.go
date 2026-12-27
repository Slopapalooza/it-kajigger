package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// An enrollment for a known device that does not prove the device's key waits here for a technician (migration 0324,
// docs/agent-protocol.md section 1.1). That is normal after a reinstall with an agent before 0.1.44 or a reset of
// Windows; it is also what another program on the computer could send. Until a technician decides, the device keeps its
// key and its record, and the waiting agent gets a key of its own that opens a connection and nothing else: it is
// never in the hub, which everything that is sent to a device goes through.
const (
	maxWaitingClaims   = 5
	maxSourceClaims    = 3 // of these from one source address, so others find a place
	maxRejectedClaims  = 20
	claimKeepsPlace    = time.Hour           // without contact, before a computer from elsewhere may take its place
	claimWaitsFor      = 7 * 24 * time.Hour  // without contact; then its agent enrolls again if it returns
	claimRejectedFor   = 90 * 24 * time.Hour // without contact
	claimReplacedAfter = 2 * time.Minute     // a newer enrollment of the same computer replaces one that is gone this long
	claimAlertKey      = "enroll_claim"
)

// newClaim is an enrollment on its way to the table.
type newClaim struct {
	ID           int64
	DeviceID     int64
	ClientID     int64
	Key          string
	HeldKeyUntil *time.Time
	Offered      []string // hashes of the keys it offered
	Address      string
	Hostname     string
	OSName       string
	OSVersion    string
	OSBuild      string
	Arch         string
	AgentVersion string
	IsVirtual    bool
	Manufacturer string
	Model        string
	Serial       string
	Domain       string
	again        bool  // the same agent enrolled again: it proved the key of a claim that waits
	dropped      int64 // the claim that made room for it
}

// waitingClaim is what decides which waiting enrollment makes room for another one.
type waitingClaim struct {
	ID        int64
	Source    string
	Seen      time.Time
	Connected bool
}

// makeRoom picks the waiting enrollment that goes so that one more from source can wait (0: there is room), or reports
// that it cannot. One source holds at most maxSourceClaims places and replaces its own beyond that. When all places are
// taken, the source with the most gives one up, even that of a connected agent, unless the new one would then hold as
// many; so a source that sends many never keeps a computer from elsewhere out, and two never take turns. After that
// only a place goes whose agent is not there.
func makeRoom(waiting []waitingClaim, source string, now time.Time) (drop int64, ok bool) {
	count := map[string]int{}
	for _, w := range waiting {
		count[w.Source]++
	}
	longestSilent := func(match func(waitingClaim) bool) int64 {
		var found *waitingClaim
		for i, w := range waiting {
			if match(w) && (found == nil || w.Seen.Before(found.Seen) || w.Seen.Equal(found.Seen) && w.ID < found.ID) {
				found = &waiting[i]
			}
		}
		if found == nil {
			return 0
		}
		return found.ID
	}
	own := func(w waitingClaim) bool { return w.Source == source && !w.Connected }
	if count[source] >= maxSourceClaims {
		drop = longestSilent(own)
		return drop, drop != 0
	}
	if len(waiting) < maxWaitingClaims {
		return 0, true
	}
	most := 0
	for _, n := range count {
		most = max(most, n)
	}
	if most > count[source]+1 {
		if drop = longestSilent(func(w waitingClaim) bool { return count[w.Source] == most && !w.Connected }); drop == 0 {
			drop = longestSilent(func(w waitingClaim) bool { return count[w.Source] == most })
		}
		return drop, true
	}
	if drop = longestSilent(own); drop == 0 {
		drop = longestSilent(func(w waitingClaim) bool { return !w.Connected && now.Sub(w.Seen) >= claimKeepsPlace })
	}
	return drop, drop != 0
}

// claimConn is the connection of an agent that waits.
type claimConn struct {
	id, deviceID int64
	isolated     bool // it says that it is in lockdown
	done         chan struct{}
	once         sync.Once
}

func (c *claimConn) close() { c.once.Do(func() { close(c.done) }) }

// claimConns holds the connections of waiting agents, apart from the hub of devices.
type claimConns struct {
	mu    sync.Mutex
	conns map[int64]*claimConn
}

func (h *claimConns) add(c *claimConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns == nil {
		h.conns = map[int64]*claimConn{}
	}
	if old := h.conns[c.id]; old != nil {
		old.close()
	}
	h.conns[c.id] = c
}

func (h *claimConns) remove(c *claimConn) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.conns[c.id] == c {
		delete(h.conns, c.id)
	}
}

// ids lists the claims whose agent is connected.
func (h *claimConns) ids() []int64 {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make([]int64, 0, len(h.conns))
	for id := range h.conns {
		out = append(out, id)
	}
	return out
}

// isolated tells for each claim whose agent is connected whether its computer is in lockdown.
func (h *claimConns) isolated() map[int64]bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	out := make(map[int64]bool, len(h.conns))
	for id, c := range h.conns {
		out[id] = c.isolated
	}
	return out
}

// closeWhere ends the connections that match.
func (h *claimConns) closeWhere(match func(*claimConn) bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, c := range h.conns {
		if match(c) {
			c.close()
		}
	}
}

func (h *claimConns) closeClaim(id int64) {
	h.closeWhere(func(c *claimConn) bool { return c.id == id })
}

// storeClaim writes an enrollment that waits for a technician and gives it a key. The caller holds the device's row.
func (m *module) storeClaim(ctx context.Context, tx pgx.Tx, n *newClaim, now time.Time) error {
	source := claimSource(n.Address)
	if !claimEnrollments.take(fmt.Sprintf("device:%d %s", n.DeviceID, source), claimsPerSourceDeviceHour, now) ||
		!claimEnrollments.take("source:"+source, claimsPerSourceHour, now) {
		return errClaimsLimited
	}
	connected := m.claims.ids()
	secret, _ := auth.NewToken("")
	n.Key = fmt.Sprintf("kjd_%d_%s", n.DeviceID, secret)
	facts := []any{n.DeviceID, auth.HashToken(n.Key), n.Hostname, nz(n.OSName), nz(n.OSVersion), nz(n.OSBuild), nz(n.Arch), nz(n.AgentVersion),
		n.IsVirtual, nz(n.Manufacturer), nz(n.Model), nz(n.Serial), nz(n.Domain), n.Address, n.HeldKeyUntil, n.ClientID}
	// The agent of a claim that waits enrolls again (it was installed once more): the claim goes on with a new key.
	if len(n.Offered) > 0 {
		err := tx.QueryRow(ctx, `update enrollment_claims set key_hash = $2, hostname = $3, os_name = $4, os_version = $5, os_build = $6, arch = $7,
				agent_version = $8, is_virtual = $9, manufacturer = $10, model = $11, serial = $12, domain = $13, address = $14,
				held_key_until = coalesce($15, held_key_until), client_id = $16, last_seen_at = now()
			where id = (select id from enrollment_claims where device_id = $1 and state = 'waiting' and key_hash = any($17) order by id desc limit 1)
			returning id`, append(facts, n.Offered)...).Scan(&n.ID)
		if err == nil {
			n.again = true
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	// One that the same computer left behind goes, and so does one nobody heard of for a week.
	if _, err := tx.Exec(ctx, `delete from enrollment_claims where device_id = $1 and state = 'waiting' and not (id = any($2))
			and (last_seen_at < now() - make_interval(secs => $3) or (address = $4 and lower(hostname) = lower($5) and last_seen_at < now() - make_interval(secs => $6)))`,
		n.DeviceID, connected, claimWaitsFor.Seconds(), n.Address, n.Hostname, claimReplacedAfter.Seconds()); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `select id, address, last_seen_at, id = any($2) from enrollment_claims where device_id = $1 and state = 'waiting'`,
		n.DeviceID, connected)
	if err != nil {
		return err
	}
	waiting, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (w waitingClaim, err error) {
		err = row.Scan(&w.ID, &w.Source, &w.Seen, &w.Connected)
		w.Source = claimSource(w.Source)
		return
	})
	if err != nil {
		return err
	}
	drop, ok := makeRoom(waiting, source, now)
	if !ok {
		return errClaimsLimited
	}
	if drop != 0 {
		if _, err := tx.Exec(ctx, `delete from enrollment_claims where id = $1`, drop); err != nil {
			return err
		}
		n.dropped = drop
	}
	return tx.QueryRow(ctx, `insert into enrollment_claims(device_id, key_hash, hostname, os_name, os_version, os_build, arch, agent_version,
			is_virtual, manufacturer, model, serial, domain, address, held_key_until, client_id)
		values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) returning id`, facts...).Scan(&n.ID)
}

// answerClaim answers an enrollment that waits: a normal answer with "pending", which agents of every version know.
func (m *module) answerClaim(w http.ResponseWriter, r *http.Request, n *newClaim, clientID int64) error {
	ctx := r.Context()
	if n.dropped != 0 {
		m.claims.closeClaim(n.dropped)
	}
	if !n.again {
		m.a.LogActivity(ctx, app.Activity{ClientID: clientID, DeviceID: n.DeviceID, Kind: "device.claim_waiting", Severity: "warning",
			Message: fmt.Sprintf("An agent on %s (%s) enrolled as this device without proving that it holds the device's key. It waits for a technician; the device is unchanged.",
				n.Hostname, n.Address), Data: map[string]any{"claim_id": n.ID}})
	}
	m.noteClaims(ctx, n.DeviceID)
	answer := map[string]any{"device_id": n.DeviceID, "device_key": n.Key, "approval": "pending", "claim": true, "server_time": time.Now().UTC()}
	if folder, err := m.itFolderFor(ctx, clientID); err == nil {
		answer["it_folder"] = folder
	}
	if s := m.signingForEnrollment(ctx); s != nil {
		answer["signing"] = s
	}
	httpx.OK(w, answer)
	return nil
}

// authClaim finds the enrollment a key that is no device's belongs to.
func (m *module) authClaim(ctx context.Context, deviceID int64, keyHash string) (*agentDevice, error) {
	d := &agentDevice{ID: deviceID, keyHash: keyHash, Approval: "pending"}
	var state string
	// The client is the one it enrolled for, also after a technician moved the device to another one.
	err := m.a.DB.QueryRow(ctx, `select id, state, hostname, client_id from enrollment_claims where device_id = $1 and key_hash = $2`, deviceID, keyHash).Scan(&d.ClaimID, &state, &d.Hostname, &d.ClientID)
	switch {
	case err != nil && !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	case err == nil && state == "waiting":
		return d, nil
	case err == nil && state == "rejected":
		_, _ = m.a.DB.Exec(ctx, `update enrollment_claims set last_seen_at = now() where id = $1 and last_seen_at < now() - interval '1 hour'`, d.ClaimID)
		return nil, agentErr(http.StatusForbidden, "rejected", "a technician rejected this computer")
	}
	// Accepted between the look at the device and this one: the key is the device's now, and the agent only has to come back.
	if err == nil && state == "accepted" {
		var current bool
		if err := m.a.DB.QueryRow(ctx, `select agent_key_hash = $2 and ended_key_hash is distinct from agent_key_hash from devices where id = $1`,
			deviceID, keyHash).Scan(&current); err != nil {
			return nil, err
		}
		if current {
			return nil, agentErr(http.StatusServiceUnavailable, "try_again", "this computer was accepted just now; connect again")
		}
	}
	// Unknown, or a technician made it a device of its own: the agent enrolls again.
	return nil, agentErr(http.StatusUnauthorized, "unknown_device", "this device is not enrolled")
}

// claimSocket keeps the connection of an agent that waits. It says who the agent is to the server and pings; what the
// agent sends only shows that it is there.
func (m *module) claimSocket(w http.ResponseWriter, r *http.Request, dev *agentDevice) {
	ws, err := websocket.Accept(w, r, nil)
	if err != nil {
		return
	}
	defer ws.CloseNow()
	ws.SetReadLimit(wsReadLimit)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	hctx, hcancel := context.WithTimeout(ctx, 30*time.Second)
	_, raw, err := ws.Read(hctx)
	hcancel()
	if err != nil {
		return
	}
	var hello struct {
		Type            string `json:"type"`
		AgentVersion    string `json:"agent_version"`
		PolicyVersion   int    `json:"policy_version"`
		IsolationActual bool   `json:"isolation_actual"`
	}
	if json.Unmarshal(raw, &hello) != nil || hello.Type != "hello" {
		ws.Close(websocket.StatusPolicyViolation, "expected hello")
		return
	}
	c := &claimConn{id: dev.ClaimID, deviceID: dev.ID, isolated: hello.IsolationActual, done: make(chan struct{})}
	m.claims.add(c)
	defer m.claims.remove(c)
	// Decided while the hello was on its way: that closed the connections it found, and this one came after.
	var locked bool
	if m.a.DB.QueryRow(ctx, `update enrollment_claims c set last_seen_at = now(), agent_version = coalesce($3, c.agent_version)
		from devices d where c.id = $1 and c.key_hash = $2 and c.state = 'waiting' and d.id = c.device_id returning d.isolation_desired`,
		dev.ClaimID, dev.keyHash, nz(truncate(hello.AgentVersion, 64))).Scan(&locked) != nil {
		return
	}
	if locked {
		m.noteClaims(ctx, dev.ID) // now it is known whether the computer is in lockdown like the device
	}
	slog.Info("agent waits for a technician", "device", dev.ID, "claim", dev.ClaimID, "host", dev.Hostname)
	// No lockdown fields: the state the computer is in stays.
	welcome := map[string]any{"type": "welcome", "server_time": time.Now().UTC(), "device_id": dev.ID, "approval": "pending", "claim": true,
		"policy_version": hello.PolicyVersion}
	// What it enrolls with again if the claim runs out: it came with this client's ID, or a token of the client that
	// may be used up by then. Never the ID of a client the device was moved to since.
	var deployID string
	if err := m.a.DB.QueryRow(ctx, `select deploy_id::text from device_folders where client_id = $1 and kind = 'client'`,
		dev.ClientID).Scan(&deployID); err == nil {
		welcome["deploy_id"] = deployID
	}
	send := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		wctx, wcancel := context.WithTimeout(ctx, 20*time.Second)
		defer wcancel()
		return ws.Write(wctx, websocket.MessageText, b)
	}
	if send(welcome) != nil {
		return
	}
	go func() {
		defer cancel()
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-c.done:
				ws.Close(websocket.StatusNormalClosure, "")
				return
			case <-ping.C:
				if send(map[string]any{"type": "ping"}) != nil {
					return
				}
			}
		}
	}()
	seen := time.Now()
	for {
		rctx, rcancel := context.WithTimeout(ctx, 3*heartbeatDefault+30*time.Second)
		_, _, err := ws.Read(rctx)
		rcancel()
		if err != nil {
			return
		}
		if time.Since(seen) > time.Minute {
			seen = time.Now()
			_, _ = m.a.DB.Exec(ctx, `update enrollment_claims set last_seen_at = now() where id = $1`, dev.ClaimID)
		}
	}
}

// revokeConn ends the connection of a device whose key was replaced. The final frames still reach it.
func (m *module) revokeConn(deviceID int64, final ...any) {
	c := m.hub.get(deviceID)
	if c == nil {
		return
	}
	c.revoke(final...)
	if m.hub.remove(c) {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = m.a.DB.Exec(ctx, `update devices set online = false where id = $1`, deviceID)
		m.ghostOffline(ctx, deviceID)
		m.recomputeHealth(ctx, deviceID)
	}
}

// ---------------------------------------------------------------- what technicians see

// claimFact is one thing the computer said about itself, beside what the server knows about the device.
type claimFact struct {
	Field   string `json:"field"` // hostname | serial | model | os | domain | address
	Known   string `json:"known"`
	Claimed string `json:"claimed"`
	Match   string `json:"match"` // same | different | unknown (one side is not known)
}

// deviceClaim is an enrollment that waits, for the device page and the alert.
type deviceClaim struct {
	ID           int64       `json:"id"`
	Hostname     string      `json:"hostname"`
	Address      string      `json:"address"`
	AgentVersion string      `json:"agent_version"`
	CreatedAt    time.Time   `json:"created_at"`
	LastSeenAt   time.Time   `json:"last_seen_at"`
	Connected    bool        `json:"connected"`
	HeldKeyUntil *time.Time  `json:"held_key_until"`
	CanSeparate  bool        `json:"can_separate"` // another host name than the device: it can become a device of its own
	Isolated     *bool       `json:"isolated"`     // it says that it is in lockdown; null while it is not connected
	Facts        []claimFact `json:"facts"`
}

func compareFact(field, known, claimed string) claimFact {
	f := claimFact{Field: field, Known: strings.TrimSpace(known), Claimed: strings.TrimSpace(claimed), Match: "different"}
	switch {
	case f.Known == "" || f.Claimed == "":
		f.Match = "unknown"
	case strings.EqualFold(f.Known, f.Claimed):
		f.Match = "same"
	}
	return f
}

// waitingClaims lists a device's enrollments that wait for a technician, newest first.
func (m *module) waitingClaims(ctx context.Context, deviceID int64) ([]deviceClaim, error) {
	connected := m.claims.isolated()
	rows, err := m.a.DB.Query(ctx, `select c.id, c.hostname, c.address, coalesce(c.agent_version, ''), c.created_at, c.last_seen_at, c.held_key_until,
			coalesce(c.serial, ''), concat_ws(' ', c.manufacturer, c.model), concat_ws(' ', c.os_name, c.os_version), coalesce(c.domain, ''),
			d.hostname, coalesce(d.serial, ''), concat_ws(' ', d.manufacturer, d.model), concat_ws(' ', d.os_name, d.os_version), coalesce(d.domain, ''),
			coalesce(d.public_ip, '')
		from enrollment_claims c join devices d on d.id = c.device_id where c.device_id = $1 and c.state = 'waiting' order by c.id desc`, deviceID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []deviceClaim{}
	for rows.Next() {
		var c deviceClaim
		var serial, model, os, domain, dHost, dSerial, dModel, dOS, dDomain, dAddress string
		if err := rows.Scan(&c.ID, &c.Hostname, &c.Address, &c.AgentVersion, &c.CreatedAt, &c.LastSeenAt, &c.HeldKeyUntil, &serial, &model, &os, &domain,
			&dHost, &dSerial, &dModel, &dOS, &dDomain, &dAddress); err != nil {
			return nil, err
		}
		if isolated, ok := connected[c.ID]; ok {
			c.Connected, c.Isolated = true, &isolated
		}
		c.CanSeparate = !strings.EqualFold(strings.TrimSpace(dHost), strings.TrimSpace(c.Hostname))
		for _, f := range []claimFact{compareFact("hostname", dHost, c.Hostname), compareFact("serial", dSerial, serial), compareFact("model", dModel, model),
			compareFact("os", dOS, os), compareFact("domain", dDomain, domain), compareFact("address", dAddress, publicAddress(c.Address))} {
			if f.Known != "" || f.Claimed != "" {
				c.Facts = append(c.Facts, f)
			}
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

var claimFactNames = map[string]string{"hostname": "host name", "serial": "serial number", "model": "model", "os": "Windows version", "domain": "domain",
	"address": "internet address"}

// describeClaim says for the alert what is the same and what is not.
func describeClaim(c deviceClaim) string {
	var same, other []string
	for _, f := range c.Facts {
		switch f.Match {
		case "same":
			same = append(same, claimFactNames[f.Field])
		case "different":
			other = append(other, fmt.Sprintf("%s (%s, was %s)", claimFactNames[f.Field], f.Claimed, f.Known))
		}
	}
	s := fmt.Sprintf("%s from %s at %s.", c.Hostname, c.Address, c.CreatedAt.UTC().Format("2006-01-02 15:04 UTC"))
	if len(same) > 0 {
		s += " Same: " + strings.Join(same, ", ") + "."
	}
	if len(other) > 0 {
		s += " Different: " + strings.Join(other, ", ") + "."
	}
	if c.HeldKeyUntil != nil {
		s += " It holds the key this device had until " + c.HeldKeyUntil.UTC().Format("2006-01-02 15:04 UTC") + "."
	}
	if c.Isolated != nil && *c.Isolated {
		s += " It says that it is in lockdown."
	}
	return s
}

// noteClaims opens, updates, or closes the device's one alert about enrollments that wait.
func (m *module) noteClaims(ctx context.Context, deviceID int64) {
	claims, err := m.waitingClaims(ctx, deviceID)
	if err != nil {
		slog.Warn("read waiting enrollments", "device", deviceID, "err", err)
		return
	}
	if len(claims) == 0 {
		m.resolveAlert(ctx, deviceID, claimAlertKey, "No enrollment waits for a decision any more")
		return
	}
	severity, title := "moderate", "A computer wants to connect as this device"
	msg := "An agent enrolled as this device but did not prove that it holds the device's key. That is normal after the agent was reinstalled or Windows was reset."
	if m.hub.online(deviceID) {
		severity = "major"
		msg = "An agent enrolled as this device while the device's own agent is connected, and did not prove that it holds the device's key."
	}
	msg += " It gets nothing until a technician accepts or rejects it on the device's page, and the device is unchanged."
	if text, atLarge := claimLockdown(m.lockdownWanted(ctx, deviceID), claims); text != "" {
		msg += text
		if atLarge {
			severity = "major"
		}
	}
	ids := make([]int64, 0, len(claims))
	for _, c := range claims {
		msg += "\n" + describeClaim(c)
		ids = append(ids, c.ID)
	}
	opened := m.raiseAlert(ctx, alertInput{DeviceID: deviceID, Key: claimAlertKey, Kind: claimAlertKey, Severity: severity, Title: title, Message: msg,
		Data: map[string]any{"claims": claims}, Notify: true, Refresh: true, Escalate: true})
	if !opened {
		// Not opened: one is open already, or the device may not have alerts now (the sweep looks again).
		if m.a.DB.QueryRow(ctx, `select exists(select 1 from alerts where device_id = $1 and condition_key = $2 and status <> 'resolved')`,
			deviceID, claimAlertKey).Scan(&opened) != nil || !opened {
			return
		}
	}
	_, _ = m.a.DB.Exec(ctx, `update enrollment_claims set alerted_at = now() where id = any($1) and alerted_at is null`, ids)
}

// sweepClaims removes enrollments nobody heard of for long, and raises the alerts that could not be raised when the
// enrollment came (the device was in maintenance).
func (m *module) sweepClaims(ctx context.Context) {
	rows, err := m.a.DB.Query(ctx, `with gone as (delete from enrollment_claims where not (id = any($1)) and (
				(state = 'waiting' and last_seen_at < now() - make_interval(secs => $2)) or
				(state <> 'waiting' and last_seen_at < now() - make_interval(secs => $3))) returning device_id, state)
		select device_id from gone where state = 'waiting'
		union select c.device_id from enrollment_claims c join devices d on d.id = c.device_id
			where c.state = 'waiting' and c.alerted_at is null and d.approval = 'approved' and (d.maintenance_until is null or d.maintenance_until < now())`,
		m.claims.ids(), claimWaitsFor.Seconds(), claimRejectedFor.Seconds())
	if err != nil {
		slog.Warn("sweep waiting enrollments", "err", err)
		return
	}
	devices, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		slog.Warn("sweep waiting enrollments", "err", err)
		return
	}
	for _, id := range devices {
		m.noteClaims(ctx, id)
	}
}

// ---------------------------------------------------------------- the decision

// POST /rmm/devices/{id}/claims/{cid}/{accept|reject|separate}
func (m *module) decideClaim(decision string) httpx.Handler {
	return func(w http.ResponseWriter, r *http.Request) error {
		drainBody(r)
		id, err := httpx.ID(r, "id")
		if err != nil {
			return err
		}
		claimID, err := httpx.ID(r, "cid")
		if err != nil {
			return err
		}
		ctx := r.Context()
		dev, err := m.deviceBrief(ctx, id)
		if err != nil {
			return err
		}
		var claimed string
		if decision == "accept" {
			claimed, err = m.acceptClaim(ctx, dev, claimID)
		} else {
			claimed, err = m.refuseClaim(ctx, dev, claimID, decision)
		}
		if err != nil {
			return err
		}
		m.claims.closeClaim(claimID) // its agent comes back at once and finds out
		u := auth.From(ctx)
		summary := map[string]string{
			"accept":   "Accepted the computer %s as this device; its key replaced the device's",
			"reject":   "Rejected the computer %s that wanted to connect as this device",
			"separate": "The computer %s that wanted to connect as this device becomes a device of its own",
		}[decision]
		locked := m.lockdownWanted(ctx, id)
		summary = fmt.Sprintf(summary, claimed) + decidedLockdown(decision, locked)
		severity := "info"
		if locked && decision != "accept" {
			severity = "warning"
		}
		m.a.Audit(r, "claim_"+decision, "device", id, dev.ClientID, dev.Name+": "+summary)
		m.a.LogActivity(ctx, app.Activity{DeviceID: id, UserID: u.ID, Kind: "device.claim_" + decision, Severity: severity, Message: summary, Data: map[string]any{"claim_id": claimID}})
		m.noteClaims(ctx, id)
		if decision == "accept" {
			go m.syncNetBox(id)
		}
		return m.getDevice(w, r)
	}
}

var errClaimGone = httpx.Conflict("this computer does not wait for a decision any more; reload the page")

// takeClaim locks a device and one of the enrollments that wait for it, for a decision. The device comes first, as in
// an enrollment. Of two decisions at the same moment the first one counts; the second one waits for the lock and is
// told what was decided.
func takeClaim(ctx context.Context, tx pgx.Tx, deviceID, claimID int64) (host, address string, sameName bool, err error) {
	if _, err = tx.Exec(ctx, `select 1 from devices where id = $1 for no key update`, deviceID); err != nil {
		return
	}
	var state, by string
	err = tx.QueryRow(ctx, `select c.state, c.hostname, c.address, lower(trim(c.hostname)) = lower(trim(d.hostname)),
			coalesce((select name from users where id = c.decided_by), 'somebody')
		from enrollment_claims c join devices d on d.id = c.device_id where c.id = $1 and c.device_id = $2 for update of c`, claimID, deviceID).
		Scan(&state, &host, &address, &sameName, &by)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		err = errClaimGone
	case err == nil && state != "waiting":
		done := map[string]string{"accepted": "accepted this computer", "rejected": "rejected this computer", "separate": "made this computer a separate device"}[state]
		err = httpx.Conflict(fmt.Sprintf("%s already %s, so your decision was not applied; reload the page", by, done))
	}
	return
}

// acceptClaim makes the waiting agent the device's agent: its key replaces the device's, and the connection, remote
// sessions, and Ghost Shell workspaces of the agent before it end. The device's approval stays as it is, and so does a
// lockdown: the accepted agent is told at its next connection. What the agent before it reported about the antivirus and
// about configurations says nothing about this computer: the antivirus report counts as due until the accepted agent
// sends one (av_report.go), and a configuration's parts as not reported yet. Missing updates count from now on. The stored
// local administrator passwords stay as they are: this may be the same Windows, and nobody else holds them.
func (m *module) acceptClaim(ctx context.Context, dev *deviceBrief, claimID int64) (string, error) {
	var host string
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var address string
		var err error
		if host, address, _, err = takeClaim(ctx, tx, dev.ID, claimID); err != nil {
			return err
		}
		if _, err = tx.Exec(ctx, `update devices d set agent_key_hash = c.key_hash, key_used_at = now(), key_changed_at = now(),
				previous_key_hash = case when d.key_used_at is null then d.previous_key_hash else d.agent_key_hash end,
				hostname = c.hostname, os_name = coalesce(c.os_name, d.os_name), os_version = coalesce(c.os_version, d.os_version),
				os_build = coalesce(c.os_build, d.os_build), arch = coalesce(c.arch, d.arch), agent_version = coalesce(c.agent_version, d.agent_version),
				av = '{}', av_reported_at = null, av_report_due_at = now(), av_installed = null, av_installed_at = null,
				configurations_reported_at = null, updated_at = now()
			from enrollment_claims c where c.id = $2 and c.device_id = d.id and d.id = $1`, dev.ID, claimID); err != nil {
			return err
		}
		// A pilot this device failed waits again: without the failure it would be released at once.
		if _, err = tx.Exec(ctx, `update configurations c set pilot_started_at = now(), pilot_hold = '' where c.rollout_stage = 'pilot' and exists
				(select 1 from device_configurations dc where dc.configuration_id = c.id and dc.device_id = $1 and dc.pilot and dc.state = 'failed'
					and not (dc.type = any($2)))`, dev.ID, cfgServerTypes()); err != nil {
			return err
		}
		// The parts this server judges itself (BitLocker) stay: the next encryption report settles them.
		if _, err = tx.Exec(ctx, `delete from device_configurations where device_id = $1 and not (type = any($2))`, dev.ID, cfgServerTypes()); err != nil {
			return err
		}
		// What was acknowledged about the computer before says nothing about this one.
		if _, err = tx.Exec(ctx, `delete from configuration_acknowledgments where device_id = $1`, dev.ID); err != nil {
			return err
		}
		if err = syncCfgAcks(ctx, tx, dev.ID); err != nil {
			return err
		}
		// Installed ones too: one that is listed as missing again keeps its date.
		if _, err = tx.Exec(ctx, `update device_patches set missing_since = now() where device_id = $1`, dev.ID); err != nil {
			return err
		}
		// It stays as the last accepted one, to tell a second technician. The ones the same computer left behind go.
		if _, err = tx.Exec(ctx, `update enrollment_claims set state = 'accepted', decided_at = now(), decided_by = $2 where id = $1`,
			claimID, auth.From(ctx).ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from enrollment_claims where device_id = $1 and id <> $2 and (state = 'accepted' or (state = 'waiting'
			and not (id = any($3)) and address = $4 and lower(hostname) = lower($5)))`, dev.ID, claimID, m.claims.ids(), address, host)
		return err
	})
	if err != nil {
		return "", err
	}
	const reason = "Another computer was accepted as this device."
	ctx = context.WithoutCancel(ctx)
	final := m.endSessionsForNewKey(ctx, dev.ID, reason)
	m.revokeConn(dev.ID, final...)
	return host, nil
}

// refuseClaim turns a waiting agent away, for good (reject) or to enroll as a device of its own (separate).
func (m *module) refuseClaim(ctx context.Context, dev *deviceBrief, claimID int64, decision string) (string, error) {
	state := "rejected"
	if decision == "separate" {
		state = "separate"
	}
	var host string
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		var sameName bool
		var err error
		if host, _, sameName, err = takeClaim(ctx, tx, dev.ID, claimID); err != nil {
			return err
		}
		if state == "separate" && sameName {
			return httpx.Conflict("this computer has the same name as the device; give it another name first, then it can become a device of its own")
		}
		if _, err := tx.Exec(ctx, `update enrollment_claims set state = $2, decided_at = now(), decided_by = $3 where id = $1`,
			claimID, state, auth.From(ctx).ID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `delete from enrollment_claims where id in (select id from enrollment_claims where device_id = $1
			and state in ('rejected', 'separate') order by last_seen_at desc, id desc offset $2)`, dev.ID, maxRejectedClaims)
		return err
	})
	return host, err
}

// endSessionsForNewKey closes what technicians and guests had open on the agent whose key was replaced, and returns the
// frames that tell it.
func (m *module) endSessionsForNewKey(ctx context.Context, deviceID int64, reason string) []any {
	var final []any
	rows, err := m.a.DB.Query(ctx, `update remote_sessions s set status = 'ended', ended_at = case when s.status = 'ended' then s.ended_at else now() end,
			error = $2, password_enc = null, reconnect_until = case when s.reconnect_until > now() then now() else s.reconnect_until end,
			disconnect_until = now() + make_interval(secs => $3::int)
		where s.device_id = $1 and `+guestLiveCond+` returning s.id::text`, deviceID, reason, remoteDisconnectSeconds)
	if err == nil {
		var ids []string
		if ids, err = pgx.CollectRows(rows, pgx.RowTo[string]); err == nil {
			for _, sid := range ids {
				final = append(final, map[string]any{"type": "remote", "action": "disarm", "session_id": sid})
				m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "remote.ended", Message: "Remote control ended. " + reason,
					Data: map[string]any{"session_id": sid}})
			}
		}
	}
	if err != nil {
		slog.Warn("end remote sessions of a replaced agent", "device", deviceID, "err", err)
	}
	rows, err = m.a.DB.Query(ctx, `select id from ghost_workspaces where closed_at is null and device_id = $1`, deviceID)
	if err != nil {
		slog.Warn("close Ghost Shell workspaces of a replaced agent", "device", deviceID, "err", err)
		return final
	}
	ids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	for _, id := range ids {
		ws, err := m.loadWorkspace(ctx, id)
		if err != nil || !m.closeWorkspaceRow(ctx, id, 0, lowerFirst(strings.TrimSuffix(reason, "."))) {
			continue
		}
		final = append(final, map[string]any{"type": "ghost", "action": "close", "workspace_id": id, "generation": ws.Generation, "reason": reason})
		m.a.LogActivity(ctx, app.Activity{DeviceID: deviceID, Kind: "ghost.closed", Message: "Ghost Shell workspace of " + ws.Technician + " closed. " + reason,
			Data: map[string]any{"workspace_id": id}})
	}
	return final
}
