package rmm

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/gosnmp/gosnmp"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
	"kajigger/internal/mail"
)

// How backup results arrive: email, webhook, SNMP trap, and the agent's collection runs. See backups.go.

// ---------------------------------------------------------------- addresses

// backupSettings is the "backups" setting.
type backupSettings struct {
	// EmailAddress is the shared address for backup email (an alias of a ticket mailbox). Empty: the first ticket
	// mailbox's address with +backups.
	EmailAddress string `json:"email_address"`
	// Defaults are the alert settings a new monitor starts with (the form fills them in; each monitor keeps its own).
	Defaults backupDefaults `json:"defaults"`
}

type backupDefaults struct {
	Severity        string `json:"severity"`
	FailuresToAlert int    `json:"failures_to_alert"`
	AlertWarning    bool   `json:"alert_warning"`
	Notify          bool   `json:"notify"`
	CreateTicket    bool   `json:"create_ticket"`
	// Timezone empty: the company time zone (Settings > Company), else the technician's browser.
	Timezone string `json:"timezone"`
}

func (m *module) loadBackupSettings(ctx context.Context) backupSettings {
	// Before any defaults were saved, new monitors alert on failure at major severity and send notifications.
	s := backupSettings{Defaults: backupDefaults{Severity: "major", FailuresToAlert: 1, Notify: true}}
	_, _ = m.a.GetSetting(ctx, "backups", &s)
	return s
}

// backupAddresses returns the shared backup address and the address monitors' plus addresses are built on.
func (m *module) backupAddresses(ctx context.Context) (shared, base string) {
	s := m.loadBackupSettings(ctx)
	addr := strings.ToLower(strings.TrimSpace(s.EmailAddress))
	if addr == "" {
		_ = m.a.DB.QueryRow(ctx, `select lower(address::text) from mailboxes order by id limit 1`).Scan(&addr)
	}
	local, domain, ok := strings.Cut(addr, "@")
	if !ok || local == "" || domain == "" {
		return "", ""
	}
	local, _, _ = strings.Cut(local, "+")
	base = local + "@" + domain
	if s.EmailAddress != "" {
		return addr, base
	}
	return local + "+backups@" + domain, base
}

// monitorAddress is a monitor's own email address.
func monitorAddress(base, code string) string {
	local, domain, ok := strings.Cut(base, "@")
	if !ok {
		return ""
	}
	return local + "+bk-" + code + "@" + domain
}

// ---------------------------------------------------------------- email

var backupTag = regexp.MustCompile(`\+bk-([a-z2-7]{8})@`)

func emailRaw(in *mail.Inbound) string {
	date := ""
	if !in.Date.IsZero() {
		date = in.Date.UTC().Format(time.RFC1123Z)
	}
	return fmt.Sprintf("From: %s\nTo: %s\nSubject: %s\nDate: %s\n\n%s", in.From, strings.Join(in.Recipients(), ", "), in.Subject, date, in.Text)
}

// backupFromEmail is offered every incoming ticket email first. A message to a monitor's address, or from a sender
// a monitor watches whose rules recognize it, is a backup result; one to the shared backup address that no monitor
// claims goes to the unmatched list. Anything else goes on to become a ticket.
func (m *module) backupFromEmail(ctx context.Context, in *mail.Inbound) (bool, string, error) {
	recipients := in.Recipients()
	input := emailInput(in)
	for _, rc := range recipients {
		mm := backupTag.FindStringSubmatch(rc)
		if mm == nil {
			continue
		}
		mons, err := m.backupMonitors(ctx, `email_code = $1`, mm[1])
		if err != nil {
			return false, "", err
		}
		if len(mons) == 0 {
			m.emailUnmatched(ctx, in, input, 0, "no monitor has this address (deleted, or its address was replaced)")
			return true, "Backup email to an address no monitor has (listed under Unmatched)", nil
		}
		if !mons[0].EmailEnabled {
			m.emailUnmatched(ctx, in, input, mons[0].ClientID, "email is turned off on monitor "+mons[0].Name)
			return true, "Backup email to monitor " + mons[0].Name + ", which does not take email (listed under Unmatched)", nil
		}
		return m.emailToMonitor(ctx, mons[0], in, input)
	}
	shared, _ := m.backupAddresses(ctx)
	toShared := false
	for _, rc := range recipients {
		toShared = toShared || (shared != "" && rc == shared)
	}
	// Sender rules trust the From address, so not when the receiving mailbox found it forged (DMARC or SPF failed).
	var mons []*backupMonitor
	var err error
	if in.SenderAuth != "fail" {
		if mons, err = m.backupMatches(ctx, `email_enabled and email_from <> ''`); err != nil {
			return false, "", err
		}
	}
	var claim []*backupMonitor
	for _, mon := range mons {
		if !senderMatches(mon.EmailFrom, in.From) {
			continue
		}
		// Generic rules look for words such as "failed" anywhere, which ordinary mail from the same sender has too:
		// they claim only mail sent to the shared backup address. A preset's rules know its product's messages.
		if mon.Source == "generic" && !toShared {
			continue
		}
		out := mon.ruleSet("email").evaluate(input)
		if out.Ignored || !out.Explicit || !jobMatches(mon.JobMatch, out.Job) {
			continue
		}
		claim = append(claim, mon)
	}
	// A sender rule (for example a vendor's whole domain) can match monitors of several clients. The From address
	// cannot say which client the mail is about, so none is picked: it waits under Unmatched.
	if claimClients(claim) > 1 {
		m.emailUnmatched(ctx, in, input, 0, "sender rules of monitors at more than one client match this message; send each client's mail to its monitor's own address")
		return true, "Backup email matched monitors of several clients by sender (listed under Unmatched)", nil
	}
	if mon := bestMonitor(claim); mon != nil {
		taken, note, err := m.emailToMonitor(ctx, mon, in, input)
		if err == nil {
			m.jobGoesTo(ctx, mon, claim, func(mon *backupMonitor) backupResult {
				return emailResult(in, mon.ruleSet("email").evaluate(input))
			})
		}
		return taken, note, err
	}
	if toShared {
		m.emailUnmatched(ctx, in, input, 0, "")
		return true, "Backup email no monitor claimed (listed under Unmatched)", nil
	}
	return false, "", nil
}

func (m *module) emailToMonitor(ctx context.Context, mon *backupMonitor, in *mail.Inbound, input *backupInput) (bool, string, error) {
	out := mon.ruleSet("email").evaluate(input)
	if out.Ignored {
		return true, "Backup monitor " + mon.Name + ": not a backup result (" + out.Reason + ")", nil
	}
	if out.Job != "" && !jobMatches(mon.JobMatch, out.Job) {
		m.emailUnmatched(ctx, in, input, mon.ClientID, "")
		return true, fmt.Sprintf("Backup email for job %q, which monitor %s does not watch (listed under Unmatched)", out.Job, mon.Name), nil
	}
	if _, err := m.recordBackupResult(ctx, mon, emailResult(in, out)); err != nil {
		return false, "", err
	}
	return true, "Backup monitor " + mon.Name + ": " + out.Status, nil
}

// emailResult is the result an email gives with what a monitor's rules made of it.
func emailResult(in *mail.Inbound, out backupOutcome) backupResult {
	res := backupResult{Channel: "email", Job: out.Job, Part: out.Part, Status: out.Status, Unread: out.unread(), Message: out.Message, Raw: emailRaw(in)}
	if !in.Date.IsZero() {
		t := in.Date.UTC()
		res.FinishedAt = &t
	}
	if in.MessageID != "" {
		res.DedupeKey = "email:" + in.MessageID
	}
	return res
}

// detectEmailSource names the preset a message looks like, if any.
func detectEmailSource(input *backupInput) *backupSource {
	for _, s := range backupSources {
		for _, r := range s.EmailDetect {
			if r.match(input) {
				return s
			}
		}
	}
	return nil
}

func (m *module) emailUnmatched(ctx context.Context, in *mail.Inbound, input *backupInput, clientID int64, note string) {
	src := detectEmailSource(input)
	rs, key := backupSourceByKey["generic"].Email, ""
	if src != nil {
		rs, key = src.Email, src.Key
	}
	out := rs.evaluate(input)
	if clientID == 0 && in.SenderAuth != "fail" {
		_ = m.a.DB.QueryRow(ctx, `select client_id from contacts where lower(email::text) = $1 order by id limit 1`, in.From).Scan(&clientID)
	}
	summary := in.Subject
	if note != "" {
		summary += " (" + note + ")"
	}
	res := backupResult{Channel: "email", Job: out.Job, Part: out.Part, Status: out.Status, Unread: out.unread(), Message: out.Message}
	if !in.Date.IsZero() {
		t := in.Date.UTC()
		res.FinishedAt = &t
	}
	m.addUnmatched(ctx, backupUnmatched{Channel: "email", ClientID: clientID, Source: key, Sender: in.From, Job: out.Job, Status: out.Status,
		Summary: summary, Raw: emailRaw(in), Result: res})
}

// ---------------------------------------------------------------- webhook

type hookLimiter struct {
	mu    sync.Mutex
	limit int // calls a minute per id
	hits  map[int64][]time.Time
}

// Each monitor's webhook takes 120 calls a minute.
var backupHookLimit = &hookLimiter{limit: 120, hits: map[int64][]time.Time{}}

func (l *hookLimiter) allow(id int64, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	list := l.hits[id]
	keep := list[:0]
	for _, t := range list {
		if now.Sub(t) < time.Minute {
			keep = append(keep, t)
		}
	}
	if len(keep) >= l.limit {
		l.hits[id] = keep
		return false
	}
	l.hits[id] = append(keep, now)
	if len(l.hits) > 10000 {
		l.hits = map[int64][]time.Time{}
	}
	return true
}

// backupHookTime is how long a backup result may take to arrive.
const backupHookTime = 30 * time.Second

// POST (or GET, PUT) /api/v1/public/backup-hooks/{token}: a backup result for the monitor the token belongs to.
func (m *module) backupWebhook(w http.ResponseWriter, r *http.Request) error {
	token := chi.URLParam(r, "token")
	if !strings.HasPrefix(token, "kjb_") || len(token) > 100 {
		return httpx.NotFound("backup monitor")
	}
	// Errors are logged here, by monitor: the generic handler would log the request path, which holds the token.
	failed := func(err error, monitor int64) error {
		slog.Error("backup webhook", "monitor", monitor, "err", err)
		return &httpx.Error{Status: http.StatusInternalServerError, Code: "internal", Message: "internal server error"}
	}
	mons, err := m.backupMonitors(r.Context(), `webhook_token_hash = $1`, hashToken(token))
	if err != nil {
		return failed(err, 0)
	}
	if len(mons) == 0 {
		return httpx.NotFound("backup monitor")
	}
	mon := mons[0]
	if !mon.WebhookEnabled {
		return httpx.Forbidden("this backup monitor does not take webhook results; turn the webhook on in its settings")
	}
	if !backupHookLimit.allow(mon.ID, time.Now()) {
		return &httpx.Error{Status: http.StatusTooManyRequests, Message: "too many results for this monitor; try again in a minute"}
	}
	httpx.BodyLimit(r, httpx.NoBodyLimit, backupHookTime) // the token is a monitor's; what is past 256 KiB is not read
	body, err := io.ReadAll(io.LimitReader(r.Body, 256<<10))
	if err != nil {
		return httpx.BodyError(err, "could not read the body")
	}
	input := webhookInput(r.Header.Get("Content-Type"), body, r.URL.Query())
	out := mon.ruleSet("webhook").evaluate(input)
	if out.Ignored {
		httpx.OK(w, map[string]any{"ok": true, "ignored": true, "reason": out.Reason})
		return nil
	}
	res := webhookResult(input, out, body, time.Now())
	if out.Job != "" && !jobMatches(mon.JobMatch, out.Job) {
		m.addUnmatched(r.Context(), backupUnmatched{Channel: "webhook", ClientID: mon.ClientID, Source: mon.Source, Sender: mon.Name,
			Job: out.Job, Status: out.Status, Summary: trimRunes(out.Message, 300), Raw: res.Raw, Result: res})
		httpx.OK(w, map[string]any{"ok": true, "ignored": true,
			"reason": fmt.Sprintf("job %q is not the job this monitor watches (%q); it is listed under Unmatched", out.Job, mon.JobMatch)})
		return nil
	}
	stored, err := m.recordBackupResult(r.Context(), mon, res)
	if err != nil {
		return failed(err, mon.ID)
	}
	httpx.JSON(w, http.StatusAccepted, map[string]any{"ok": true, "status": out.Status, "job": out.Job, "duplicate": !stored})
	return nil
}

// webhookResult builds the result from a webhook's fields: times, size, and duration when the payload has them.
func webhookResult(input *backupInput, out backupOutcome, body []byte, now time.Time) backupResult {
	res := backupResult{Channel: "webhook", Job: out.Job, Part: out.Part, Status: out.Status, Unread: out.unread(), Message: out.Message, Raw: string(body)}
	if res.Raw == "" {
		res.Raw = input.get("any")
	}
	res.StartedAt = parseLooseTime(input.get("started_at|start_time|started"), now)
	res.FinishedAt = parseLooseTime(input.get("finished_at|end_time|finished|timestamp"), now)
	if n, err := strconv.ParseInt(strings.TrimSpace(input.get("size_bytes|size")), 10, 64); err == nil && n >= 0 {
		res.SizeBytes = &n
	}
	if n, err := strconv.Atoi(strings.TrimSpace(input.get("duration_seconds|duration"))); err == nil && n >= 0 && n <= maxDuration {
		res.DurationSeconds = &n
	}
	if res.DurationSeconds == nil && res.StartedAt != nil && res.FinishedAt != nil && res.FinishedAt.After(*res.StartedAt) {
		if d := int(res.FinishedAt.Sub(*res.StartedAt).Seconds()); d <= maxDuration {
			res.DurationSeconds = &d
		}
	}
	job := strings.ToLower(res.Job)
	if res.Part != "" {
		job += "/" + strings.ToLower(res.Part) // two servers can finish at the same time
	}
	if res.FinishedAt != nil {
		res.DedupeKey = "webhook:" + job + ":" + res.FinishedAt.UTC().Format(time.RFC3339) + ":" + res.Status
	} else {
		// Without a time, repeated calls in the same minute are one result (a retrying or looping sender).
		res.DedupeKey = "webhook:" + job + ":none:" + res.Status + ":" + now.UTC().Format("2006-01-02T15:04")
	}
	return res
}

// ---------------------------------------------------------------- SNMP traps

var (
	snmpMu     sync.Mutex
	snmpListen string // the address the trap receiver listens on, once it does
)

func snmpListening() string {
	snmpMu.Lock()
	defer snmpMu.Unlock()
	return snmpListen
}

// runTrapReceiver listens for SNMP v1 and v2c traps until ctx ends.
func (m *module) runTrapReceiver(ctx context.Context, addr string) {
	conn, err := net.ListenPacket("udp", addr)
	if err != nil {
		slog.Error("SNMP trap receiver could not listen", "addr", addr, "err", err)
		return
	}
	snmpMu.Lock()
	snmpListen = conn.LocalAddr().String()
	snmpMu.Unlock()
	slog.Info("SNMP trap receiver listening", "addr", conn.LocalAddr().String())
	go func() {
		<-ctx.Done()
		_ = conn.Close()
	}()
	buf := make([]byte, 65535)
	var window time.Time
	count := 0
	perSource := map[string]int{}
	for {
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		ip := ""
		if u, ok := from.(*net.UDPAddr); ok {
			ip = u.IP.String()
		}
		// At most trapsPerSecond traps a second, and trapsPerSourceSecond from one address: a flood from a misconfigured
		// device (or a forged one) must not swamp the database or crowd out the traps of other senders.
		if now := time.Now(); now.Sub(window) > time.Second {
			window, count = now, 0
			clear(perSource)
		}
		if perSource[ip] >= trapsPerSourceSecond {
			continue
		}
		perSource[ip]++
		if count++; count > trapsPerSecond || m.a.Maint.Active() { // nothing is stored in maintenance mode
			continue
		}
		pkt := parseTrap(buf[:n])
		if pkt == nil {
			continue
		}
		m.safely("snmp trap", func() { m.backupFromTrap(ctx, pkt, ip, trapRelay{}) })
	}
}

const (
	trapsPerSecond       = 200
	trapsPerSourceSecond = 50
)

// parseTrap decodes an SNMP v1 or v2c trap; nil for anything else. The decoder faces the network unauthenticated, so
// a panic in it is caught here and the packet dropped: it must never end the server (review B-25).
func parseTrap(b []byte) (pkt *gosnmp.SnmpPacket) {
	defer func() {
		if r := recover(); r != nil {
			slog.Warn("snmp trap: the decoder failed on a packet", "panic", r)
			pkt = nil
		}
	}()
	dec := &gosnmp.GoSNMP{}
	p, err := dec.UnmarshalTrap(append([]byte(nil), b...), false)
	if err != nil || p == nil || p.Version == gosnmp.Version3 {
		return nil
	}
	return p
}

// trapRelay is the agent that forwarded a trap; zero for a trap that reached the server's own receiver.
type trapRelay struct {
	DeviceID, ClientID int64
	At                 time.Time // when the agent received the trap (it may have waited for a connection)
	Key                string    // the same relayed trap is stored once
}

// trapPart is the part of a job a trap names. The address it came from tells nothing apart on a monitor that takes traps
// from one address, and its jobs then go on when that address changes.
func (mon *backupMonitor) trapPart(part, ip string) string {
	if _, err := netip.ParseAddr(strings.TrimSpace(mon.SNMPSource)); err == nil && part == ip {
		return ""
	}
	return part
}

// backupFromTrap routes a trap to the monitor whose source address, community, rules, and job match it; a trap no
// monitor claims goes to the unmatched list. A trap at the server's receiver goes only to monitors without a relay,
// and a relayed one only to the monitors that use that relay.
func (m *module) backupFromTrap(ctx context.Context, pkt *gosnmp.SnmpPacket, ip string, relay trapRelay) bool {
	input := trapInput(pkt, ip)
	var mons []*backupMonitor
	var err error
	if relay.DeviceID != 0 {
		// The relay must still belong to the monitor's client (a device can move to another client).
		mons, err = m.backupMatches(ctx, `snmp_enabled and snmp_relay_device_id = $1 and client_id = $2`, relay.DeviceID, relay.ClientID)
	} else {
		mons, err = m.backupMatches(ctx, `snmp_enabled and snmp_relay_device_id is null`)
	}
	if err != nil {
		return false
	}
	var claim []*backupMonitor
	for _, mon := range mons {
		// The server's receiver is open to the internet: a monitor there takes traps only from the sources it names.
		// It also needs a community: a forged source address inside the named range is not enough.
		if relay.DeviceID == 0 && (strings.TrimSpace(mon.SNMPSource) == "" || len(mon.SNMPCommunityEnc) == 0) {
			continue
		}
		if !addressMatches(mon.SNMPSource, ip) {
			continue
		}
		if len(mon.SNMPCommunityEnc) > 0 {
			c, err := m.a.Vault.Open(mon.SNMPCommunityEnc)
			if err != nil || (c != "" && subtle.ConstantTimeCompare([]byte(c), []byte(pkt.Community)) != 1) {
				continue // a community that cannot be read must not let every trap through
			}
		}
		out := mon.ruleSet("snmp").evaluate(input)
		if out.Ignored || !jobMatches(mon.JobMatch, out.Job) {
			continue
		}
		claim = append(claim, mon)
	}
	raw := "trap = " + input.get("trap") + "\nsource = " + ip + "\n" + input.get("varbinds")
	if mon := bestMonitor(claim); mon != nil {
		as := func(mon *backupMonitor) backupResult {
			out := mon.ruleSet("snmp").evaluate(input)
			res := backupResult{Channel: "snmp", Job: out.Job, Part: mon.trapPart(out.Part, ip), Status: out.Status, Unread: out.unread(), Message: out.Message, Raw: raw}
			if !relay.At.IsZero() {
				at := relay.At
				res.FinishedAt, res.DedupeKey = &at, relay.Key
			}
			return res
		}
		if _, err := m.recordBackupResult(ctx, mon, as(mon)); err != nil {
			slog.Warn("record SNMP backup result", "monitor", mon.ID, "err", err)
			return true
		}
		m.jobGoesTo(ctx, mon, claim, as)
		return true
	}
	var src *backupSource
	for _, s := range backupSources {
		for _, r := range s.SNMPDetect {
			if r.match(input) {
				src = s
			}
		}
	}
	rs, key := backupSourceByKey["generic"].SNMP, ""
	if src != nil {
		rs, key = src.SNMP, src.Key
	}
	out := rs.evaluate(input)
	if out.Ignored {
		return false
	}
	m.addUnmatched(ctx, backupUnmatched{Channel: "snmp", ClientID: relay.ClientID, DeviceID: relay.DeviceID, Source: key, Sender: ip,
		Job: out.Job, Status: out.Status, Summary: "Trap " + input.get("trap"), Raw: raw,
		Result: backupResult{Channel: "snmp", Job: out.Job, Status: out.Status, Unread: out.unread(), Message: out.Message}})
	return false
}

// ---------------------------------------------------------------- worker

// backupTick runs every minute: health (a missed backup or a problem that cleared) and the agent's collection runs.
func (m *module) backupTick(ctx context.Context) {
	mons, err := m.backupMonitors(ctx, `true`)
	if err != nil {
		return
	}
	now := time.Now()
	for _, mon := range mons {
		if ctx.Err() != nil {
			return
		}
		m.applyBackupHealth(ctx, mon, now, false)
	}
	rows, err := m.a.DB.Query(ctx, `select agent_device_id, source, min(agent_every_minutes), min(coalesce(agent_last_run_at, 'epoch'))
		from backup_monitors where agent_enabled and agent_device_id is not null group by 1, 2`)
	if err != nil {
		return
	}
	type group struct {
		device int64
		source string
		every  int
		last   time.Time
	}
	var due []group
	for rows.Next() {
		var g group
		if rows.Scan(&g.device, &g.source, &g.every, &g.last) == nil && now.Sub(g.last) >= time.Duration(g.every)*time.Minute {
			due = append(due, g)
		}
	}
	rows.Close()
	for _, g := range due {
		if !m.hub.online(g.device) {
			continue
		}
		if src := backupSourceByKey[g.source]; src != nil && src.AgentScript != "" {
			if err := m.collectBackups(ctx, g.device, src); err != nil {
				slog.Warn("collect backups", "device", g.device, "source", g.source, "err", err)
			}
		}
	}
}

// backupScriptJob is a run of the source's report script on a device.
func (m *module) backupScriptJob(ctx context.Context, deviceID int64, src *backupSource) (jobSpec, error) {
	var scriptID int64
	err := m.a.DB.QueryRow(ctx, `select id from scripts where lower(name) = lower($1) and archived_at is null`, src.AgentScript).Scan(&scriptID)
	if errors.Is(err, pgx.ErrNoRows) {
		return jobSpec{}, httpx.BadRequest("the script \"" + src.AgentScript + "\" is missing or archived")
	}
	if err != nil {
		return jobSpec{}, err
	}
	s, err := m.loadScript(ctx, scriptID)
	if err != nil {
		return jobSpec{}, err
	}
	return m.scriptJob(ctx, s, deviceID, nil, "", false)
}

// collectBackups queues the source's report script on a device and records the run on every monitor it serves.
func (m *module) collectBackups(ctx context.Context, deviceID int64, src *backupSource) error {
	spec, err := m.backupScriptJob(ctx, deviceID, src)
	if err != nil {
		return err
	}
	spec.Source, spec.SourceRef, spec.ExpiresIn, spec.Name = "system", collectionRefPrefix+src.Key, time.Hour, "Collect backups: "+src.Name
	if _, err := m.createJob(ctx, spec); err != nil {
		return err
	}
	_, err = m.a.DB.Exec(ctx, `update backup_monitors set agent_last_run_at = now() where agent_enabled and agent_device_id = $1 and source = $2`,
		deviceID, src.Key)
	return err
}

// collectionRefPrefix starts the source_ref of a collection run: "backup:<source key>" (collectBackups).
const collectionRefPrefix = "backup:"

// afterBackupCollection notes on the monitors a collection run serves what the run said when it stored no result, so
// a monitor that keeps waiting says why (the report script could not read the product's history, found nothing, or
// failed). A run that stored a result clears the note.
func (m *module) afterBackupCollection(ctx context.Context, deviceID int64, sourceKey string, stored int, lineProblems []string,
	status, output string) {
	problem := ""
	if stored == 0 {
		problem = collectionProblem(status, output, lineProblems)
	}
	if _, err := m.a.DB.Exec(ctx, `update backup_monitors set agent_problem = $3
		where agent_enabled and agent_device_id = $1 and source = $2 and agent_problem <> $3`, deviceID, sourceKey, problem); err != nil {
		slog.Warn("backup collection problem", "device", deviceID, "source", sourceKey, "err", err)
	}
}

// collectionProblem says why a collection run stored no result: its report lines that could not be stored, the
// script's own words (its KJ-BACKUP and KJ-BACKUP-JOBS lines aside), else how the run ended.
func collectionProblem(status, output string, lineProblems []string) string {
	if len(lineProblems) > 0 {
		return clipText("Its report lines were not stored: "+strings.Join(lineProblems, "; "), 500)
	}
	var lines []string
	for _, l := range strings.Split(output, "\n") {
		if l = strings.TrimSpace(l); l != "" && !backupLine.MatchString(l) && !backupJobsLine.MatchString(l) {
			lines = append(lines, l)
		}
	}
	switch text := strings.Join(lines, " "); {
	case text != "":
		return clipText(text, 500)
	case status == "timeout":
		return "The collection ran longer than its time limit and was stopped."
	case status == "canceled":
		return "The collection was canceled."
	case status == "failed":
		return "The collection failed without saying why."
	}
	return "The collection found no backups to report."
}

// weakCommunity reports whether an SNMP community is too easy to guess for the server's own receiver: shorter than 8
// characters or a well-known default.
func weakCommunity(c string) bool {
	c = strings.ToLower(strings.TrimSpace(c))
	switch c {
	case "public", "private", "community", "snmp", "snmptrap", "monitor", "manager", "admin", "default", "secret", "password", "cisco":
		return true
	}
	return len(c) < 8
}
