package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/jackc/pgx/v5"

	"kajigger/internal/access"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

func (m *module) mountRoutes(r chi.Router) {
	h := httpx.H
	r.Route("/jit", func(j chi.Router) {
		j.Use(m.suspensionGuard)
		j.Get("/summary", h(m.summary))

		j.Get("/requests", h(m.listRequests))
		j.Get("/requests/{id}", h(m.getRequest))
		j.Post("/requests/{id}/claim", h(m.claimRequest))
		j.Post("/requests/{id}/decide", h(m.decideRequest))
		j.Post("/requests/{id}/rule-draft", h(m.ruleDraft))
		j.Post("/requests/{id}/reputation/refresh", h(m.refreshReputation))

		// VirusTotal hash reputation (section 10): settings are for administrators only.
		j.Get("/virustotal", h(m.getVT))
		j.Put("/virustotal", h(m.putVT))
		j.Post("/virustotal/test", h(m.testVT))
		j.Get("/reputation/{sha256}", h(m.getReputation))

		j.Get("/leases", h(m.listLeases))
		j.Get("/leases/{id}", h(m.getLease))
		j.Post("/leases/{id}/revoke", h(m.revokeLease))
		j.Post("/leases/{id}/renew", h(m.renewLease))

		j.Get("/rules", h(m.listRules))
		j.Post("/rules", h(m.createRule))
		j.Post("/rules/simulate", h(m.simulateRule))
		j.Get("/rules/{id}", h(m.getRule))
		j.Put("/rules/{id}", h(m.updateRule))
		for _, step := range []string{"submit", "approve", "publish", "archive"} {
			j.Post("/rules/{id}/"+step, h(m.ruleStep(step)))
		}

		j.Get("/guardrails", h(m.getGuardrails))
		j.Put("/guardrails", h(m.putGuardrails))
		j.Get("/settings", h(m.getSettings))
		j.Put("/settings", h(m.putSettings))

		j.Get("/catalog", h(m.listCatalog))
		j.Post("/catalog", h(m.saveCatalog))
		j.Get("/catalog/{id}", h(m.getCatalog))
		j.Put("/catalog/{id}", h(m.saveCatalog))
		j.Delete("/catalog/{id}", h(m.deleteCatalog))

		j.Get("/blocklist", h(m.getBlocklist))
		j.Post("/blocklist/profiles", h(m.saveProfile))
		j.Put("/blocklist/profiles/{id}", h(m.saveProfile))
		j.Post("/blocklist/profiles/{id}/entries", h(m.saveEntry))
		j.Post("/blocklist/entries", h(m.saveEntry)) // profile_id in the body
		j.Put("/blocklist/entries/{id}", h(m.saveEntry))
		j.Delete("/blocklist/entries/{id}", h(m.deleteEntry))

		j.Get("/exceptions", h(m.listExceptions))
		j.Post("/exceptions", h(m.createException))
		j.Delete("/exceptions/{id}", h(m.revokeException))

		j.Get("/devices/{id}", h(m.getDevice))
		j.Post("/devices/{id}/approve-key", h(m.approveKey))
		j.Post("/devices/{id}/revoke-key", h(m.revokeKey))
		j.Post("/devices/{id}/reject-key", h(m.rejectKey))
		j.Post("/devices/{id}/native-hold/clear", h(m.clearNativeHold))
		j.Post("/devices/{id}/techmode", h(m.startTechmode))
		j.Post("/techmode/{lease_id}/launch", h(m.techmodeLaunch))

		j.Get("/qr/{challenge_id}", h(m.getQR))
		j.Post("/qr/{challenge_id}/approve", h(m.approveQR))
		j.Post("/qr/{challenge_id}/deny", h(m.denyQR))

		j.Post("/emergency", h(m.emergency))
		j.Get("/keys", h(m.listKeys))
		j.Post("/keys/rotate", h(m.rotateKey))
		j.Post("/keys/{key_id}/retire", h(m.forceRetireKey))
		j.Get("/audit", h(m.listAudit))
		j.Get("/capabilities", h(m.getCapabilities)) // contract 2 (D26): 501 until WS2

		notYet := h(func(w http.ResponseWriter, r *http.Request) error {
			return &httpx.Error{Status: http.StatusNotImplemented, Message: "the mobile app is not available yet", Code: "not_implemented"}
		})
		j.Post("/mobile/enroll", notYet)
		j.Post("/mobile/push-test", notYet)
	})
}

// suspensionGuard refuses every JIT write by a suspended technician. The one exception is the emergency route, whose
// handler allows them only "halt": stopping elevation must never be harder than allowing it.
func (m *module) suspensionGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u := auth.From(r.Context())
		if u != nil && r.Method != http.MethodGet && r.Method != http.MethodHead && !strings.HasSuffix(r.URL.Path, "/jit/emergency") &&
			m.suspended(r.Context(), u.ID) {
			httpx.Fail(w, r, httpx.Forbidden("you are suspended from admin access"))
			return
		}
		next.ServeHTTP(w, r)
	})
}

// likePattern escapes q for ILIKE and wraps it in wildcards.
func likePattern(q string) string {
	return "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
}

// scopedGlobal is scoped for tables with global rows (null client): with client_id and include_global=1, the client's
// rows and the global ones.
func (w *where) scopedGlobal(r *http.Request, col string) {
	w.conds = append(w.conds, access.FilterArgs(r, col, &w.args, true))
	if cid, ok := httpx.QInt64(r, "client_id"); ok {
		if v := r.URL.Query().Get("include_global"); v == "1" || v == "true" {
			w.add("("+col+" = ? or "+col+" is null)", cid)
		} else {
			w.add(col+" = ?", cid)
		}
	}
}

// where builds a SQL condition list with positional arguments.
type where struct {
	conds []string
	args  []any
}

func (w *where) add(cond string, args ...any) {
	for _, a := range args {
		w.args = append(w.args, a)
		cond = strings.Replace(cond, "?", "$"+strconv.Itoa(len(w.args)), 1)
	}
	w.conds = append(w.conds, cond)
}

func (w *where) sql() string {
	if len(w.conds) == 0 {
		return "true"
	}
	return strings.Join(w.conds, " and ")
}

// scoped adds the technician's client access and the optional client_id filter on col.
func (w *where) scoped(r *http.Request, col string, nullOK bool) {
	w.conds = append(w.conds, access.FilterArgs(r, col, &w.args, nullOK))
	if cid, ok := httpx.QInt64(r, "client_id"); ok {
		w.add(col+" = ?", cid)
	}
}

func sortClause(r *http.Request, allowed map[string]string, def string) string {
	s := r.URL.Query().Get("sort")
	desc := strings.HasPrefix(s, "-")
	if col, ok := allowed[strings.TrimPrefix(s, "-")]; ok {
		if desc {
			return col + " desc nulls last"
		}
		return col + " asc nulls last"
	}
	return def
}

func csv(r *http.Request, name string) []string {
	var out []string
	for _, v := range strings.Split(r.URL.Query().Get(name), ",") {
		if v = strings.TrimSpace(v); v != "" {
			out = append(out, v)
		}
	}
	return out
}

func (m *module) list(w http.ResponseWriter, r *http.Request, sel, from string, wh *where, order string) error {
	return m.listThen(w, r, sel, from, wh, order, nil)
}

// listThen is list with a step that adds fields to the page of rows before it is returned.
func (m *module) listThen(w http.ResponseWriter, r *http.Request, sel, from string, wh *where, order string,
	then func(ctx context.Context, items []map[string]any) error) error {
	ctx := r.Context()
	var total int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) from `+from+` where `+wh.sql(), wh.args...).Scan(&total); err != nil {
		return err
	}
	limit, offset := httpx.QInt(r, "limit", 50, 1, 500), httpx.QInt(r, "offset", 0, 0, 1<<30)
	args := append(wh.args, limit, offset)
	items, err := m.a.QueryMaps(ctx, `select `+sel+` from `+from+` where `+wh.sql()+` order by `+order+
		fmt.Sprintf(` limit $%d offset $%d`, len(args)-1, len(args)), args...)
	if err != nil {
		return err
	}
	if then != nil {
		if err := then(ctx, items); err != nil {
			return err
		}
	}
	httpx.OK(w, httpx.List{Items: items, Total: total})
	return nil
}

// GET /jit/summary
func (m *module) summary(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	wh := &where{}
	wh.scoped(r, "client_id", false)
	out := map[string]any{}
	var awaiting, security int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where state in ('awaiting_approval', 'awaiting_confirmation')),
			count(*) filter (where state = 'awaiting_approval' and needs_security) from jit_requests where `+wh.sql(), wh.args...).Scan(&awaiting, &security); err != nil {
		return err
	}
	var active, unverified, disposalOpen int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where state in ('starting', 'active', 'closing')),
			count(*) filter (where state = 'closure_unverified'),
			count(*) filter (where disposal_state in ('pending', 'retrying', 'intervention')) from jit_leases where `+wh.sql(), wh.args...).
		Scan(&active, &unverified, &disposalOpen); err != nil {
		return err
	}
	dw := &where{}
	dw.scoped(r, "d.client_id", false)
	var keyChanges, behind int64
	if err := m.a.DB.QueryRow(ctx, `select count(*) filter (where b.state = 'changed_pending'),
			count(*) filter (where b.state = 'approved' and (b.policy_revision_acked <> b.policy_revision_sent or `+policyStaleSQL+`))
		from jit_brokers b join devices d on d.id = b.device_id where `+dw.sql(), dw.args...).Scan(&keyChanges, &behind); err != nil {
		return err
	}
	keyDevices, err := m.a.QueryMaps(ctx, `select b.device_id, coalesce(d.display_name, d.hostname) as device_name, d.client_id, c.name as client_name,
			b.pending_since from jit_brokers b join devices d on d.id = b.device_id join clients c on c.id = d.client_id
		where b.state = 'changed_pending' and `+dw.sql()+` order by b.pending_since desc nulls last limit 100`, dw.args...)
	if err != nil {
		return err
	}
	out["key_change_devices"] = keyDevices
	var halted bool
	_ = m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_halts where resumed_at is null and scope_type = 'global')`).Scan(&halted)
	out["awaiting_approval"], out["awaiting_security_review"] = awaiting, security
	out["active_leases"], out["closure_unverified"], out["disposal_open"] = active, unverified, disposalOpen
	out["key_changes"], out["policy_unacknowledged"] = keyChanges, behind
	out["global_halt"] = halted
	httpx.OK(w, out)
	return nil
}

const requestFrom = `jit_requests r join devices d on d.id = r.device_id join clients c on c.id = r.client_id left join users cu on cu.id = r.claimed_by
	left join jit_decisions rd on rd.id = r.decision_id`

// requestRow is a request as the API lists it. next_action says what the user does next (contract section 3.1): a
// native approval is used by a prompt, never by Run now, so while the request's prompt is open it waits for it, and once
// no prompt is open the user starts the program again (restart_program, section 11.6; a lab finding: it read run_now).
const requestRow = `r.id, r.client_id, c.name as client_name, r.device_id, coalesce(d.display_name, d.hostname) as device_name, r.requester_name,
	r.requester_sid, r.kind, r.display_name, r.state, r.version, r.attempts as ask_count, r.created_at, r.last_seen_at, r.expires_at, cu.name as claimed_by,
	r.claimed_by as claimed_by_id, r.flags, r.reason_code, r.needs_security, r.sha256, r.item_id, (r.eval_result->>'action') as evaluation,
	d.online as device_online, r.route, coalesce(r.eval_result->>'evidence_class', r.evidence_class) as evidence_class,
	rd.state as decision_state, rd.redeem_until,
	case when r.state = 'approved' and rd.state = 'redeemable' and coalesce(rd.route, r.route) = 'native_uac' then
			case when exists(select 1 from jit_attempts na where na.request_id = r.id and na.state in ('observed', 'verified', 'waiting', 'ready'))
				then 'wait' else 'restart_program' end
		when r.state = 'approved' and rd.state = 'redeemable' then 'run_now'
		when r.state = 'approved' and rd.state = 'reserved' then 'wait'
		when r.state = 'awaiting_confirmation' then 'confirm'
		when r.state in ('captured', 'evaluating', 'awaiting_approval') then 'wait'
		when r.state = 'denied' then 'contact_it'
		else 'none' end as next_action`

// GET /jit/requests
func (m *module) listRequests(w http.ResponseWriter, r *http.Request) error {
	wh := &where{}
	wh.scoped(r, "r.client_id", false)
	if states := csv(r, "state"); len(states) > 0 {
		wh.add("r.state = any(?)", states)
	}
	if kinds := csv(r, "kind"); len(kinds) > 0 {
		wh.add("r.kind = any(?)", kinds)
	}
	if id, ok := httpx.QInt64(r, "device_id"); ok {
		wh.add("r.device_id = ?", id)
	}
	if r.URL.Query().Get("evidence") == "problem" {
		wh.add("r.flags && ?", problemFlags)
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		like := "%" + strings.NewReplacer(`\`, `\\`, "%", `\%`, "_", `\_`).Replace(q) + "%"
		wh.add("(r.display_name ilike ? or r.requester_name ilike ? or d.hostname ilike ? or r.sha256 = lower(?))", like, like, like, q)
	}
	order := sortClause(r, map[string]string{"created_at": "r.created_at", "last_seen_at": "r.last_seen_at", "expires_at": "r.expires_at",
		"state": "r.state", "display_name": "r.display_name", "device_name": "d.hostname", "ask_count": "r.attempts", "id": "r.id"}, "r.created_at desc")
	return m.listThen(w, r, requestRow, requestFrom, wh, order, m.addApproveNeedsSecurity)
}

// addApproveNeedsSecurity sets approve_needs_security on request rows: true when approving the request needs a
// technician with jit.security, for any reason recorded with it (approveNeedsSecurity, the rule decideRequest enforces).
// A row whose request is gone reads true: nothing is offered for approval that may not be approvable.
func (m *module) addApproveNeedsSecurity(ctx context.Context, items []map[string]any) error {
	ids := make([]int64, 0, len(items))
	for _, it := range items {
		it["approve_needs_security"] = true
		if id, ok := it["id"].(int64); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	rows, err := m.a.DB.Query(ctx, `select id, needs_security, native from jit_requests where id = any($1)`, ids)
	if err != nil {
		return err
	}
	type recorded struct {
		ID       int64
		Security bool
		Native   []byte
	}
	reqs, err := pgx.CollectRows(rows, pgx.RowToStructByPos[recorded])
	if err != nil {
		return err
	}
	needs := make(map[int64]bool, len(reqs))
	for _, q := range reqs {
		needs[q.ID] = approveNeedsSecurity(q.Security, q.Native)
	}
	for _, it := range items {
		if id, ok := it["id"].(int64); ok {
			if n, found := needs[id]; found {
				it["approve_needs_security"] = n
			}
		}
	}
	return nil
}

// requestEventLimit is the most events a request or lease page lists (the newest).
const requestEventLimit = 1000

// GET /jit/requests/{id}
func (m *module) getRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	wh := &where{}
	wh.scoped(r, "r.client_id", false)
	wh.add("r.id = ?", id)
	row, err := m.a.QueryMap(ctx, `select `+requestRow+`, r.local_id, r.logon_id, r.session_id, r.manifest_digest, r.params, r.reason, r.ticket_ref,
			r.ticket_id, t.number as ticket_number, t.subject as ticket_subject, r.evidence, r.trace, r.eval_result, r.local_decision, r.user_message,
			r.decision_id, r.cooldown_until, r.linked_from, r.updated_at, d.serial as device_serial, d.folder_id as device_folder_id,
			(select f.name from device_folders f where f.id = d.folder_id and f.kind = 'folder') as device_folder_name, r.source,
			r.manifest_version, r.revision, r.native
		from `+requestFrom+` left join tickets t on t.id = r.ticket_id where `+wh.sql(), wh.args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("request")
	}
	if err != nil {
		return err
	}
	if err := m.addApproveNeedsSecurity(ctx, []map[string]any{row}); err != nil {
		return err
	}
	// The linked ticket's number and subject only for technicians who may see tickets (review A2-18).
	if u := auth.From(ctx); u == nil || !u.Can("tickets.view") {
		row["ticket_number"], row["ticket_subject"] = nil, nil
	}
	// The exact argument string may hold secrets: only jit.security sees it (section 5.1), from the file evidence and
	// from what a native prompt showed alike.
	if u := auth.From(ctx); u == nil || !u.Can("jit.security") {
		hideExact := func(holder any) {
			if h, ok := holder.(map[string]any); ok {
				if args, ok := h["arguments"].(map[string]any); ok {
					delete(args, "exact")
					args["exact_hidden"] = true
				}
			}
		}
		hideExact(row["evidence"])
		if n, ok := row["native"].(map[string]any); ok {
			hideExact(n["observation"])
		}
	}
	// What an approval would tell the approver about continuation (the dialog shows it and sends it back).
	if n, ok := row["native"].(map[string]any); ok {
		var nr wire.NativeRequest
		raw, _ := json.Marshal(n)
		_ = json.Unmarshal(raw, &nr)
		cont := wire.ContinuationUserYes
		if devID, ok := row["device_id"].(int64); ok {
			if bv, err := loadBrokerV2(ctx, m.a.DB, devID); err == nil {
				cid, _ := row["client_id"].(int64)
				cont = nativeContinuation(m.loadLifeSettings(ctx, cid), bv, &nr)
			}
		}
		n["continuation_if_approved"] = cont
	}
	if row["decisions"], err = m.a.QueryMaps(ctx, `select id, kind, actor_type, user_id, user_name, action, rule_id, rule_revision, minutes,
			request_version, user_note, internal_note, grant_state, grant_refusal, created_at, state, approved_at, redeem_until, slot_id::text as slot_id,
			route, reason_code, ended_at, continuation from jit_decisions where request_id = $1 order by id`, id); err != nil {
		return err
	}
	if row["attempts"], err = m.a.QueryMaps(ctx, `select attempt_id, decision_id, route, state, manifest_digest, intent_id::text as intent_id,
			grant_id::text as grant_id, lease_uid, reason_code, created_at, expires_at, prompt_id, evidence_class, preview, updated_at
		from jit_attempts where request_id = $1 order by received_at, id`, id); err != nil {
		return err
	}
	// Grants without their signed statements.
	if row["grants"], err = m.a.QueryMaps(ctx, `select id::text as id, decision_id, type, state, execution_seconds, redeem_by, redeemed_at, lease_uid,
			technician_id, aud, boot_id, created_at, attempt_id, slot_id::text as slot_id, route, fate, fate_reason, fate_at
		from jit_grants where request_id = $1 order by created_at`, id); err != nil {
		return err
	}
	if row["leases"], err = m.a.QueryMaps(ctx, `select id, lease_uid, kind, state, started_at, deadline, account, verified, outcome,
			coalesce(outcome->'no_record' = 'true'::jsonb, false) as no_record, revoke_requested_at, presence_lost_at, created_at, updated_at,
			route, attempt_id, access, disposal_state, disposal, exchange, workload, details
		from jit_leases where request_id = $1 order by id`, id); err != nil {
		return err
	}
	// The request's history: events of its own device only (a device can name any request number in what it reports),
	// the newest requestEventLimit of them.
	events, err := m.a.QueryMaps(ctx, `select * from (select id, device_id, seq, kind, body, created_at from jit_events
		where request_id = $1 and device_id = (select device_id from jit_requests where id = $1) order by id desc limit $2) e order by id`,
		id, requestEventLimit)
	if err != nil {
		return err
	}
	rawBodies(events)
	row["events"] = events
	httpx.OK(w, row)
	return nil
}

// POST /jit/requests/{id}/claim {version}: coordination only; it does not change the version.
func (m *module) claimRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Version int `json:"version"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	u := auth.From(ctx)
	var clientID int64
	var version int
	var state string
	err = m.a.DB.QueryRow(ctx, `select client_id, version, state from jit_requests where id = $1`, id).Scan(&clientID, &version, &state)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("request")
	}
	if err != nil {
		return err
	}
	if version != in.Version {
		return errConflict("the request changed; reload it", "stale_version")
	}
	if !isPending(state) {
		return errConflict("the request is "+state, "stale_state")
	}
	tag, err := m.a.DB.Exec(ctx, `update jit_requests set claimed_by = $2, claimed_at = now() where id = $1 and version = $3`, id, u.ID, in.Version)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errConflict("the request changed; reload it", "stale_version")
	}
	m.a.Audit(r, "jit.claim", "jit_request", id, clientID, "Claimed admin access request")
	httpx.OK(w, map[string]any{"id": id, "claimed_by": u.Name, "claimed_by_id": u.ID, "version": version})
	return nil
}

type decideInput struct {
	Version        int    `json:"version"`
	Action         string `json:"action"` // approve | deny | needs_info
	UserNote       string `json:"user_note"`
	InternalNote   string `json:"internal_note"`
	Minutes        int    `json:"minutes"`
	TicketID       *int64 `json:"ticket_id"`
	IdempotencyKey string `json:"idempotency_key"`
	// The acknowledgments a native approval may need (section 8; nativeAcks says which): nothing identifies the
	// program, what the approval lets through, and what is unknown (one for every unidentified prompt, delegation item
	// 107); Windows shows no verified publisher; the location does not name the program Windows will start.
	AcknowledgeUnidentified          bool `json:"acknowledge_unidentified"`
	AcknowledgeNoVerifiedPublisher   bool `json:"acknowledge_no_verified_publisher"`
	AcknowledgePublisherInconsistent bool `json:"acknowledge_publisher_inconsistent"`
	// Continuation is what the approval dialog told the approver about a native prompt's continuation (auto or
	// user_yes; missing counts as user_yes). The grant says auto only when this and the server's own answer are both auto.
	Continuation string `json:"continuation"`
}

// acknowledged says whether the decide body carries the acknowledgment named by its field.
func (in decideInput) acknowledged(field string) bool {
	return map[string]bool{ackUnidentified.Field: in.AcknowledgeUnidentified, ackNoVerifiedPublisher.Field: in.AcknowledgeNoVerifiedPublisher,
		ackPublisherInconsistent.Field: in.AcknowledgePublisherInconsistent}[field]
}

// nativeApprovable says whether a technician may approve a native request (docs/api/jit.md "decide"), and returns the
// acknowledgments the approval gave: never a com_class prompt or a class the native route does not use; an
// unidentified one (also one whose details were not read, nativeDetailsChecked) only while native_unidentified is
// technician; a displayed one only while native_displayed lets it through (native_class.go); and each acknowledgment
// nativeAcks asks for must be in the body. Who may approve (jit.security) is approveSecurityWhy's.
func nativeApprovable(n *wire.NativeRequest, ls lifeSettings, in decideInput) ([]nativeAck, error) {
	nativeDetailsChecked(n) // a record stored before the server read unread details as unidentified
	switch {
	case n.Observation.Kind == wire.PromptComClass:
		return nil, errConflict("a Windows component prompt cannot be approved on the native route", "unsupported_route")
	case nativeClassValid(n) != "":
		return nil, errConflict("this prompt's evidence class is not one the native route uses", "program_unidentified")
	case n.EvidenceClass == wire.EvidenceUnidentified && ls.NativeUnidentified != wire.NativeUnidentifiedTechnician:
		return nil, errConflict("this client's settings do not let technicians approve a prompt whose program could not be read", "program_unidentified")
	case n.EvidenceClass == wire.EvidenceDisplayed && !nativeDisplayedAllowed(n, ls.NativeDisplayed):
		return nil, errConflict("this client's settings do not let technicians approve a prompt the device could not examine", "program_unexamined")
	}
	acks := nativeAcks(n)
	for _, a := range acks {
		if !in.acknowledged(a.Field) {
			return nil, httpx.BadRequest("approve this prompt only with " + a.Field + ": " + a.Sentence)
		}
	}
	return acks, nil
}

// POST /jit/requests/{id}/decide
//
// Contract 2: approving records a redeemable decision and tells the device; the grant is issued only for an attempt
// the device sends afterwards (D23).
func (m *module) decideRequest(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in decideInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.UserNote, in.InternalNote = clip(in.UserNote, 1000), clip(in.InternalNote, 4000)
	in.IdempotencyKey = clip(in.IdempotencyKey, 100)
	if in.Action != "approve" && in.Action != "deny" && in.Action != "needs_info" {
		return httpx.BadRequest("action must be approve, deny, or needs_info")
	}
	if in.Action == "deny" && in.UserNote == "" {
		return httpx.BadRequest("a denial needs a note for the user")
	}
	if in.Action == "needs_info" && in.UserNote == "" {
		return httpx.BadRequest("say what information you need in user_note")
	}
	switch wire.Continuation(in.Continuation) {
	case "", wire.ContinuationUserYes, wire.ContinuationAuto:
	default:
		return httpx.BadRequest("continuation must be auto or user_yes")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, false); err != nil {
		return err
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	// The same decision again (a retried click): its outcome, not a second decision.
	if in.IdempotencyKey != "" {
		var prior int64
		var grantState string
		var refusal *string
		err := m.a.DB.QueryRow(ctx, `select id, grant_state, grant_refusal from jit_decisions where user_id = $1 and idempotency_key = $2 and request_id = $3`,
			u.ID, in.IdempotencyKey, id).Scan(&prior, &grantState, &refusal)
		if err == nil {
			return m.decisionAnswer(w, r, id, prior, grantState, derefS(refusal))
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
	}
	var deviceID, clientID int64
	var route string
	if err := m.a.DB.QueryRow(ctx, `select device_id, client_id, route from jit_requests where id = $1`, id).Scan(&deviceID, &clientID,
		&route); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("request")
		}
		return err
	}
	// Denying and asking for information stay possible; nothing can act on an approval (contract 4.1).
	if in.Action == "approve" && adminAccessOff(ctx, deviceID) {
		return errAdminAccessOff()
	}
	// A native approval needs the policy to keep the route on now, not only when the prompt arrived (review M2).
	if in.Action == "approve" && wire.Route(route) == wire.RouteNativeUAC && !rmmPolicyNative(ctx, deviceID) {
		return errConflict(nativeOffApproveMessage, "native_route_off")
	}
	s, err := m.loadSettings(ctx, clientID)
	if err != nil {
		return err
	}
	b, err := m.loadBroker(ctx, deviceID)
	if err != nil {
		return err
	}
	ls := m.loadLifeSettings(ctx, clientID)
	var decisionID int64
	var display string
	var notices []string
	var acked []nativeAck // the acknowledgments the approval gave
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		// Lock order everywhere: broker row, decision, request. Two technicians deciding at once queue here; the second
		// finds the version moved.
		if _, err := tx.Exec(ctx, `select 1 from jit_brokers where device_id = $1 for update`, deviceID); err != nil {
			return err
		}
		var version int
		var state, kind string
		var security bool
		var result, nativeRaw []byte
		if err := tx.QueryRow(ctx, `select version, state, kind, needs_security, eval_result, display_name, route, native
			from jit_requests where id = $1 for update`, id).Scan(&version, &state, &kind, &security, &result, &display, &route, &nativeRaw); err != nil {
			return err
		}
		if version != in.Version {
			return errConflict("the request changed since you loaded it; reload and decide again", "stale_version")
		}
		if state != "awaiting_approval" && state != "awaiting_confirmation" {
			return errConflict("the request is "+state, "stale_state")
		}
		if (kind == "techmode" || kind == "techmode_launch") && in.Action != "deny" {
			return httpx.BadRequest("start or confirm Technician Mode from the device page; here a Technician Mode request can only be denied")
		}
		if security && !u.Can("jit.security") {
			return httpx.Forbidden("this request needs a technician with admin access security")
		}
		var res EvalResult
		_ = json.Unmarshal(result, &res)
		if in.Action == "approve" {
			switch {
			case !u.Can("jit.security") && approveNeedsSecurity(security, nativeRaw):
				// An unidentified prompt, or a command line not wholly shown to this technician (D21, WS7 review finding
				// 4; Fable's assessment ND-H1 and ND-M1); a request sent to security review was refused above, for any action.
				return httpx.Forbidden(approveSecurityWhy(security, nativeRaw))
			case route != string(wire.RouteNativeUAC) && res.AcknowledgeRequired:
				return httpx.BadRequest("this request needs an acknowledgment that only a native prompt can carry")
			}
		}
		notices = res.Notices
		maxMin := s.AppMaxS / 60
		if res.MaxSeconds > 0 {
			maxMin = min(maxMin, res.MaxSeconds/60)
		}
		minutes := in.Minutes
		continuation := ""
		if in.Action == "approve" {
			if minutes == 0 {
				minutes = maxMin
			}
			if minutes < 1 || minutes > maxMin {
				return httpx.BadRequest(fmt.Sprintf("minutes must be between 1 and %d", maxMin))
			}
			bv, err := loadBrokerV2(ctx, tx, deviceID)
			if err != nil {
				return err
			}
			if bv.needsUpdate() {
				return errConflict(bv.refusalText()+"; nothing can be approved until then", "update_required")
			}
			if route == string(wire.RouteNativeUAC) {
				var n wire.NativeRequest
				if json.Unmarshal(nativeRaw, &n) != nil {
					return errors.New("jit: stored native request does not parse")
				}
				var err error
				if acked, err = nativeApprovable(&n, ls, in); err != nil {
					return err
				}
				// A hold on the device's native route (a mismatch, or first processes repeatedly unseen) stands until a
				// technician with jit.security clears it.
				hold, err := nativeHoldOf(ctx, tx, deviceID)
				if err != nil {
					return err
				}
				if hold != nil {
					return errConflict(nativeHeldApproveMessage(hold.Reason), "native_route_held")
				}
				// Auto only when the approver was told so and it still holds; otherwise the user's own Yes continues it.
				continuation = string(wire.ContinuationUserYes)
				if wire.Continuation(in.Continuation) == wire.ContinuationAuto && nativeContinuation(ls, bv, &n) == wire.ContinuationAuto {
					continuation = string(wire.ContinuationAuto)
				}
			}
		}
		if in.TicketID != nil {
			// Linking a ticket adds notes to it and shows its number and subject here: it takes the ticket permission
			// (review A2-18).
			if !u.Can("tickets.edit") {
				return httpx.Forbidden("linking a ticket needs permission to edit tickets")
			}
			var tc *int64
			if err := tx.QueryRow(ctx, `select client_id from tickets where id = $1`, *in.TicketID).Scan(&tc); err != nil || tc == nil || *tc != clientID {
				return httpx.BadRequest("the ticket must belong to the request's client")
			}
			if _, err := tx.Exec(ctx, `update jit_requests set ticket_id = $2 where id = $1`, id, *in.TicketID); err != nil {
				return err
			}
		}
		var idem *string
		if in.IdempotencyKey != "" {
			idem = &in.IdempotencyKey
		}
		nd := newDecision{ClientID: clientID, DeviceID: deviceID, RequestID: id, RequestVersion: version, Kind: "request",
			ActorType: "technician", UserID: &u.ID, UserName: u.Name, Action: in.Action, UserNote: in.UserNote, InternalNote: in.InternalNote,
			Idem: idem, Route: route}
		if in.Action == "approve" {
			nd.Minutes, nd.State, nd.RedeemS, nd.Continuation = minutes, "redeemable", redeemSeconds(s, b), continuation
			for _, a := range acked {
				nd.InternalNote = strings.TrimSpace(nd.InternalNote + "\n[Approved acknowledging: " + a.Sentence + "]")
			}
		}
		var err error
		if decisionID, err = insertDecision(ctx, tx, nd); err != nil {
			return err
		}
		switch in.Action {
		case "approve":
			_, err = tx.Exec(ctx, `update jit_requests set state = 'approved', decision_id = $2, version = version + 1, updated_at = now(),
				reason_code = null, user_message = $3 where id = $1`, id, decisionID, nonEmpty(in.UserNote, nonEmpty(s.ApprovedText, "Approved.")))
		case "deny":
			_, err = tx.Exec(ctx, `update jit_requests set state = 'denied', decision_id = $2, version = version + 1, updated_at = now(),
				reason_code = 'policy_denied', user_message = $3, cooldown_until = now() + $4::int * interval '1 second' where id = $1`,
				id, decisionID, in.UserNote, s.DenialCooldownS)
		case "needs_info":
			_, err = tx.Exec(ctx, `update jit_requests set version = version + 1, updated_at = now(), user_message = $2,
				flags = array(select distinct unnest(array_append(flags, 'needs_info'))) where id = $1`, id, in.UserNote)
		}
		return err
	})
	if err != nil {
		return err
	}
	summary := fmt.Sprintf("%s admin access request #%d (%s)", map[string]string{"approve": "Approved", "deny": "Denied", "needs_info": "Asked for more information on"}[in.Action], id, display)
	if in.Action == "approve" && len(acked) > 0 {
		var said []string
		for _, a := range acked {
			said = append(said, a.Sentence)
		}
		summary += ", acknowledging: " + strings.Join(said, " ")
	}
	m.a.Audit(r, "jit.decide."+in.Action, "jit_request", id, clientID, summary)
	m.event(ctx, deviceID, clientID, id, "decision.recorded", techActor(u), map[string]any{"decision_id": decisionID, "action": in.Action,
		"minutes": in.Minutes, "version": in.Version, "route": route, "acknowledgments": nativeAckNames(acked),
		"notices": notices}) // what the approver was told was not checked
	switch in.Action {
	case "approve":
		m.ticketNote(ctx, id, fmt.Sprintf("Admin access request #%d for %s was approved by %s.", id, nonEmpty(display, "a program"), u.Name))
		ref, err := m.afterApproval(ctx, id, decisionID, techActor(u))
		if err != nil {
			return err
		}
		if ref != nil {
			_, _ = m.a.DB.Exec(ctx, `update jit_decisions set grant_state = 'refused', grant_refusal = $2 where id = $1`, decisionID, ref.Message)
			if ref.adminOff {
				return errAdminAccessOff()
			}
			return m.decisionAnswer(w, r, id, decisionID, "refused", ref.Message)
		}
		return m.decisionAnswer(w, r, id, decisionID, "none", "")
	case "deny":
		m.ticketNote(ctx, id, fmt.Sprintf("Admin access request #%d for %s was declined by %s. Note to the user: %s", id, nonEmpty(display, "a program"), u.Name, in.UserNote))
	}
	m.sendRequestState(ctx, id)
	return m.decisionAnswer(w, r, id, decisionID, "none", "")
}

// decisionAnswer is the answer to a decision, also for a retried click: the request row, the decision, and the grant
// state, which under contract 2 stays "none" at approval (the grant answers the device's attempt).
func (m *module) decisionAnswer(w http.ResponseWriter, r *http.Request, requestID, decisionID int64, grantState, refusal string) error {
	row, err := m.a.QueryMap(r.Context(), `select `+requestRow+`, r.user_message from `+requestFrom+` where r.id = $1`, requestID)
	if err != nil {
		return err
	}
	if err := m.addApproveNeedsSecurity(r.Context(), []map[string]any{row}); err != nil {
		return err
	}
	dec := m.decisionSummary(r.Context(), decisionID)
	var continuation any
	if dec != nil && dec["state"] != nil {
		continuation = dec["continuation"]
		delete(dec, "continuation")
	} else {
		dec = nil
	}
	httpx.OK(w, map[string]any{"request": row, "decision_id": decisionID, "decision": dec, "grant_state": grantState,
		"grant_refusal": nilIfEmpty(refusal), "continuation": continuation})
	return nil
}

const leaseFrom = `jit_leases l join devices d on d.id = l.device_id join clients c on c.id = l.client_id left join users tu on tu.id = l.technician_id
	left join jit_requests rq on rq.id = l.request_id`

const leaseRow = `l.id, l.lease_uid, l.client_id, c.name as client_name, l.device_id, coalesce(d.display_name, d.hostname) as device_name, l.kind,
	l.state, l.started_at, l.deadline, l.verified, l.account, l.request_id, rq.display_name, rq.requester_name, l.technician_id,
	tu.name as technician_name, l.techmode_id, l.grant_id::text as grant_id, l.revoke_requested_at, l.presence_lost_at, l.renewed_seconds,
	l.created_at, l.updated_at, d.online as device_online, l.closed_at, coalesce(l.outcome->'no_record' = 'true'::jsonb, false) as no_record,
	l.route, l.attempt_id, l.access, l.disposal_state, l.disposal, l.exchange, l.workload, ` + nothingComparedSQL

// nothingComparedSQL is a lease row's nothing_compared (Fable's assessment ND-L1): for a native lease, whether its
// first process is compared with nothing, so no native_mismatch can come from it. The broker compares the first
// process only for a program prompt whose file it held, and it holds a file only when it opened one for the request
// (the request's sha256). So it is true when the prompt is not a program prompt, when the request carries no opened
// file, and when the broker's warning that no file was held (nativeNotComparedCategory) names the lease. Null for
// other routes.
const nothingComparedSQL = `case when l.route = 'native_uac' then
		coalesce(rq.native->'observation'->>'kind', '') <> 'program' or coalesce(rq.sha256, '') = ''
		or exists(select 1 from jit_events ne where ne.device_id = l.device_id and ne.lease_uid = l.lease_uid
			and ne.kind = '` + nativeNotComparedEvent + `')
	end as nothing_compared`

// nativeNotComparedCategory is the category of the broker's warning that a native lease held no file, so its first
// process is compared with nothing (Fable's assessment ND-L1; WS5b's, a placeholder until it is named), and the event
// the server records it as, on the lease it names (onBrokerEvent: "native." and the category without "native_").
const (
	nativeNotComparedCategory = "native_first_process_not_compared"
	nativeNotComparedEvent    = "native.first_process_not_compared"
)

// GET /jit/leases
func (m *module) listLeases(w http.ResponseWriter, r *http.Request) error {
	wh := &where{}
	wh.scoped(r, "l.client_id", false)
	if states := csv(r, "state"); len(states) > 0 {
		wh.add("l.state = any(?)", states)
	}
	if r.URL.Query().Get("active") == "true" {
		wh.add("l.state in ('starting', 'active', 'closing')")
	}
	if kinds := csv(r, "kind"); len(kinds) > 0 {
		wh.add("l.kind = any(?)", kinds)
	}
	if id, ok := httpx.QInt64(r, "device_id"); ok {
		wh.add("l.device_id = ?", id)
	}
	// access=unverified: closures a technician has to look at. disposal=open: disposal not finished.
	if r.URL.Query().Get("access") == "unverified" {
		wh.add("l.state = 'closure_unverified'")
	}
	if r.URL.Query().Get("disposal") == "open" {
		wh.add("l.disposal_state in ('pending', 'retrying', 'intervention')")
	}
	if q := strings.TrimSpace(r.URL.Query().Get("q")); q != "" {
		like := likePattern(q)
		wh.add("(d.hostname ilike ? or coalesce(d.display_name, '') ilike ? or coalesce(rq.display_name, '') ilike ? or coalesce(rq.requester_name, '') ilike ? or coalesce(tu.name, '') ilike ? or l.lease_uid = ?)",
			like, like, like, like, like, q)
	}
	order := sortClause(r, map[string]string{"created_at": "l.created_at", "deadline": "l.deadline", "state": "l.state", "updated_at": "l.updated_at"},
		"l.created_at desc")
	return m.listThen(w, r, leaseRow, leaseFrom, wh, order, m.addRenewMax)
}

// GET /jit/leases/{id}
func (m *module) getLease(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	wh := &where{}
	wh.scoped(r, "l.client_id", false)
	wh.add("l.id = ?", id)
	row, err := m.a.QueryMap(ctx, `select `+leaseRow+`, l.process, l.children, l.outcome, l.revoke_reason, l.local_id, l.session_id,
			l.logon_id, l.parent_lease, l.details, l.disposal_since
		from `+leaseFrom+` where `+wh.sql(), wh.args...)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("lease")
	}
	if err != nil {
		return err
	}
	if err := m.addRenewMax(ctx, []map[string]any{row}); err != nil {
		return err
	}
	if row["temp_account"], err = m.a.QueryMaps(ctx, `select sid, name, state, updated_at from jit_temp_accounts a
		where a.device_id = $1 and a.lease_uid = $2`, row["device_id"], row["lease_uid"]); err != nil {
		return err
	}
	if row["grants"], err = m.a.QueryMaps(ctx, `select id::text as id, type, state, execution_seconds, redeem_by, redeemed_at, created_at,
			attempt_id, slot_id::text as slot_id, route, fate, fate_reason
		from jit_grants where device_id = $1 and (lease_uid = $2 or id = (select grant_id from jit_leases where id = $3)) order by created_at`,
		row["device_id"], row["lease_uid"], id); err != nil {
		return err
	}
	// The lease's history: its own events (state changes, child processes) and those of its request (decisions,
	// grants, task change receipts).
	events, err := m.a.QueryMaps(ctx, `select * from (select id, device_id, seq, kind, body, created_at from jit_events
		where device_id = $1 and (lease_uid = $2 or ($3::bigint is not null and request_id = $3)) order by id desc limit $4) e order by id`,
		row["device_id"], row["lease_uid"], row["request_id"], requestEventLimit)
	if err != nil {
		return err
	}
	rawBodies(events)
	row["events"] = events
	httpx.OK(w, row)
	return nil
}

// POST /jit/leases/{id}/revoke {reason, urgent}
func (m *module) revokeLease(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Reason string `json:"reason"`
		Urgent bool   `json:"urgent"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	in.Reason = clip(in.Reason, 500)
	ctx := r.Context()
	var uid, state string
	var deviceID, clientID int64
	var requestID, techmodeID *int64
	var urgent bool
	// A lease that is closing or whose closure is unverified can be revoked again: the device answers with its current
	// closure, or, when it has no record of the lease (its journal was lost), with the short no_record report that
	// settles it. A settled lease cannot be revoked: the device has nothing left to report.
	//
	// A revoke never softens or restarts one already asked (review W1GR-L1): an urgent revoke stays urgent, and the
	// first ask keeps its time, which the closure grace (closureGrace) and the in-use count (revokeHeld) run from. Only a
	// lease whose closure is unverified is asked from now, as revokeLeasesForUpdate does: resendRevocations repeats it
	// until the device answers.
	err = m.a.DB.QueryRow(ctx, `update jit_leases set
			revoke_requested_at = case when state = 'closure_unverified' then now() else coalesce(revoke_requested_at, now()) end,
			revoke_reason = $2, revoke_urgent = revoke_urgent or $3, updated_at = now()
		where id = $1 and state in ('starting', 'active', 'closing', 'closure_unverified') and not coalesce(outcome->'no_record' = 'true'::jsonb, false)
		returning lease_uid, state, device_id, client_id, request_id, techmode_id, revoke_urgent`, id, in.Reason, in.Urgent).
		Scan(&uid, &state, &deviceID, &clientID, &requestID, &techmodeID, &urgent)
	if errors.Is(err, pgx.ErrNoRows) {
		var exists bool
		if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from jit_leases where id = $1)`, id).Scan(&exists); err != nil {
			return err
		}
		if !exists {
			return httpx.NotFound("lease")
		}
		return errConflict("the lease is already closed", "not_active")
	}
	if err != nil {
		return err
	}
	if techmodeID != nil {
		_, _ = m.a.DB.Exec(ctx, `update jit_techmode_leases set state = 'ended', ended_at = now(), end_reason = 'revoked' where id = $1 and state <> 'ended'`, *techmodeID)
		m.closeEndedTechmode(ctx, deviceID)
	}
	delivered := m.send(deviceID, "revoke", map[string]any{"scope": "lease", "id": uid, "reason": in.Reason, "urgent": urgent})
	u := auth.From(ctx)
	summary, note := "Revoked admin access lease "+uid, fmt.Sprintf("Admin access for request #%d was revoked by %s.", deref(requestID), u.Name)
	if state == "closure_unverified" {
		summary = fmt.Sprintf("Revoked admin access lease %s again (closure unverified)", uid)
		note = fmt.Sprintf("%s asked the device again to finish closing admin access for request #%d.", u.Name, deref(requestID))
	}
	m.a.Audit(r, "jit.revoke", "jit_lease", id, clientID, summary)
	m.event(ctx, deviceID, clientID, deref(requestID), "lease.revoke_requested", techActor(u), map[string]any{"lease_id": uid,
		"reason": in.Reason, "urgent": urgent, "asked_urgent": in.Urgent, "delivered": delivered, "state": state})
	m.ticketNote(ctx, deref(requestID), note)
	// A server accepting a revoke is not proof the device enforced it: the lease shows closed only when the device says so.
	httpx.OK(w, map[string]any{"id": id, "lease_uid": uid, "revoke_sent": delivered,
		"note": "The lease closes when the device reports it closed; an offline device gets the revocation when it reconnects."})
	return nil
}

// POST /jit/leases/{id}/renew {minutes}
func (m *module) renewLease(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Minutes int `json:"minutes"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if in.Minutes < 1 || in.Minutes > 60 {
		return httpx.BadRequest("minutes must be between 1 and 60")
	}
	ctx := r.Context()
	u := auth.From(ctx)
	if err := humanTech(u, false); err != nil {
		return err
	}
	if m.suspended(ctx, u.ID) {
		return httpx.Forbidden("you are suspended from admin access")
	}
	var deviceID, clientID int64
	var requestID *int64
	var state, kind, workload string
	if err := m.a.DB.QueryRow(ctx, `select device_id, client_id, request_id, state, kind, coalesce(workload->>'state', '') from jit_leases
		where id = $1`, id).Scan(&deviceID, &clientID, &requestID, &state, &kind, &workload); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return httpx.NotFound("lease")
		}
		return err
	}
	// A native lease renews under the app lease rules, and only while its work runs (section 11.5).
	if kind == "native" && (state == "closing" || workload == string(wire.WorkloadEnded) || workload == string(wire.WorkloadTerminated)) {
		return errConflict("renewal refused: the lease is closing or its work has ended", "grant_refused")
	}
	// The hold on the device's native route covers renewals of its native leases (review VN1). An unreadable hold
	// counts as held.
	if kind == "native" {
		if hold, err := nativeHoldOf(ctx, m.a.DB, deviceID); err != nil || hold != nil {
			reason := ""
			if hold != nil {
				reason = hold.Reason
			}
			return errConflict(nativeHeldRenewMessage(reason), "native_route_held")
		}
	}
	if state != "active" {
		return errConflict("only an active lease can be renewed", "not_active")
	}
	if adminAccessOff(ctx, deviceID) {
		return errAdminAccessOff()
	}
	// Renewing a technician sign-in or Technician Mode extends broad access: it needs a second factor, like starting it.
	if kind == "login" || kind == "techmode" {
		if err := humanTech(u, true); err != nil {
			return err
		}
	}
	var decisionID int64
	if err := m.a.DB.QueryRow(ctx, `insert into jit_decisions(client_id, device_id, kind, request_id, lease_id, actor_type, user_id, user_name, action, minutes)
		values($1, $2, 'renewal', $3, $4, 'technician', $5, $6, 'approve', $7) returning id`, clientID, deviceID, requestID, id, u.ID, u.Name, in.Minutes).
		Scan(&decisionID); err != nil {
		return err
	}
	m.event(ctx, deviceID, clientID, deref(requestID), "lease.renew_requested", techActor(u), map[string]any{"lease_row": id, "minutes": in.Minutes,
		"decision_id": decisionID})
	_, err = m.issuer.Issue(ctx, decisionID)
	m.auditIssued(r, "jit.renew", "jit_lease", id, clientID, fmt.Sprintf("Renewed admin access lease for %d minutes", in.Minutes),
		fmt.Sprintf("Asked to renew admin access lease for %d minutes", in.Minutes), err)
	var ref *refusal
	if errors.As(err, &ref) {
		if ref.adminOff {
			return errAdminAccessOff()
		}
		return errConflict("renewal refused: "+ref.Message, "grant_refused")
	}
	if err != nil {
		return err
	}
	// The lease's deadline changes when the device reports it applied the renewal.
	httpx.OK(w, map[string]any{"id": id, "decision_id": decisionID, "grant_state": "issued",
		"requested_deadline": time.Now().Add(time.Duration(in.Minutes) * time.Minute).UTC()})
	return nil
}
