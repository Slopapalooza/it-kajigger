package jit

import (
	"context"
	"encoding/json"
	"log/slog"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/jit/wire"
)

// How far a lease may be renewed. A renewal (buildRenewal) refuses past it and the lease views show it as
// renew_max_deadline (addRenewMax), both through the helpers below, so the two cannot drift.

// renewStartSQL is when a lease's cumulative length counts from: when the server started its Technician Mode lease,
// else when the server first heard of the lease; never a start time the device reports. It reads jit_leases as l and
// jit_techmode_leases as t, left joined on l.techmode_id.
const renewStartSQL = `coalesce(t.started_at, l.created_at)`

// renewBlocked is the refusal of a renewal that no change of policy, presence or technician can lift: the lease is
// not active, its kind is never renewed, or the native work it covered has ended. Nil when none of these applies.
func renewBlocked(kind, state, workload string) error {
	if state != "active" {
		return refuse("expired_grant", "the lease is not active")
	}
	// The broker renews app, native, sign-in and Technician Mode leases only; no renewal mode names a task's run
	// (gate review, suspected item, confirmed: not reachable while brokers report no task leases).
	if !slices.Contains([]string{"app", "native", "login", "techmode"}, kind) {
		return refuse("policy_denied", "this kind of access cannot be renewed")
	}
	if kind == "native" && (workload == string(wire.WorkloadEnded) || workload == string(wire.WorkloadTerminated)) {
		// A native renewal extends the work already running (section 11.5); once it ended there is nothing to extend.
		return refuse("expired_grant", "the lease's work has ended")
	}
	return nil
}

// renewRoute is the route a renewal of a lease of kind runs on: the lease's own (route, empty when it recorded none).
// A lease on another route cannot be renewed.
func renewRoute(kind, route string) (wire.Route, error) {
	want := map[string]wire.Route{"app": wire.RouteManagedLaunch, "native": wire.RouteNativeUAC,
		"login": wire.RouteTechnicianLogin, "techmode": wire.RouteManagedLaunch}[kind]
	if route != "" && wire.Route(route) != want {
		return want, refuse("unsupported_route", "the lease's route %s cannot be renewed as %s", clip(route, 40), kind)
	}
	return want, nil
}

// renewLimit is the most seconds a lease of kind may run in all, counted from its start (renewStartSQL): the client's
// current maximum for the kind (s, already lowered by capToAcked to what the device acknowledged), and never more than
// the original allowed. For elevated work that is the decision that first allowed it (evalResult: its request's
// eval_result, nil when the lease has no request); for Technician Mode, the maximum its Technician Mode lease was
// given when it started (techmodeMax: its stored max_deadline, nil when the lease has none). So a maximum raised since
// extends nothing, and one lowered since still tightens. An original maximum that cannot be read refuses the renewal
// rather than lifting that cap.
func renewLimit(kind string, s Settings, evalResult []byte, start time.Time, techmodeMax *time.Time) (int, error) {
	var limit int
	switch kind {
	case "app", "native":
		limit = s.AppMaxS
		if len(evalResult) > 0 {
			var orig struct {
				MaxSeconds int `json:"max_seconds"`
			}
			if json.Unmarshal(evalResult, &orig) != nil {
				return 0, refuse("policy_denied", "the maximum of the decision that allowed this access cannot be read")
			}
			if orig.MaxSeconds > 0 {
				limit = min(limit, orig.MaxSeconds)
			}
		}
	case "login":
		limit = s.LoginMaxS
	case "techmode":
		// A lease with no Technician Mode lease behind it was not started by this server: it has no maximum to keep.
		if techmodeMax == nil {
			return 0, refuse("policy_denied", "the maximum of the Technician Mode session this access belongs to is not known")
		}
		limit = min(s.TechmodeMaxS, int(techmodeMax.Sub(start)/time.Second))
	}
	if limit <= 0 {
		return 0, refuse("policy_denied", "this kind of access cannot be renewed")
	}
	return limit, nil
}

// capToAcked lowers the maximums in s to those of the bundle the device acknowledged (a, nil when unknown), which the
// device enforces: a maximum raised since would make it refuse what the server grants.
func capToAcked(s *Settings, a *bundleSettings) {
	if a == nil {
		return
	}
	capPos := func(cur *int, acked int) {
		if acked > 0 && acked < *cur {
			*cur = acked
		}
	}
	capPos(&s.AppMaxS, a.AppMaxS)
	capPos(&s.LoginMaxS, a.LoginMaxS)
	capPos(&s.LoginDefaultS, a.LoginMaxS)
	capPos(&s.TechmodeMaxS, a.TechmodeMaxS)
	capPos(&s.RedeemS, a.RedeemS)
	capPos(&s.QRLogonS, a.QRLogonS)
	if a.ClosureGraceS < s.ClosureGraceS {
		s.ClosureGraceS = a.ClosureGraceS
	}
}

// ackedSettingsOf reads the settings of the bundle a device acknowledged (jit_brokers.acked_settings); nil when it
// has none or they do not parse.
func ackedSettingsOf(raw []byte) *bundleSettings {
	if len(raw) == 0 {
		return nil
	}
	var a bundleSettings
	if json.Unmarshal(raw, &a) != nil {
		return nil
	}
	return &a
}

// addRenewMax sets renew_max_deadline on lease rows (GET /jit/leases, /jit/leases/{id}): the latest deadline a
// renewal may set, which is the lease's renewal start plus renewLimit, read as buildRenewal reads them now (the
// device's current client's settings, lowered to what the device acknowledged). It is null when the lease cannot be
// renewed (renewBlocked, renewRoute) or its limit cannot be read. It is a ceiling, not a promise: a renewal is still
// refused while the device's native route is held, while the device has no presence, when current policy denies the
// program, or when the technician may not renew this access. buildRenewal counts whole seconds used, so a renewal
// ending exactly at this deadline is allowed.
func (m *module) addRenewMax(ctx context.Context, items []map[string]any) error {
	ids := make([]int64, 0, len(items))
	for _, it := range items {
		it["renew_max_deadline"] = nil
		if id, ok := it["id"].(int64); ok {
			ids = append(ids, id)
		}
	}
	if len(ids) == 0 {
		return nil
	}
	type leaseLimit struct {
		ID                           int64
		Kind, State, Route, Workload string
		Start                        time.Time
		ClientID                     int64
		Acked, EvalResult            []byte
		TechmodeMax                  *time.Time
	}
	rows, err := m.a.DB.Query(ctx, `select l.id, l.kind, l.state, coalesce(l.route, ''), coalesce(l.workload->>'state', ''),
			`+renewStartSQL+`, d.client_id, b.acked_settings, rq.eval_result, t.max_deadline
		from jit_leases l join devices d on d.id = l.device_id left join jit_techmode_leases t on t.id = l.techmode_id
			left join jit_brokers b on b.device_id = l.device_id left join jit_requests rq on rq.id = l.request_id
		where l.id = any($1)`, ids)
	if err != nil {
		return err
	}
	leases, err := pgx.CollectRows(rows, pgx.RowToStructByPos[leaseLimit])
	if err != nil {
		return err
	}
	settings := map[int64]*Settings{} // by client; nil when they could not be read
	deadlines := map[int64]time.Time{}
	for _, l := range leases {
		if renewBlocked(l.Kind, l.State, l.Workload) != nil {
			continue
		}
		if _, err := renewRoute(l.Kind, l.Route); err != nil {
			continue
		}
		s, seen := settings[l.ClientID]
		if !seen {
			if got, err := m.loadSettings(ctx, l.ClientID); err != nil {
				slog.Warn("jit: lease renewal limit: settings unreadable", "client", l.ClientID, "err", err)
			} else {
				s = &got
			}
			settings[l.ClientID] = s
		}
		if s == nil {
			continue
		}
		cs := *s
		capToAcked(&cs, ackedSettingsOf(l.Acked))
		limit, err := renewLimit(l.Kind, cs, l.EvalResult, l.Start, l.TechmodeMax)
		if err != nil {
			continue
		}
		deadlines[l.ID] = l.Start.Add(time.Duration(limit) * time.Second)
	}
	for _, it := range items {
		if id, ok := it["id"].(int64); ok {
			if dl, ok := deadlines[id]; ok {
				it["renew_max_deadline"] = dl
			}
		}
	}
	return nil
}
