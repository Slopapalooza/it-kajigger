//go:build integration

package billing

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

func TestAgreements(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	m := &module{a: a}
	s, err := m.settings(ctx)
	if err != nil {
		t.Fatal(err)
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := time.Now().Format("150405.000")
	var clientID, userID, remote, onsite, agreementID int64
	must(a.DB.QueryRow(ctx, `insert into clients (name, hourly_rate) values ($1, 120) returning id`, "Agreement "+stamp).Scan(&clientID))
	must(a.DB.QueryRow(ctx, `select id from users order by id limit 1`).Scan(&userID))
	must(a.DB.QueryRow(ctx, `select id from work_types where name = 'Remote support'`).Scan(&remote))
	must(a.DB.QueryRow(ctx, `select id from work_types where name = 'Onsite'`).Scan(&onsite))
	t.Cleanup(func() {
		_, _ = a.DB.Exec(ctx, `delete from time_entries where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoice_items where invoice_id in (select id from invoices where client_id = $1)`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from invoices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from agreements where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from devices where client_id = $1`, clientID)
		_, _ = a.DB.Exec(ctx, `delete from clients where id = $1`, clientID)
	})
	for i, role := range []string{"workstation", "workstation", "server"} {
		_, err := a.DB.Exec(ctx, `insert into devices (client_id, machine_id, agent_key_hash, hostname, role) values ($1, $2, $3, $4, $5)`,
			clientID, fmt.Sprintf("agr-%s-%d", stamp, i), fmt.Sprintf("hash-%s-%d", stamp, i), fmt.Sprintf("AGR-%d", i), role)
		must(err)
	}
	monthStart := time.Date(time.Now().Year(), time.Now().Month(), 1, 0, 0, 0, 0, time.UTC)
	must(a.DB.QueryRow(ctx, `insert into agreements (client_id, name, starts_on, covers_time, covered_work_type_ids, included_minutes, next_bill_on)
		values ($1, 'Managed services', $2, true, $3, 120, $2) returning id`, clientID, monthStart, []int64{remote}).Scan(&agreementID))
	for i, line := range []struct {
		kind, desc, role string
		price            string
	}{{"fixed", "Managed services", "any", "500"}, {"per_device", "Managed workstations", "workstation", "30"}, {"per_device", "Managed servers", "server", "100"}} {
		_, err := a.DB.Exec(ctx, `insert into agreement_items (agreement_id, position, kind, description, unit_price, device_role) values ($1, $2, $3, $4, $5::numeric, $6)`,
			agreementID, i, line.kind, line.desc, line.price, line.role)
		must(err)
	}

	// Covered time: the first 120 minutes of remote support this period; the rest, and onsite work, stay billable.
	base := time.Now().Add(-6 * time.Hour)
	entry := func(wt int64, minutes int, at time.Time) int64 {
		var id int64
		must(a.DB.QueryRow(ctx, `insert into time_entries (user_id, client_id, work_type_id, minutes, started_at) values ($1, $2, $3, $4, $5) returning id`,
			userID, clientID, wt, minutes, at).Scan(&id))
		return id
	}
	e1 := entry(remote, 60, base)
	e2 := entry(remote, 50, base.Add(time.Hour))
	e3 := entry(remote, 30, base.Add(2*time.Hour)) // 140 > 120: not covered
	e4 := entry(onsite, 60, base.Add(3*time.Hour)) // not a covered type
	must(refreshCoverage(ctx, a.DB, clientID))
	covered := map[int64]bool{}
	rows, _ := a.DB.Query(ctx, `select id from time_entries where agreement_id = $1`, agreementID)
	for rows.Next() {
		var id int64
		_ = rows.Scan(&id)
		covered[id] = true
	}
	rows.Close()
	if !covered[e1] || !covered[e2] || covered[e3] || covered[e4] {
		t.Errorf("covered entries %v (want %d and %d only)", covered, e1, e2)
	}
	groups, err := unbilledGroups(ctx, a.DB, s, groupFilter{ClientID: clientID})
	must(err)
	var billableMinutes int64
	for _, g := range groups {
		billableMinutes += g.Minutes
	}
	if billableMinutes != 90 {
		t.Errorf("billable minutes after coverage: %d, want 90 (30 remote + 60 onsite)", billableMinutes)
	}
	// Raising the allowance covers the rest of the remote time; nothing else changes.
	_, _ = a.DB.Exec(ctx, `update agreements set included_minutes = null where id = $1`, agreementID)
	must(refreshCoverage(ctx, a.DB, clientID))
	var n int
	_ = a.DB.QueryRow(ctx, `select count(*) from time_entries where agreement_id = $1`, agreementID).Scan(&n)
	if n != 3 {
		t.Errorf("unlimited coverage covers %d entries, want 3", n)
	}

	// Billing the period: 500 + 2 x 30 + 1 x 100, and the next period moves on a month.
	var invID int64
	must(pgx.BeginFunc(ctx, a.DB, func(tx pgx.Tx) error {
		var err error
		invID, _, err = m.billAgreement(ctx, tx, s, agreementID, userID, false)
		return err
	}))
	var subtotal string
	var next time.Time
	var linkedAgreement *int64
	must(a.DB.QueryRow(ctx, `select i.subtotal::text, a.next_bill_on, i.agreement_id from invoices i join agreements a on a.id = $2 where i.id = $1`, invID, agreementID).
		Scan(&subtotal, &next, &linkedAgreement))
	if subtotal != "660.00" {
		t.Errorf("agreement invoice subtotal %s, want 660.00", subtotal)
	}
	if want := monthStart.AddDate(0, 1, 0); !next.Equal(want) {
		t.Errorf("next bill on %s, want %s", next.Format("2006-01-02"), want.Format("2006-01-02"))
	}
	if linkedAgreement == nil || *linkedAgreement != agreementID {
		t.Error("the invoice is not linked to the agreement")
	}
	var desc string
	must(a.DB.QueryRow(ctx, `select description from invoice_items where invoice_id = $1 and position = 1`, invID).Scan(&desc))
	if want := "Managed workstations (" + monthStart.Format("January 2006") + ")"; desc != want {
		t.Errorf("line description %q, want %q", desc, want)
	}
}
