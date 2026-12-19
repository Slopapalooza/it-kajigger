package accounting

import (
	"context"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
)

// QuickBooks Desktop has no idempotency key. When the Web Connector's answer to an add request is lost (the server
// restarts between sending the request and receiving the response, the session expires, or QuickBooks answers with an
// error after it may have applied the request), sending the request again could add the same invoice or payment twice.
// So before an add request goes out, its record is marked in flight (accounting_sync.sending_at), and nothing sends it
// again while the mark stands. A mark that outlives its answer is settled first thing in a later request: an invoice,
// bill, or payout journal entry is looked up in QuickBooks by its reference number and adopted when found (sent again
// only when it is not there); a payment, surcharge, or bill payment, which has no number to look up, waits for a
// person to check the company file and retry.

// qbdAddKinds maps each add request to the record it creates.
var qbdAddKinds = map[string]string{
	"invoice_add": "invoice", "payment_add": "payment", "surcharge_add": "surcharge",
	"bill_add": "purchase", "bill_pay": "purchase_payment", "payout_add": "payout",
}

// qbdCheckKinds maps each lookup of an unconfirmed add to its record.
var qbdCheckKinds = map[string]string{"invoice_check": "invoice", "bill_check": "purchase", "payout_check": "payout"}

const qbdUnconfirmedHold = "QuickBooks Desktop did not confirm that it recorded this. It may already be in the company file: " +
	"check there, and retry from Accounting only if it is missing."

// markSending records that an add request for the record is about to go to QuickBooks Desktop.
func (m *module) markSending(ctx context.Context, entity string, id int64) error {
	_, err := m.a.DB.Exec(context.WithoutCancel(ctx), `insert into accounting_sync(provider, entity, local_id, status, error, sending_at, updated_at)
		values('qbd', $1, $2, 'failed', 'Sent to QuickBooks Desktop; waiting for its answer', now(), now())
		on conflict (provider, entity, local_id) do update set sending_at = now(), next_try_at = null, updated_at = now()`, entity, id)
	return err
}

// clearSending drops the in-flight mark once QuickBooks has answered with a clear rejection (nothing was added).
func (m *module) clearSending(ctx context.Context, entity string, id int64) error {
	_, err := m.a.DB.Exec(context.WithoutCancel(ctx), `update accounting_sync set sending_at = null where provider = 'qbd' and entity = $1 and local_id = $2`, entity, id)
	return err
}

// qbdHasUnconfirmed reports whether an add is still waiting to be settled (a session is then worth starting).
func (m *module) qbdHasUnconfirmed(ctx context.Context) bool {
	var ok bool
	_ = m.a.DB.QueryRow(ctx, `select exists (select 1 from accounting_sync where provider = 'qbd' and sending_at is not null)`).Scan(&ok)
	return ok
}

// qbdUnconfirmed returns the lookup for the oldest add whose answer never arrived, holding the ones that cannot be
// looked up for a person to check. It returns nil when there is nothing to settle.
func (m *module) qbdUnconfirmed(ctx context.Context, s *qbdSession, cfg *Settings) (*qbdStep, error) {
	rows, err := m.a.DB.Query(ctx, `select entity, local_id from accounting_sync where provider = 'qbd' and sending_at is not null order by sending_at limit 50`)
	if err != nil {
		return nil, err
	}
	type rec struct {
		entity string
		id     int64
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (rec, error) {
		var x rec
		err := r.Scan(&x.entity, &x.id)
		return x, err
	})
	if err != nil {
		return nil, err
	}
	for _, x := range list {
		key := fmt.Sprint("check:", x.entity, ":", x.id)
		if s.skip[key] {
			continue
		}
		s.skip[key] = true // one lookup per session; a failed lookup is tried again in the next one
		var step *qbdStep
		switch x.entity {
		case "invoice":
			inv, err := loadInvoice(ctx, m.a, x.id)
			if err != nil {
				_ = m.clearSending(ctx, x.entity, x.id) // the invoice is gone
				continue
			}
			ref := trunc(inv.Number, 11)
			step = &qbdStep{kind: "invoice_check", hash: inv.hash(), updated: &inv.UpdatedAt, ref: ref, date: inv.IssueDate,
				xml: `<InvoiceQueryRq requestID="1">` + el("RefNumber", ref) + `</InvoiceQueryRq>`}
		case "purchase":
			pu, err := loadPurchase(ctx, m.a, x.id)
			if err != nil {
				_ = m.clearSending(ctx, x.entity, x.id)
				continue
			}
			ref := trunc(billNumber(pu), 20)
			step = &qbdStep{kind: "bill_check", hash: hashOf(pu), updated: &pu.UpdatedAt, ref: ref, date: pu.Date,
				xml: `<BillQueryRq requestID="1">` + el("RefNumber", ref) + `</BillQueryRq>`}
		case "payout":
			pl, err := loadPayoutPlan(ctx, m.a, cfg, x.id)
			if err != nil {
				_ = m.clearSending(ctx, x.entity, x.id)
				continue
			}
			ref := trunc(strings.TrimPrefix(pl.StripeID, "po_"), 11)
			step = &qbdStep{kind: "payout_check", ref: ref, date: pl.Date,
				xml: `<JournalEntryQueryRq requestID="1">` + el("RefNumber", ref) + `</JournalEntryQueryRq>`}
		default:
			if _, err := m.a.DB.Exec(ctx, `update accounting_sync set sending_at = null, status = 'failed', next_try_at = null, missing = null, error = $3,
				updated_at = now() where provider = 'qbd' and entity = $1 and local_id = $2`, x.entity, x.id, qbdUnconfirmedHold); err != nil {
				return nil, err
			}
			continue
		}
		step.localID = x.id
		return step, nil
	}
	return nil, nil
}

// qbdApplyCheck adopts the transaction a lookup found, or lets the record be sent again when QuickBooks has none.
func (m *module) qbdApplyCheck(ctx context.Context, step *qbdStep, rs qbRs) error {
	entity := qbdCheckKinds[step.kind]
	if err := rs.err(); err != nil {
		return err // the mark stays; the next session looks again
	}
	for _, ret := range rs.Rets {
		if ret.TxnID != "" && ret.RefNumber == step.ref && (step.date == "" || ret.TxnDate == step.date) {
			return synced(ctx, m.a, "qbd", entity, step.localID, "synced", ret.TxnID, ret.RefNumber, step.hash, "", step.updated)
		}
	}
	_, err := m.a.DB.Exec(context.WithoutCancel(ctx), `update accounting_sync set sending_at = null, status = 'failed', error = null, next_try_at = now(),
		updated_at = now() where provider = 'qbd' and entity = $1 and local_id = $2`, entity, step.localID)
	return err
}
