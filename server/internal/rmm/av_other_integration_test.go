//go:build integration

package rmm

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Agents up to 0.1.43 send no antivirus report while Microsoft Defender is off, and Windows Server names no other
// product. These tests say when a missing report is alerted about and when it is not (av_report.go). The product is
// made up.

const (
	avProduct = "Northwall Endpoint Security"
	// avBeside is a device that uses the other product, avOnlyOther one where Defender gives no status besides.
	avBeside    = `{"product":"Microsoft Defender","status":{"antivirus_enabled":false,"realtime_enabled":false,"running_mode":"Not running"},"other_products":[{"name":"` + avProduct + `","enabled":true}]}`
	avOnlyOther = `{"product":"` + avProduct + `","status":null,"other_products":[{"name":"` + avProduct + `","enabled":true}]}`
	avOtherOff  = `{"product":"` + avProduct + `","status":null,"other_products":[{"name":"` + avProduct + `","enabled":false}]}`
	avOff       = `{"product":"Microsoft Defender","status":{"antivirus_enabled":false,"realtime_enabled":false,"running_mode":"Not running"},"other_products":[]}`
	avNoAnswer  = "No antivirus report since "
)

// The product in the last report counts for eight days. After that nothing is known, which an old agent cannot change.
func TestOldAgentOtherProductInLastReport(t *testing.T) {
	r := newAvReportRig(t, "h", fmt.Sprintf(avConditionOnly, ""))
	r.set(`agent_version = '0.1.43'`)
	r.report(avOnlyOther)
	r.quiet("with a current report", "current", "")
	r.age(10 * time.Hour)
	r.quiet("ten hours after the report", "other_product", avProduct)
	r.age(8 * 24 * time.Hour)
	r.quiet("more than eight days after the report", "agent_outdated", "")
}

// The software list shows a product that replaced Defender after the last report, once Windows has named that product as
// an antivirus on a device of the same client. It counts for as long as it is in the list, and the list for eight days.
func TestOldAgentOtherProductInSoftware(t *testing.T) {
	r := newAvReportRig(t, "i", fmt.Sprintf(avConditionOnly, ""))
	teacher := newAvReportRig(t, "j", `{}`)
	teacher.report(avBeside)
	r.set(`agent_version = '0.1.43'`)
	r.report(avGood)
	r.age(10 * time.Hour)
	r.software("Browser", "Northwall Endpoint Security 7.2 (x64)")
	r.quiet("with the product installed", "other_product", avProduct)

	r.software("Browser", "Northwall Endpoint Security Console")
	r.alerted("after the product was removed", avNoAnswer)

	// An alert that is open ends when the product is found.
	r.software("Browser", avProduct)
	r.quiet("installed again", "other_product", avProduct)

	// Lists stop arriving: the product does not count forever.
	r.set(`av_installed_at = av_installed_at - interval '9 days'`)
	r.alerted("nine days after the last software list", avNoAnswer)
}

// Only an approved device of the same client says what an antivirus is, and a product the device itself reported as
// turned off does not count.
func TestOtherProductSources(t *testing.T) {
	r := newAvReportRig(t, "k", fmt.Sprintf(avConditionOnly, ""))
	teacher := newAvReportRig(t, "l", `{}`)
	teacher.report(avBeside)
	r.set(`agent_version = '0.1.43'`)
	r.report(avGood)
	r.age(10 * time.Hour)

	teacher.set(`approval = 'pending'`)
	r.software(avProduct)
	r.alerted("named by a device that is not approved", avNoAnswer)

	mustExec(t, r.ctx, r.m.a.DB, `insert into devices(client_id, machine_id, agent_key_hash, hostname, approval, av)
		select c.id, $1, 'x', $1, 'approved', $2::text::jsonb from clients c where c.id <> (select client_id from devices where id = $3) order by c.id limit 1`,
		teacher.host+"-OTHER", avBeside, r.id)
	t.Cleanup(func() {
		_, _ = r.m.a.DB.Exec(context.Background(), `delete from devices where machine_id = $1`, teacher.host+"-OTHER")
	})
	r.software(avProduct)
	r.alerted("named by a device of another client", avNoAnswer)

	teacher.set(`approval = 'approved'`)
	r.software(avProduct)
	r.quiet("named by an approved device of the same client", "other_product", avProduct)
	r.report(avOtherOff)
	r.age(10 * time.Hour)
	r.software(avProduct)
	if row := r.row(); row["av_known_product"] != nil || row["av_report_state"] != "agent_outdated" {
		t.Fatalf("a product that the device reported as off counts: %v, state %v", row["av_known_product"], row["av_report_state"])
	}
}

// An old agent that leaves the state open is no reason for an alert, unless Defender was the antivirus: then its silence
// matters.
func TestOldAgentNothingKnown(t *testing.T) {
	r := newAvReportRig(t, "m", fmt.Sprintf(avConditionOnly, ""))
	r.set(`agent_version = '0.1.43'`)
	r.heartbeat()
	r.set(`av_report_due_at = now() - interval '1 minute'`)
	r.quiet("never reported", "agent_outdated", "")

	r.report(`{"product":"unknown","status":null,"other_products":[]}`)
	r.age(10 * time.Hour)
	r.quiet("the last report had no status", "agent_outdated", "")

	r.report(avGood)
	r.age(10 * time.Hour)
	r.alerted("Defender was the antivirus", avNoAnswer)
	if s := r.row()["av_report_state"]; s != "overdue" {
		t.Fatalf("state %v", s)
	}
}

// An agent that reports in every case and does not is alerted about, whatever else is known.
func TestNewAgentOverdueBesideOtherProduct(t *testing.T) {
	for _, version := range []string{"0.1.44", "0.1.44-rc1", "0.2.0", "1.0.0"} {
		r := newAvReportRig(t, "n", fmt.Sprintf(avConditionOnly, ""))
		r.set(`agent_version = '` + version + `'`)
		r.report(avOnlyOther)
		r.age(10 * time.Hour)
		r.alerted("agent "+version, avNoAnswer)
	}
}

// Windows Server does not list antivirus products, so its report says only that Defender is off. The software list
// stands in, with old and new agents. It does not excuse a Defender that is the antivirus there.
func TestServerWithOtherProduct(t *testing.T) {
	r := newAvReportRig(t, "o", fmt.Sprintf(avConditionOnly, ""))
	teacher := newAvReportRig(t, "p", `{}`)
	teacher.report(avBeside)
	r.set(`os_name = 'Windows Server 2022 Standard'`)

	r.software("Browser")
	r.report(avOff)
	r.alerted("Defender is off and nothing else is known", "Microsoft Defender is not running, and no other antivirus is active")
	r.software("Browser", avProduct)
	r.quiet("Defender is off beside the product", "current", avProduct)
	r.report(avSilent)
	r.quiet("Defender does not answer beside the product", "current", avProduct)

	r.report(`{"product":"Microsoft Defender","status":{"antivirus_enabled":true,"realtime_enabled":false,"running_mode":"Normal"},"other_products":[]}`)
	r.alerted("Defender is the antivirus, without real-time protection", "Real-time protection is turned off")

	r.set(`agent_version = '0.1.43'`)
	r.report(avGood)
	r.age(10 * time.Hour)
	r.quiet("an old agent stopped reporting", "other_product", avProduct)
	r.software("Browser")
	r.alerted("an old agent stopped reporting and the product is gone", avNoAnswer)

	// The software list stands in for Windows Server only: elsewhere the report itself names the products that are on.
	r.set(`agent_version = '0.1.44', os_name = 'Windows 11 Pro'`)
	r.report(avGood)
	r.software("Browser", avProduct)
	r.report(avOff)
	r.alerted("Windows says that no other product is on", "Microsoft Defender is not running, and no other antivirus is active")
}

// Maintenance mode holds the alert back. When it ends, only a device that still does not report is alerted about.
func TestAntivirusReportInMaintenance(t *testing.T) {
	r := newAvReportRig(t, "q", fmt.Sprintf(avConditionOnly, ""))
	r.report(avGood)
	r.age(10 * time.Hour)
	r.set(`maintenance_until = now() + interval '1 hour'`)
	r.heartbeat()
	if r.alert() != "" {
		t.Fatalf("in maintenance mode: alert %q", r.alert())
	}

	// It was switched off during maintenance: it has the hour to report.
	r.connect(5 * time.Minute)
	r.set(`maintenance_until = now() - interval '1 minute'`)
	r.quiet("maintenance mode ended, just connected", "waiting", "")

	r.connect(2 * time.Hour)
	r.alerted("maintenance mode ended, still no report", avNoAnswer)
}

// After the server was off for some hours, every report is overdue. No device is alerted about in the hour it has to
// report, nor after it reported.
func TestAntivirusReportsAfterServerWasOff(t *testing.T) {
	var fleet []*avReportRig
	for _, name := range []string{"r", "s", "t", "u"} {
		r := newAvReportRig(t, name, fmt.Sprintf(avConditionOnly, ""))
		r.heartbeat()
		if name != "u" { // u has not reported yet
			r.report(avGood)
		}
		r.set(`av_reported_at = av_reported_at - interval '9 hours', av_report_due_at = av_report_due_at - interval '9 hours'`)
		fleet = append(fleet, r)
	}
	fleet[0].set(`agent_version = '0.1.43'`)
	for _, up := range []time.Duration{0, 20 * time.Minute, 59 * time.Minute} {
		for _, r := range fleet {
			r.connect(up)
			r.other()
			r.quiet(fmt.Sprintf("%v after the server came back", up), "waiting", "")
		}
	}
	for _, r := range fleet[1:] {
		r.report(avGood)
	}
	for _, r := range fleet {
		r.connect(2 * time.Hour)
	}
	for _, r := range fleet[1:] {
		r.quiet("reported since the server came back", "current", "")
	}
	fleet[0].alerted("still no report two hours after the server came back", avNoAnswer)
}
