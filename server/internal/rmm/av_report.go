package rmm

import (
	"context"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// How long a device's antivirus report counts (docs/agent-protocol.md section 4.4).
//
// The agent sends the report with its full inventory. It sends none while it cannot read the antivirus status, so a
// stored report can outlive the state it describes. devices.av_reported_at says when the report arrived, and
// devices.av_report_due_at by when the next one is due. Past that time the state is "not known": pages say so instead of
// showing the stored one, and the av_health condition raises an alert.
//
// Not every overdue report is a reason for an alert. Agents up to 0.1.43 send none while Defender is off, which is how
// Windows leaves it beside another antivirus product. avOverdueSQL tells these cases apart, for the alert, the health
// badge, and the pages alike.

const (
	// avReportRounds and avReportSlack make the limit: this many inventory intervals and some time to spare. The scan
	// for updates runs before the antivirus section and can take over an hour (30 minutes online, 30 more for what Windows
	// knows already, 10 for Chocolatey), and the agent holds a report back once, for up to 25 minutes, when Microsoft
	// Defender does not answer.
	avReportRounds = 2
	avReportSlack  = 2 * time.Hour
	// avFirstReport is how long a device may take to report after it connects. A device that was switched off comes back
	// with an overdue report, which says nothing about its antivirus until this has passed. When Defender does not answer
	// yet, the agent holds the first report back and asks again 20 to 25 minutes later, whatever the inventory interval is.
	avFirstReport = 2 * time.Hour
)

// What an overdue antivirus report means (avOverdueSQL), as av_report_state in the API.
const (
	// avStateOverdue: the device should have reported and did not. It is alerted about.
	avStateOverdue = "overdue"
	// avStateOther: the agent does not report while Defender is off, and another antivirus product is known.
	avStateOther = "other_product"
	// avStateOldAgent: the agent does not report while Defender is off, and nothing says that Defender was on or that
	// another product is there. Only a newer agent can tell. A report from before the server noted the time of reports
	// (migration 0325) may be of any age, so it does not say that Defender was on.
	avStateOldAgent = "agent_outdated"
	// avStateWaiting is avStateOverdue on a device that is offline or has only just connected (API only).
	avStateWaiting = "waiting"
)

const (
	// avTellsSQL is whether the agent reports its antivirus also while Defender is off or does not answer: from 0.1.44.
	avTellsSQL = `coalesce(case when d.agent_version ~ '^[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}([-+]|$)'
		then string_to_array(regexp_replace(d.agent_version, '[-+].*$', ''), '.')::int[] >= '{0,1,44}'::int[] end, false)`

	// avDefenderSQL is whether Defender was the active antivirus in the last report (avInventory.defenderActive).
	avDefenderSQL = `(coalesce(jsonb_typeof(d.av -> 'status'), '') = 'object' and coalesce(d.av #>> '{status,antivirus_enabled}', 'true') <> 'false'
		and coalesce(d.av #>> '{status,running_mode}', '') !~* 'passive|edr block|^\s*not running')`

	// avServerSQL is whether the device runs Windows Server, which has no Security Center: its report never names
	// another product.
	avServerSQL = `(coalesce(d.os_name, '') ilike '%server%')`

	// avListedSQL is the product besides Defender that was on in the last report.
	avListedSQL = `(select o ->> 'name' from jsonb_array_elements(case when jsonb_typeof(d.av -> 'other_products') = 'array'
		then d.av -> 'other_products' else '[]'::jsonb end) o where coalesce(o ->> 'enabled', 'true') <> 'false' and coalesce(o ->> 'name', '') <> '' limit 1)`

	// avKnownFor is how long another product counts after it was last seen, in the software list or in a report. It is
	// longer than the longest inventory interval (seven days), so a software list lasts until the next one. A product
	// known from the list is gone with the next list that does not have it; one that the last report named stays for the
	// whole time, since the names in the two can differ. A stored report without a time counts from its due time.
	avKnownFor = `interval '8 days'`

	// avOtherSQL is the antivirus product besides Defender that the device is known to have, null for none, and
	// avOtherAtSQL when it was last seen (null when that is not known).
	avOtherSQL = `(case when d.av_installed_at > now() - ` + avKnownFor + ` and d.av_installed is not null then d.av_installed
		when coalesce(d.av_reported_at, d.av_report_due_at) > now() - ` + avKnownFor + ` then ` + avListedSQL + ` end)`
	avOtherAtSQL = `(case when d.av_installed_at > now() - ` + avKnownFor + ` and d.av_installed is not null then d.av_installed_at else d.av_reported_at end)`

	// avOverdueSQL is what it means that the device's report is overdue.
	avOverdueSQL = `(case when ` + avTellsSQL + ` then '` + avStateOverdue + `' when ` + avOtherSQL + ` is not null then '` + avStateOther + `'
		when d.av_reported_at is not null and ` + avDefenderSQL + ` then '` + avStateOverdue + `' else '` + avStateOldAgent + `' end)`

	// avStateSQL is the state of the device's report: "current" while nothing is overdue.
	avStateSQL = `(case when d.av_report_due_at < now() then ` + avOverdueSQL + ` else 'current' end)`

	// avStandInSQL is the known product where it stands in for what the report cannot say: the report is overdue and the
	// agent is one that stays silent, or Defender is not active on a Windows Server.
	avStandInSQL = `(case when d.av_report_due_at < now() then case when ` + avOverdueSQL + ` = '` + avStateOther + `' then ` + avOtherSQL + ` end
		when ` + avServerSQL + ` and not ` + avDefenderSQL + ` then ` + avOtherSQL + ` end)`
)

// inventoryEvery is the device's inventory interval from its policy, bounded as the agent bounds it.
func inventoryEvery(ep *effectivePolicy) time.Duration {
	minutes := 60.0
	if ep != nil {
		agent, _ := ep.Raw["agent"].(map[string]any)
		if v, ok := agent["inventory_minutes"].(float64); ok {
			minutes = min(max(v, 5), 7*24*60)
		}
	}
	return time.Duration(minutes * float64(time.Minute))
}

// avReportLimit is how long a report counts before the next one is overdue.
func avReportLimit(ep *effectivePolicy) time.Duration {
	return avReportRounds*inventoryEvery(ep) + avReportSlack
}

// avReport is what the server knows about when a device reported its antivirus.
type avReport struct {
	At  *time.Time // the last report; nil when there was none, or none since the server notes the time
	Due *time.Time // when the next one is due; nil before the first heartbeat of a device without a report
}

// overdue reports whether the stored state is too old to say how the device is protected.
func (r avReport) overdue(now time.Time) bool { return r.Due != nil && now.After(*r.Due) }

// problem is what av_health says about an overdue report.
func (r avReport) problem() string {
	if r.At == nil {
		return "There is no current antivirus report from the device, so it is not known whether it is protected"
	}
	return "No antivirus report since " + r.At.UTC().Format("2006-01-02 15:04 UTC") + ", so it is not known whether the device is protected"
}

// settleAvDue keeps the due time in step with the device's policy, whose inventory interval may have changed since the
// report, and starts the count for a device that has not reported yet. A shorter interval moves it closer, but leaves the
// device the time to report under the new interval, which it has not heard of before now. No interval makes an overdue
// report current again: that takes the next report.
func (m *module) settleAvDue(ctx context.Context, deviceID int64, r *avReport, ep *effectivePolicy, now time.Time) {
	fresh := now.Add(avReportLimit(ep))
	due := fresh
	if r.At != nil {
		due = r.At.Add(avReportLimit(ep))
	}
	if r.Due != nil {
		if r.overdue(now) || r.At == nil && !fresh.Before(*r.Due) || due.Sub(*r.Due).Abs() < time.Minute {
			return
		}
		if due.Before(*r.Due) {
			if due = fresh; !due.Before(*r.Due) {
				return
			}
		}
	}
	if _, err := m.a.DB.Exec(ctx, `update devices set av_report_due_at = $2 where id = $1`, deviceID, due); err != nil {
		slog.Warn("record when the antivirus report is due", "device", deviceID, "err", err)
		return
	}
	r.Due = &due
}

// setAvState puts av_report_state into a row for the API: an overdue report of a device that is offline or has only just
// connected is still on its way.
func (m *module) setAvState(row map[string]any, deviceID int64) {
	if row["av_report_state"] == avStateOverdue && !m.avReportExpected(deviceID, time.Now()) {
		row["av_report_state"] = avStateWaiting
	}
}

// noteInstalledAntivirus records which antivirus product besides Defender the device's software list has. A product
// counts as an antivirus when Windows Security Center lists it on an approved device of the same client: only there do
// one device's words count for another. One that the device itself reports as turned off does not count.
func (m *module) noteInstalledAntivirus(ctx context.Context, deviceID int64, software []string) error {
	rows, err := m.a.DB.Query(ctx, `select o ->> 'name' from devices me join devices d on d.client_id = me.client_id,
			jsonb_array_elements(case when jsonb_typeof(d.av -> 'other_products') = 'array' then d.av -> 'other_products' else '[]'::jsonb end) o
		where me.id = $1 and me.os_family = 'windows' and d.approval = 'approved' and coalesce(o ->> 'name', '') <> ''
		group by 1 having not bool_or(d.id = me.id and o ->> 'enabled' = 'false') order by 1`, deviceID)
	if err != nil {
		return err
	}
	products, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var found *string
	for _, p := range products {
		if slices.ContainsFunc(software, func(s string) bool { return sameProduct(s, p) }) {
			found = &p
			break
		}
	}
	_, err = m.a.DB.Exec(ctx, `update devices set av_installed = $2, av_installed_at = now() where id = $1`, deviceID, found)
	return err
}

// sameProduct reports whether an entry of a software list is the product Windows Security Center lists under this name.
// They differ in version, architecture, and a closing "Antivirus" or "Antimalware". Anything else counts as another
// program: a management console begins with the product's name too.
func sameProduct(software, product string) bool {
	s := productWords(software)
	return len(s) > 0 && slices.Equal(s, productWords(product))
}

var (
	productNoise   = regexp.MustCompile(`\([^)]*\)|[®™©]|,`)
	productVersion = regexp.MustCompile(`^(v?[0-9][0-9.]*|version|x64|x86|amd64|arm64|64-bit|32-bit|-)$`)
	productKind    = regexp.MustCompile(`^(antivirus|anti-virus|antimalware|anti-malware)$`)
)

// productWords is a product name reduced to the words that name it.
func productWords(name string) []string {
	words := slices.DeleteFunc(strings.Fields(productNoise.ReplaceAllString(strings.ToLower(name), " ")), productVersion.MatchString)
	for len(words) > 2 && productKind.MatchString(words[len(words)-1]) {
		words = words[:len(words)-1]
	}
	return words
}

// avReportExpected reports whether the device has been connected long enough to have sent its antivirus report.
func (m *module) avReportExpected(deviceID int64, now time.Time) bool {
	c := m.hub.get(deviceID)
	return c != nil && now.Sub(c.connected) >= avFirstReport
}
