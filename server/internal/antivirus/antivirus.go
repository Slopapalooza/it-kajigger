// Package antivirus says in one place what a device's antivirus report still tells: whether it is overdue, what that means,
// and which other product stands in for it. The alert, the health badge, the pages, and compliance use these expressions,
// so they cannot disagree. All of them read a devices row with the alias d.
//
// The alert and the health badge ask about the device now (StateSQL, StandInSQL). The pages, the compliance check, and the
// reports also keep the answer of a device that is away, as of when it was last online (LastOnlineSQL, AnswerStateSQL).
package antivirus

import (
	"fmt"
	"strings"
	"time"

	"kajigger/internal/db"
	"kajigger/internal/patching"
)

// FirstReport is how long a device may take to report after it connects, in connected time. A device that was switched off
// comes back with an overdue report, which says nothing about its antivirus until this has passed. When Defender does not
// answer yet, the agent holds the first report back and asks again 20 to 25 minutes later, whatever the inventory interval
// is.
const FirstReport = 2 * time.Hour

// What an overdue antivirus report means (OverdueSQL), as av_report_state in the API. docs/agent-protocol.md section 4.4.
const (
	// Overdue: the device should have reported and did not. It is alerted about.
	Overdue = "overdue"
	// Other: the agent does not report while Defender is off, and another antivirus product is known.
	Other = "other_product"
	// OldAgent: the agent does not report while Defender is off, and nothing says that Defender was on or that
	// another product is there. Only a newer agent can tell. A report from before the server noted the time of reports
	// (migration 0325) may be of any age, so it does not say that Defender was on.
	OldAgent = "agent_outdated"
	// Waiting is Overdue on a device that is offline or has only just connected (API only).
	Waiting = "waiting"
	// Kept: the report is overdue only because the device was away. It still counted when the device was last online, and
	// its answer stays (AnswerStateSQL).
	Kept = "kept"
)

const (
	// TellsSQL is whether the agent reports its antivirus also while Defender is off or does not answer: from 0.1.44.
	TellsSQL = `coalesce(case when d.agent_version ~ '^[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}([-+]|$)'
		then string_to_array(regexp_replace(d.agent_version, '[-+].*$', ''), '.')::int[] >= '{0,1,44}'::int[] end, false)`

	// DefenderSQL is whether Defender was the active antivirus in the last report (avInventory.defenderActive in internal/rmm).
	DefenderSQL = `(coalesce(jsonb_typeof(d.av -> 'status'), '') = 'object' and coalesce(d.av #>> '{status,antivirus_enabled}', 'true') <> 'false'
		and coalesce(d.av #>> '{status,running_mode}', '') !~* 'passive|edr block|^\s*not running')`

	// RealtimeSQL is Defender's real-time protection in the last report, null when it does not say. A cast would fail at
	// any other value, for every device in the query.
	RealtimeSQL = `(case d.av #> '{status,realtime_enabled}' when 'true' then true when 'false' then false end)`

	// ServerSQL is whether the device runs Windows Server, which has no Security Center: its report never names
	// another product.
	ServerSQL = `(coalesce(d.os_name, '') ilike '%server%')`

	// ListedSQL is the product besides Defender that was on in the last report.
	ListedSQL = `(select o ->> 'name' from jsonb_array_elements(case when jsonb_typeof(d.av -> 'other_products') = 'array'
		then d.av -> 'other_products' else '[]'::jsonb end) o where coalesce(o ->> 'enabled', 'true') <> 'false' and coalesce(o ->> 'name', '') <> '' limit 1)`

	// KnownFor is how long another product counts after it was last seen, in the software list or in a report. It is
	// longer than the longest inventory interval (seven days), so a software list lasts until the next one. A product
	// known from the list is gone with the next list that does not have it; one that the last report named stays for the
	// whole time, since the names in the two can differ. A stored report without a time counts from its due time.
	KnownFor = `interval '8 days'`

	// OtherSQL is the antivirus product besides Defender that the device is known to have, null for none, and
	// OtherAtSQL when it was last seen (null when that is not known).
	OtherSQL = `(case when d.av_installed_at > now() - ` + KnownFor + ` and d.av_installed is not null then d.av_installed
		when coalesce(d.av_reported_at, d.av_report_due_at) > now() - ` + KnownFor + ` then ` + ListedSQL + ` end)`
	OtherAtSQL = `(case when d.av_installed_at > now() - ` + KnownFor + ` and d.av_installed is not null then d.av_installed_at else d.av_reported_at end)`

	// OverdueSQL is what it means that the device's report is overdue.
	OverdueSQL = `(case when ` + TellsSQL + ` then '` + Overdue + `' when ` + OtherSQL + ` is not null then '` + Other + `'
		when d.av_reported_at is not null and ` + DefenderSQL + ` then '` + Overdue + `' else '` + OldAgent + `' end)`

	// StateSQL is the state of the device's report: "current" while nothing is overdue.
	StateSQL = `(case when d.av_report_due_at < now() then ` + OverdueSQL + ` else 'current' end)`

	// StandInSQL is the known product where it stands in for what the report cannot say: the report is overdue and the
	// agent is one that stays silent, or Defender is not active on a Windows Server.
	StandInSQL = `(case when d.av_report_due_at < now() then case when ` + OverdueSQL + ` = '` + Other + `' then ` + OtherSQL + ` end
		when ` + ServerSQL + ` and not ` + DefenderSQL + ` then ` + OtherSQL + ` end)`
)

var (
	// LastOnlineSQL is when the device was last online with a report that counted, if the answer is the one from then; null
	// when the device is online and reports, and when the answer is not kept. The server noted all of these times itself.
	//
	// The answer is kept for patching.KnownDays days when the report still counted at the device's last contact. After the
	// device came back it stays, with the same date, until the device has been connected for FirstReport in all, whether it is
	// online or away again: computers wake for a minute at night, too short for a report. av_back_at is the time from which
	// that is counted (NoteConnectedSQL). Connections without a report use it up and never extend the answer. A report makes
	// it void: the next one is due later than FirstReport after it, so once that is overdue, the time has passed.
	LastOnlineSQL = fmt.Sprintf(`(case when d.av_reported_at is null then null
		when not d.online and d.last_seen_at <= d.av_report_due_at then case when d.last_seen_at > now() - interval '%[1]d days' then d.last_seen_at end
		when d.av_report_due_at < now() and case when d.online then now() else d.last_seen_at end < d.av_back_at + %[2]s
			and d.av_counted_at > now() - interval '%[1]d days' then d.av_counted_at end)`, patching.KnownDays, firstReportSQL)

	// AnswerStateSQL is StateSQL for the pages and compliance: Kept while the answer from the last contact stays.
	AnswerStateSQL = `(case when d.av_report_due_at < now() and ` + LastOnlineSQL + ` is not null then '` + Kept + `' else ` + StateSQL + ` end)`

	// CountsSQL is whether the pages and compliance go by the report.
	CountsSQL = `(` + AnswerStateSQL + ` in ('current', '` + Kept + `'))`

	// AnswerStandInSQL and AnswerStandInAtSQL are StandInSQL and when that product was last seen, for the pages and
	// compliance: with a kept answer, what was known then.
	AnswerStandInSQL = `(case when ` + LastOnlineSQL + ` is null then ` + StandInSQL + `
		when ` + ServerSQL + ` and not ` + DefenderSQL + ` then ` + thenSQL(OtherSQL) + ` end)`
	AnswerStandInAtSQL = `(case when ` + AnswerStandInSQL + ` is null then null when ` + LastOnlineSQL + ` is null then ` + OtherAtSQL + `
		else ` + thenSQL(OtherAtSQL) + ` end)`
)

// thenSQL is an expression about now as of when the device was last online.
func thenSQL(sql string) string { return strings.ReplaceAll(sql, "now()", LastOnlineSQL) }

var firstReportSQL = fmt.Sprintf("interval '%d seconds'", int(FirstReport.Seconds()))

// NoteConnectedSQL are the assignments that note, when a device connects, whether its report still counted at its last
// contact: then the time for its first report starts. While that time is not used up, a later connection goes on where the
// last contact left it. One that replaces a connection the server still has open goes on without a break: the device was
// connected all the time, and last_seen_at is only its last heartbeat. They read the row from before the connection, so
// they belong in the update that sets last_seen_at.
var NoteConnectedSQL = `av_counted_at = case when last_seen_at <= av_report_due_at then last_seen_at else av_counted_at end,
	av_back_at = case when last_seen_at <= av_report_due_at then now() when online then av_back_at
		when last_seen_at < av_back_at + ` + firstReportSQL + ` then now() - greatest(last_seen_at - av_back_at, interval '0') else av_back_at end`

// LastOnline writes when a device was last online, in the business time zone: "Dec 22, 6:10 PM". It is at most
// patching.KnownDays days ago, so it needs no year.
func LastOnline(at time.Time) string { return at.In(db.Location()).Format("Jan 2, 3:04 PM") }

// KeptAnswer words the answer from when a device was last online: what was wrong then, or "" when it was protected. The
// pages say it the same way, in the time zone of the browser (keptText in web/src/lib/antivirusFacts.ts).
func KeptAnswer(at time.Time, problem string) string {
	if problem == "" {
		return "Protected when last online, " + LastOnline(at)
	}
	return "When last online, " + LastOnline(at) + ": " + problem
}
