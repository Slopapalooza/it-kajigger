// Package antivirus says in one place what a device's antivirus report still tells: whether it is overdue, what that means,
// and which other product stands in for it. The alert, the health badge, the pages, and compliance use these expressions,
// so they cannot disagree. All of them read a devices row with the alias d.
package antivirus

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
)

const (
	// TellsSQL is whether the agent reports its antivirus also while Defender is off or does not answer: from 0.1.44.
	TellsSQL = `coalesce(case when d.agent_version ~ '^[0-9]{1,6}[.][0-9]{1,6}[.][0-9]{1,6}([-+]|$)'
		then string_to_array(regexp_replace(d.agent_version, '[-+].*$', ''), '.')::int[] >= '{0,1,44}'::int[] end, false)`

	// DefenderSQL is whether Defender was the active antivirus in the last report (avInventory.defenderActive in internal/rmm).
	DefenderSQL = `(coalesce(jsonb_typeof(d.av -> 'status'), '') = 'object' and coalesce(d.av #>> '{status,antivirus_enabled}', 'true') <> 'false'
		and coalesce(d.av #>> '{status,running_mode}', '') !~* 'passive|edr block|^\s*not running')`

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
