package billing

import "time"

// Billing schedules (recurring invoices, agreements, automatic billing) move forward by whole months. A schedule
// keeps the day of the month it was set up on (its anchor day): a schedule on the 31st runs on the last day of
// shorter months and returns to the 31st when the month is long enough. Adding months with time.AddDate would
// instead roll January 31 into March 3 and stay on the 3rd from then on.

// monthsOf returns how many months one cycle of a frequency spans, or 0 for day-based frequencies.
func monthsOf(frequency string) int {
	switch frequency {
	case "daily", "weekly":
		return 0
	case "quarterly":
		return 3
	case "semiannual":
		return 6
	case "annual":
		return 12
	}
	return 1
}

// daysIn returns the number of days in a month.
func daysIn(year int, month time.Month) int {
	return time.Date(year, month+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// addMonths returns the date the given number of months after d, on day anchorDay of that month, or on its last
// day when the month is shorter.
func addMonths(d time.Time, months, anchorDay int) time.Time {
	first := time.Date(d.Year(), d.Month()+time.Month(months), 1, 0, 0, 0, 0, d.Location())
	day := min(anchorDay, daysIn(first.Year(), first.Month()))
	return time.Date(first.Year(), first.Month(), day, d.Hour(), d.Minute(), d.Second(), d.Nanosecond(), d.Location())
}

// anchorFor returns the anchor day to advance d with. A stored anchor applies only while d is on it (or on the
// last day of a month shorter than it); a date that was moved by hand to another day becomes its own anchor.
func anchorFor(d time.Time, anchorDay int) int {
	if anchorDay >= 1 && anchorDay <= 31 && d.Day() == min(anchorDay, daysIn(d.Year(), d.Month())) {
		return anchorDay
	}
	return d.Day()
}

// advanceOn returns the next date of a schedule after d. anchorDay is the schedule's day of the month (0 when
// unknown: d's own day is used).
func advanceOn(d time.Time, frequency string, anchorDay int) time.Time {
	switch frequency {
	case "daily":
		return d.AddDate(0, 0, 1)
	case "weekly":
		return d.AddDate(0, 0, 7)
	}
	return addMonths(d, monthsOf(frequency), anchorFor(d, anchorDay))
}

// advance returns the next date of a schedule after d, keeping d's day of the month where the month allows.
func advance(d time.Time, frequency string) time.Time { return advanceOn(d, frequency, 0) }

// nextAfter advances a schedule from its scheduled date until it is after today, so a late run does not shift the
// cycle and missed cycles are skipped instead of all being billed at once.
func nextAfter(scheduled, today time.Time, frequency string, anchorDay int) time.Time {
	anchor := anchorFor(scheduled, anchorDay)
	next := scheduled
	for !next.After(today) {
		next = advanceOn(next, frequency, anchor)
	}
	return next
}

func derefInt(p *int) int {
	if p == nil {
		return 0
	}
	return *p
}
