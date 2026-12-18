package billing

import (
	"testing"
	"time"
)

func day(s string) time.Time {
	d, err := time.Parse("2006-01-02", s)
	if err != nil {
		panic(err)
	}
	return d
}

// A schedule walked forward cycle by cycle stays on its anchor day, clamped to the end of short months.
func TestScheduleKeepsMonthEnd(t *testing.T) {
	cases := []struct {
		name, start, freq string
		want              []string
	}{
		{"monthly on the 31st", "2027-01-31", "monthly", []string{"2027-02-28", "2027-03-31", "2027-04-30", "2027-05-31", "2027-06-30"}},
		{"monthly on the 30th through a leap February", "2027-12-30", "monthly", []string{"2028-01-30", "2028-02-29", "2028-03-30"}},
		{"monthly on the 29th", "2027-01-29", "monthly", []string{"2027-02-28", "2027-03-29"}},
		{"quarterly from Nov 30", "2026-11-30", "quarterly", []string{"2027-02-28", "2027-05-30", "2027-08-30", "2027-11-30"}},
		{"semiannual from Aug 31", "2026-08-31", "semiannual", []string{"2027-02-28", "2027-08-31"}},
		{"annual from a leap day", "2028-02-29", "annual", []string{"2029-02-28", "2030-02-28", "2031-02-28", "2032-02-29"}},
		{"monthly mid-month", "2026-11-15", "monthly", []string{"2026-12-15", "2027-01-15"}},
		{"weekly", "2026-01-31", "weekly", []string{"2026-02-07", "2026-02-14"}},
		{"daily", "2026-02-28", "daily", []string{"2026-03-01"}},
	}
	for _, c := range cases {
		d := day(c.start)
		anchor := d.Day()
		for i, want := range c.want {
			d = advanceOn(d, c.freq, anchor)
			if got := d.Format("2006-01-02"); got != want {
				t.Errorf("%s: step %d = %s, want %s", c.name, i+1, got, want)
				break
			}
		}
	}
}

// Without a stored anchor a date keeps its own day, and the overflow into the next month is gone.
func TestAdvanceWithoutAnchor(t *testing.T) {
	for in, want := range map[string]string{"2027-01-31": "2027-02-28", "2027-03-31": "2027-04-30", "2026-11-15": "2026-12-15"} {
		if got := advance(day(in), "monthly").Format("2006-01-02"); got != want {
			t.Errorf("advance(%s) = %s, want %s", in, got, want)
		}
	}
	if got := advance(day("2026-11-30"), "quarterly").Format("2006-01-02"); got != "2027-02-28" {
		t.Errorf("quarterly from Nov 30 = %s", got)
	}
}

// A date moved by hand to another day becomes its own anchor; a date on its (clamped) anchor keeps the anchor.
func TestAnchorFor(t *testing.T) {
	cases := []struct {
		d      string
		anchor int
		want   int
	}{
		{"2027-02-28", 31, 31}, // clamped February
		{"2027-04-30", 31, 31},
		{"2027-03-31", 31, 31},
		{"2027-03-15", 31, 15}, // moved by hand
		{"2027-03-03", 31, 3},  // an already drifted date stays where it is
		{"2027-02-28", 0, 28},  // no anchor stored
		{"2027-02-28", 28, 28},
	}
	for _, c := range cases {
		if got := anchorFor(day(c.d), c.anchor); got != c.want {
			t.Errorf("anchorFor(%s, %d) = %d, want %d", c.d, c.anchor, got, c.want)
		}
	}
}

// A late worker run skips missed cycles and lands on the anchor again.
func TestNextAfter(t *testing.T) {
	cases := []struct {
		scheduled, today, freq string
		anchor                 int
		want                   string
	}{
		{"2027-01-31", "2027-01-31", "monthly", 31, "2027-02-28"},
		{"2027-02-28", "2027-02-28", "monthly", 31, "2027-03-31"},
		{"2027-01-31", "2027-04-02", "monthly", 31, "2027-04-30"}, // downtime: Feb and Mar are skipped
		{"2027-02-28", "2027-02-28", "monthly", 0, "2027-03-28"},  // no anchor known: the date's own day
		{"2027-03-03", "2027-03-03", "monthly", 3, "2027-04-03"},  // an already drifted schedule is not rewritten
		{"2027-02-28", "2027-03-01", "quarterly", 31, "2027-05-31"},
	}
	for _, c := range cases {
		if got := nextAfter(day(c.scheduled), day(c.today), c.freq, c.anchor).Format("2006-01-02"); got != c.want {
			t.Errorf("nextAfter(%s, %s, %s, %d) = %s, want %s", c.scheduled, c.today, c.freq, c.anchor, got, c.want)
		}
	}
}

// Agreement periods follow the start date's day without drifting, and the label names the clamped period.
func TestAgreementPeriods(t *testing.T) {
	a := &agreement{StartsOn: day("2027-01-31"), Freq: "monthly"}
	cases := []struct{ on, start, end string }{
		{"2027-02-01", "2027-01-31", "2027-02-28"},
		{"2027-02-28", "2027-02-28", "2027-03-31"},
		{"2027-03-30", "2027-02-28", "2027-03-31"},
		{"2027-03-31", "2027-03-31", "2027-04-30"},
		{"2027-05-31", "2027-05-31", "2027-06-30"},
		{"2026-12-01", "2027-01-31", "2027-02-28"}, // before the start: the first period
	}
	for _, c := range cases {
		s, e := a.periodOf(day(c.on))
		if s.Format("2006-01-02") != c.start || e.Format("2006-01-02") != c.end {
			t.Errorf("periodOf(%s) = %s to %s, want %s to %s", c.on, s.Format("2006-01-02"), e.Format("2006-01-02"), c.start, c.end)
		}
	}
	if got := a.periodLabel(day("2027-02-28")); got != "Feb 28 to Mar 30, 2027" {
		t.Errorf("label = %q", got)
	}
	if got := a.next(day("2027-02-28")).Format("2006-01-02"); got != "2027-03-31" {
		t.Errorf("next bill date after Feb 28 = %s, want 2027-03-31", got)
	}
	q := &agreement{StartsOn: day("2026-11-30"), Freq: "quarterly"}
	if s, e := q.periodOf(day("2027-06-01")); s.Format("2006-01-02") != "2027-05-30" || e.Format("2006-01-02") != "2027-08-30" {
		t.Errorf("quarterly period = %s to %s", s.Format("2006-01-02"), e.Format("2006-01-02"))
	}
	m := &agreement{StartsOn: day("2027-01-01"), Freq: "monthly"}
	if got := m.periodLabel(day("2027-02-01")); got != "February 2027" {
		t.Errorf("calendar month label = %q", got)
	}
}
