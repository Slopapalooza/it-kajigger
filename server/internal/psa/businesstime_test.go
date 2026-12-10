package psa

import (
	"testing"
	"time"
)

func mustCal(t *testing.T, tz, hours string, holidays ...string) *calendar {
	t.Helper()
	c, err := parseCalendar(tz, []byte(hours), holidays)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

const weekdays = `{"mon":[["08:00","17:00"]],"tue":[["08:00","17:00"]],"wed":[["08:00","17:00"]],"thu":[["08:00","17:00"]],"fri":[["08:00","17:00"]]}`

func at(t *testing.T, loc *time.Location, s string) time.Time {
	t.Helper()
	v, err := time.ParseInLocation("2006-01-02 15:04", s, loc)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAddBusiness(t *testing.T) {
	c := mustCal(t, "America/New_York", weekdays, "2026-12-25")
	ny := c.loc
	cases := []struct {
		start   string
		minutes int
		want    string
	}{
		{"2026-12-01 09:00", 60, "2026-12-01 10:00"},  // inside hours
		{"2026-12-01 16:30", 60, "2026-12-02 08:30"},  // over the night
		{"2026-12-01 18:00", 30, "2026-12-02 08:30"},  // starts after hours
		{"2026-12-04 16:00", 120, "2026-12-07 09:00"}, // Friday into Monday
		{"2026-12-05 10:00", 15, "2026-12-07 08:15"},  // Saturday
		{"2026-12-24 16:00", 120, "2026-12-28 09:00"}, // skips the Christmas holiday and the weekend
		{"2026-12-01 09:00", 9 * 60, "2026-12-02 09:00"},
		{"2026-12-01 09:00", 0, "2026-12-01 09:00"},
	}
	for _, x := range cases {
		got := c.addBusiness(at(t, ny, x.start), x.minutes)
		if want := at(t, ny, x.want); !got.Equal(want) {
			t.Errorf("addBusiness(%s, %d) = %s, want %s", x.start, x.minutes, got.In(ny).Format("2006-01-02 15:04"), x.want)
		}
	}
}

func TestBusinessMinutes(t *testing.T) {
	c := mustCal(t, "America/New_York", weekdays)
	ny := c.loc
	for _, x := range []struct {
		a, b string
		want int
	}{
		{"2026-12-01 09:00", "2026-12-01 10:30", 90},
		{"2026-12-01 16:00", "2026-12-02 09:00", 120},
		{"2026-12-04 16:00", "2026-12-07 09:00", 120},
		{"2026-12-05 09:00", "2026-12-06 18:00", 0},
		{"2026-12-02 10:00", "2026-12-01 10:00", 0},
	} {
		if got := c.businessMinutes(at(t, ny, x.a), at(t, ny, x.b)); got != x.want {
			t.Errorf("businessMinutes(%s, %s) = %d, want %d", x.a, x.b, got, x.want)
		}
	}
}

func TestAlwaysAndDST(t *testing.T) {
	var c *calendar
	start := time.Date(2026, 3, 7, 12, 0, 0, 0, time.UTC)
	if got := c.addBusiness(start, 90); !got.Equal(start.Add(90 * time.Minute)) {
		t.Errorf("24x7: %v", got)
	}
	// Around the March 8 2026 change in New York, a full-day calendar still counts real elapsed minutes.
	full := mustCal(t, "America/New_York", `{"sun":[["00:00","24:00"]],"mon":[["00:00","24:00"]],"sat":[["00:00","24:00"]]}`)
	a := at(t, full.loc, "2026-03-07 23:00")
	b := at(t, full.loc, "2026-03-08 05:00")
	if got := full.businessMinutes(a, b); got != 300 { // 6 wall-clock hours, one of which does not exist
		t.Errorf("minutes across the change: %d, want 300", got)
	}
	if _, err := parseCalendar("Not/AZone", nil, nil); err == nil {
		t.Error("an unknown time zone must be refused")
	}
	if _, err := parseCalendar("UTC", []byte(`{"mon":[["17:00","08:00"]]}`), nil); err == nil {
		t.Error("an inverted range must be refused")
	}
}

// Working hours keep their wall-clock times on daylight saving days.
func TestBusinessHoursAcrossDaylightSaving(t *testing.T) {
	everyDay := `{"sun":[["08:00","17:00"]],"mon":[["08:00","17:00"]],"sat":[["08:00","17:00"]]}`
	c := mustCal(t, "America/New_York", everyDay)
	ny := c.loc
	for _, tc := range []struct{ start, want string }{
		{"2026-03-08 07:00", "2026-03-08 09:00"}, // spring forward: the day starts at 08:00 local, not 09:00
		{"2026-11-01 07:00", "2026-11-01 09:00"}, // fall back: not 07:00
	} {
		if got := c.addBusiness(at(t, ny, tc.start), 60); !got.Equal(at(t, ny, tc.want)) {
			t.Errorf("addBusiness(%s, 60) = %s, want %s", tc.start, got.In(ny).Format("2006-01-02 15:04"), tc.want)
		}
	}
	if got := c.businessMinutes(at(t, ny, "2026-03-08 00:00"), at(t, ny, "2026-03-09 00:00")); got != 540 {
		t.Errorf("business minutes on the spring-forward Sunday = %d, want 540", got)
	}
}

// Spans stored out of order or overlapping are sorted and merged.
func TestCalendarSpansSortedAndMerged(t *testing.T) {
	c := mustCal(t, "UTC", `{"mon":[["13:00","17:00"],["08:00","12:00"],["11:00","13:30"]]}`)
	if got := c.days[time.Monday]; len(got) != 1 || got[0] != (span{8 * 60, 17 * 60}) {
		t.Fatalf("monday spans = %v, want one 08:00-17:00 span", got)
	}
	mon := at(t, time.UTC, "2026-11-30 09:00")
	if got := c.addBusiness(mon, 60); !got.Equal(at(t, time.UTC, "2026-11-30 10:00")) {
		t.Errorf("addBusiness = %s, want 10:00 the same day", got)
	}
	if got := c.businessMinutes(at(t, time.UTC, "2026-11-30 00:00"), at(t, time.UTC, "2026-12-01 00:00")); got != 540 {
		t.Errorf("business minutes = %d, want 540 (no double counting)", got)
	}
}
