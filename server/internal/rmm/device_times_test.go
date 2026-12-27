package rmm

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// neverStored are times no device may bring into a table. The first three are fine where they were written and not in UTC
// (PostgreSQL knows no zone as far as 23:59 and refused the whole report), the last ones are times to PostgreSQL only.
var neverStored = []string{"9999-12-31T23:59:59-15:00", "9999-12-31T23:59:59-23:59", "0000-01-01T00:00:00+23:59", "0000-01-01T00:00:00Z", "9999-12-31T23:59:59Z",
	"1601-01-01T00:00:00Z", "infinity", "-infinity", "now", "2026-12-26", ""}

func TestDeviceTimes(t *testing.T) {
	for _, s := range neverStored {
		if got := validTimestamp(&s); got != nil {
			t.Errorf("validTimestamp(%q) = %q", s, *got)
		}
	}
	now := time.Now()
	for _, c := range []struct {
		name string
		at   time.Time
		want bool
	}{
		{"a clock years behind", now.AddDate(-20, 0, 0), true},
		{"a clock in the wrong time zone", now.Add(14 * time.Hour), true},
		{"just inside a day ahead", now.Add(deviceTimeAhead - time.Minute), true},
		{"more than a day ahead", now.Add(deviceTimeAhead + time.Minute), false},
	} {
		s := c.at.In(time.FixedZone("", -23*3600)).Format(time.RFC3339Nano)
		got := validTimestamp(&s)
		if (got != nil) != c.want || got != nil && *got != c.at.UTC().Format(time.RFC3339Nano) {
			t.Errorf("%s: %v", c.name, got)
		}
	}
	for s, want := range map[string]bool{"2024-02-29": true, "1980-01-01": true, now.AddDate(0, 0, 1).UTC().Format("2006-01-02"): true, "9999-12-31": false,
		"0000-01-01": false, "0001-01-01": false, "1601-01-01": false, now.AddDate(0, 0, 3).UTC().Format("2006-01-02"): false, "infinity": false} {
		if got := validDate(&s); (got != nil) != want {
			t.Errorf("validDate(%q): kept %v", s, got != nil)
		}
	}
}

// TestDeviceTimeFormats: the times agents wrote under each regional format of Windows.
func TestDeviceTimeFormats(t *testing.T) {
	for s, want := range map[string]string{
		"2026-12-08T10:20:30Z":           "2026-12-08T10:20:30Z",
		"2026-12-08T10.20.30Z":           "2026-12-08T10:20:30Z", // Finnish, Indonesian, and others
		"2026-12-08T10h20h30Z":           "2026-12-08T10:20:30Z", // Occitan
		"2569-12-08T10:20:30Z":           "2026-12-08T10:20:30Z", // Thai
		"2567-02-29T10:20:30Z":           "2024-02-29T10:20:30Z", // no leap year where it is written
		"2026-12-08T10:20:30.1234+01:00": "2026-12-08T09:20:30.1234Z",
		"1448-06-28T10:20:30Z":           "", // Arabic (Saudi Arabia)
		"1405-09-17T10:20:30Z":           "", // Persian
		"2026-12-08T10:20Z":              "",
		"2026-12-08 at half past ten":    "",
	} {
		if got := deref(validTimestamp(&s)); got != want {
			t.Errorf("validTimestamp(%q) = %q, want %q", s, got, want)
		}
	}
}

// TestConfigurationTimes: the times of a part's report, and the next rotation of a password, which lies ahead.
func TestConfigurationTimes(t *testing.T) {
	due := time.Now().AddDate(0, 0, 365).UTC().Truncate(time.Second)
	for _, s := range neverStored {
		// A check cannot have been after its report: with a clock too far ahead, the time of the report stands in.
		before := time.Now()
		it, _, _, ok := cleanReportItem(cfgReportItem{ID: 1, State: "applied", AppliedAt: &s, CheckedAt: &s, LastDriftAt: &s})
		checked := deviceTime(it.CheckedAt)
		if !ok || it.AppliedAt != nil || it.LastDriftAt != nil || (checked != nil) != strings.HasPrefix(s, "9999") ||
			checked != nil && (checked.Before(before) || checked.After(time.Now())) {
			t.Errorf("%q: applied %v, checked %v, drift %v", s, it.AppliedAt, checked, it.LastDriftAt)
		}
		raw, _ := json.Marshal(map[string]any{"account": "itadmin", "rotated_at": s, "due_at": s})
		if r, _ := cleanRotation(raw); r["rotated_at"].(*string) != nil || r["due_at"].(*string) != nil {
			t.Errorf("%q: rotation %v", s, r)
		}
	}
	raw, _ := json.Marshal(map[string]any{"account": "itadmin", "rotated_at": "2026-12-01T00:00:00Z", "due_at": due})
	r, rotated := cleanRotation(raw)
	if at := deviceTime(r["due_at"].(*string)); at == nil || !at.Equal(due) || r["rotated_at"].(*string) == nil || rotated == nil {
		t.Errorf("a yearly rotation: %v, %v", r, rotated)
	}
	// By a clock that is years ahead: not stored, and still there for requestMissingPasswords.
	ahead := `"2046-12-01T00:00:00Z"`
	if r, rotated := cleanRotation([]byte(`{"rotated_at": ` + ahead + `}`)); r["rotated_at"].(*string) != nil || rotated == nil || rotated.Year() != 2046 {
		t.Errorf("rotated by a clock that is ahead: %v, %v", r, rotated)
	}
}

// TestStoredReportTimes: a time an earlier server let in must not empty the page of the device.
func TestStoredReportTimes(t *testing.T) {
	odd, applied := time.Date(9999, 12, 31, 23, 59, 59, 0, time.FixedZone("", -23*3600)).UTC(), time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rep, err := scanDCReport(func(dest ...any) error {
		times := 0
		for _, d := range dest {
			if at, ok := d.(**time.Time); ok {
				if times++; times == 1 {
					*at = &applied
				} else {
					*at = &odd
				}
			}
		}
		if times != 3 {
			t.Errorf("%d times", times)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if b, err := json.Marshal([]any{rep.AppliedAt, rep.CheckedAt, rep.LastDriftAt}); err != nil || string(b) != `["2026-12-01T00:00:00Z",null,null]` {
		t.Fatalf("%s %v", b, err)
	}
}
