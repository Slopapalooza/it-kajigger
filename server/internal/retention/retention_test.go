package retention

import (
	"strings"
	"testing"
)

func TestDefaultsMatchTheEarlierHardcodedPeriods(t *testing.T) {
	want := map[string]int{Metrics: 14, Activity: 180, Jobs: 180, ConditionJobs: 7, Alerts: 365, BackupRuns: 400,
		BackupUnmatched: 30, Previews: 24, MailLog: 0, Audit: 0}
	d := Defaults()
	if len(d) != len(want) {
		t.Fatalf("%d categories, want %d", len(d), len(want))
	}
	for k, v := range want {
		if d[k] != v {
			t.Errorf("%s default %d, want %d", k, d[k], v)
		}
	}
	for _, c := range Categories {
		if c.Default != 0 && (c.Default < c.Min || c.Default > c.Max) {
			t.Errorf("%s default %d outside %d..%d", c.Key, c.Default, c.Min, c.Max)
		}
		if c.Default == 0 && !c.Forever {
			t.Errorf("%s defaults to forever but does not allow it", c.Key)
		}
	}
}

func TestValidate(t *testing.T) {
	cur := Defaults()
	ok := []map[string]any{
		{Metrics: 30.0},
		{Audit: 0.0},
		{Audit: 365.0, MailLog: 90.0},
		{Previews: 1.0},
		{Previews: 720.0},
	}
	for _, c := range ok {
		next, err := Validate(cur, c)
		if err != nil {
			t.Errorf("%v: %v", c, err)
			continue
		}
		for k, v := range c {
			if next[k] != int(v.(float64)) {
				t.Errorf("%v: %s is %d", c, k, next[k])
			}
		}
		if next[Jobs] != 180 {
			t.Errorf("%v: other keys not kept", c)
		}
	}
	bad := map[string]map[string]any{
		"unknown":               {"forever_days": 3.0},
		"audit below a year":    {Audit: 30.0},
		"metrics forever":       {Metrics: 0.0},
		"previews over 30 days": {Previews: 721.0},
		"fraction":              {Jobs: 7.5},
		"string":                {Jobs: "30"},
		"negative":              {Alerts: -1.0},
		"mail log too short":    {MailLog: 7.0},
	}
	for name, c := range bad {
		if _, err := Validate(cur, c); err == nil {
			t.Errorf("%s: accepted %v", name, c)
		}
	}
	if _, err := Validate(cur, map[string]any{Audit: 30.0}); err == nil || !strings.Contains(err.Error(), "forever") {
		t.Errorf("audit error should mention keep forever: %v", err)
	}
	if cur[Audit] != 0 {
		t.Error("Validate changed its input")
	}
}

func TestFromStoredClamps(t *testing.T) {
	s := fromStored(map[string]any{Audit: 10.0, Metrics: 0.0, Previews: 9999.0, Jobs: 0.0, Alerts: "x", "other": 1.0})
	if s[Audit] != 365 {
		t.Errorf("audit %d, want the 365-day minimum", s[Audit])
	}
	if s[Metrics] != 1 {
		t.Errorf("metrics %d, want the minimum (forever is not allowed)", s[Metrics])
	}
	if s[Previews] != 720 {
		t.Errorf("previews %d, want the maximum", s[Previews])
	}
	if s[Jobs] != 0 {
		t.Errorf("jobs %d, want forever", s[Jobs])
	}
	if s[Alerts] != 365 {
		t.Errorf("alerts %d, want the default for a value that is not a number", s[Alerts])
	}
	if _, ok := s["other"]; ok {
		t.Error("unknown keys must not be read")
	}
}

func TestDescribe(t *testing.T) {
	for _, c := range []struct {
		v    int
		unit string
		want string
	}{{0, "days", "forever"}, {1, "days", "1 day"}, {1, "hours", "1 hour"}, {30, "days", "30 days"}} {
		if got := describe(c.v, c.unit); got != c.want {
			t.Errorf("describe(%d, %s) = %q, want %q", c.v, c.unit, got, c.want)
		}
	}
}
