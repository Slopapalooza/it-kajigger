package psa

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Business time: SLA targets count only the minutes inside a calendar's working hours. A nil calendar, or one
// with no hours at all, counts every minute (24x7).

type span struct{ start, end int } // minutes from local midnight, end may be 1440

type calendar struct {
	loc      *time.Location
	days     [7][]span // index = time.Weekday (0 = Sunday)
	holidays map[string]bool
}

var dayKeys = [7]string{"sun", "mon", "tue", "wed", "thu", "fri", "sat"}

// parseCalendar builds a calendar from the stored form: hours {"mon": [["08:00","17:00"]], ...} and holiday dates.
func parseCalendar(tz string, hours []byte, holidays []string) (*calendar, error) {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return nil, fmt.Errorf("unknown time zone %q", tz)
	}
	c := &calendar{loc: loc, holidays: map[string]bool{}}
	var raw map[string][][2]string
	if len(hours) > 0 {
		if err := json.Unmarshal(hours, &raw); err != nil {
			return nil, fmt.Errorf("hours: %w", err)
		}
	}
	for i, k := range dayKeys {
		for _, p := range raw[k] {
			s, err1 := clock(p[0])
			e, err2 := clock(p[1])
			if err1 != nil || err2 != nil || e <= s {
				return nil, fmt.Errorf("%s: %s to %s is not a valid range of hours", k, p[0], p[1])
			}
			c.days[i] = append(c.days[i], span{s, e})
		}
		c.days[i] = mergeSpans(c.days[i])
	}
	for _, h := range holidays {
		c.holidays[strings.TrimSpace(h)] = true
	}
	return c, nil
}

// mergeSpans sorts a day's working hours and joins overlapping or touching ranges, so windows yields them in
// order and no minute counts twice.
func mergeSpans(in []span) []span {
	if len(in) < 2 {
		return in
	}
	sort.Slice(in, func(i, j int) bool { return in[i].start < in[j].start })
	out := []span{in[0]}
	for _, s := range in[1:] {
		last := &out[len(out)-1]
		if s.start <= last.end {
			last.end = max(last.end, s.end)
			continue
		}
		out = append(out, s)
	}
	return out
}

func clock(s string) (int, error) {
	if s == "24:00" {
		return 1440, nil
	}
	t, err := time.Parse("15:04", strings.TrimSpace(s))
	if err != nil {
		return 0, err
	}
	return t.Hour()*60 + t.Minute(), nil
}

func (c *calendar) always() bool {
	if c == nil {
		return true
	}
	for _, d := range c.days {
		if len(d) > 0 {
			return false
		}
	}
	return true
}

// windows calls fn with each working interval [from, to) that overlaps [a, b), in order, until fn returns false.
// Each boundary is built from the calendar date and the wall-clock time, so working hours keep their local times on
// daylight saving days.
func (c *calendar) windows(a time.Time, limit time.Time, fn func(from, to time.Time) bool) {
	local := a.In(c.loc)
	y, mo, d := local.Date()
	for ; ; d++ {
		dayStart := time.Date(y, mo, d, 0, 0, 0, 0, c.loc)
		if !dayStart.Before(limit) {
			return
		}
		if c.holidays[dayStart.Format("2006-01-02")] {
			continue
		}
		for _, s := range c.days[dayStart.Weekday()] {
			from := time.Date(y, mo, d, s.start/60, s.start%60, 0, 0, c.loc)
			to := time.Date(y, mo, d, s.end/60, s.end%60, 0, 0, c.loc) // 24:00 normalizes to the next midnight
			if !to.After(a) {
				continue
			}
			if from.Before(a) {
				from = a
			}
			if !fn(from, to) {
				return
			}
		}
	}
}

// addBusiness returns the moment minutes of working time after t.
func (c *calendar) addBusiness(t time.Time, minutes int) time.Time {
	if minutes <= 0 {
		return t
	}
	if c.always() {
		return t.Add(time.Duration(minutes) * time.Minute)
	}
	left := time.Duration(minutes) * time.Minute
	result := t
	// Three years is far beyond any target; it only stops a calendar of holidays from looping forever.
	c.windows(t, t.AddDate(3, 0, 0), func(from, to time.Time) bool {
		if d := to.Sub(from); d < left {
			left -= d
			return true
		}
		result = from.Add(left)
		left = 0
		return false
	})
	if left > 0 {
		return t.Add(time.Duration(minutes) * time.Minute)
	}
	return result
}

// businessMinutes returns the working minutes between a and b.
func (c *calendar) businessMinutes(a, b time.Time) int {
	if !b.After(a) {
		return 0
	}
	if c.always() {
		return int(b.Sub(a).Minutes())
	}
	var total time.Duration
	c.windows(a, b, func(from, to time.Time) bool {
		if !from.Before(b) {
			return false
		}
		if to.After(b) {
			to = b
		}
		total += to.Sub(from)
		return true
	})
	return int(total.Minutes())
}
