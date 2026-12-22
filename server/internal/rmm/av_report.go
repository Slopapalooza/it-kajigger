package rmm

import (
	"context"
	"log/slog"
	"time"
)

// How long a device's antivirus report counts (docs/agent-protocol.md section 4.4).
//
// The agent sends the report with its full inventory. It sends none while it cannot read the antivirus status, so a
// stored report can outlive the state it describes. devices.av_reported_at says when the report arrived, and
// devices.av_report_due_at by when the next one is due. Past that time the state is "not known": pages say so instead of
// showing the stored one, and the av_health condition raises an alert.

const (
	// avReportRounds and avReportSlack make the limit: this many inventory intervals and some time to spare. The agent
	// holds a report back once when Microsoft Defender does not answer, and a scan for updates of up to half an hour
	// runs before the antivirus section.
	avReportRounds = 2
	avReportSlack  = 2 * time.Hour
	// avFirstReport is how long a device may take to report after it connects. A device that was switched off comes back
	// with an overdue report, which says nothing about its antivirus until this has passed.
	avFirstReport = time.Hour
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
	At  *time.Time // the last report; nil when there was none
	Due *time.Time // when the next one is due; nil before the first heartbeat of a device without a report
}

// overdue reports whether the stored state is too old to say how the device is protected.
func (r avReport) overdue(now time.Time) bool { return r.Due != nil && now.After(*r.Due) }

// problem is what av_health says about an overdue report.
func (r avReport) problem() string {
	if r.At == nil {
		return "The device has not reported its antivirus, so it is not known whether it is protected"
	}
	return "No antivirus report since " + r.At.UTC().Format("2006-01-02 15:04 UTC") + ", so it is not known whether the device is protected"
}

// settleAvDue keeps the due time in step with the device's policy, whose inventory interval may have changed since the
// report, and starts the count for a device that has not reported yet.
func (m *module) settleAvDue(ctx context.Context, deviceID int64, r *avReport, ep *effectivePolicy, now time.Time) {
	due := now.Add(avReportLimit(ep))
	if r.At != nil {
		due = r.At.Add(avReportLimit(ep))
	}
	if r.Due != nil && (r.At == nil || due.Sub(*r.Due).Abs() < time.Minute) {
		return
	}
	if _, err := m.a.DB.Exec(ctx, `update devices set av_report_due_at = $2 where id = $1`, deviceID, due); err != nil {
		slog.Warn("record when the antivirus report is due", "device", deviceID, "err", err)
		return
	}
	r.Due = &due
}

// avReportExpected reports whether the device has been connected long enough to have sent its antivirus report.
func (m *module) avReportExpected(deviceID int64, now time.Time) bool {
	c := m.hub.get(deviceID)
	return c != nil && now.Sub(c.connected) >= avFirstReport
}
