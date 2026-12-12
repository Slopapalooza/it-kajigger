package rmm

// Volumes a technician took out of monitoring on one device (device_volume_exclusions), such as a USB backup disk
// or an archive volume that is meant to be full. Disk space conditions skip them (evalConditions), and taking one
// out resolves the open disk space alerts about it.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

const (
	maxVolumeName      = 260 // a Windows path
	maxExclusionReason = 300
)

// volumeKey is a volume's name as device_volume_exclusions keeps it: the mount point the agent reports, without a
// trailing separator ("C:\" is "C:"; "/" stays "/"). Matching ignores case.
func volumeKey(s string) string {
	s = strings.TrimSpace(s)
	if t := strings.TrimRight(s, `\/`); t != "" {
		s = t
	}
	return s
}

// volumeExcluded reports whether a volume the agent reported is in the device's list of volumes not monitored.
func volumeExcluded(excluded []string, name string) bool {
	name = volumeKey(name)
	for _, x := range excluded {
		if strings.EqualFold(x, name) {
			return true
		}
	}
	return false
}

// volumeExclusions lists a device's volumes that are not monitored, for the device page and the API.
func (m *module) volumeExclusions(ctx context.Context, deviceID int64) ([]map[string]any, error) {
	return m.a.QueryMaps(ctx, `select x.volume, x.label, x.reason, x.excluded_at,
			(select u.name from users u where u.id = x.excluded_by) as excluded_by_name
		from device_volume_exclusions x where x.device_id = $1 order by lower(x.volume)`, deviceID)
}

// GET /rmm/devices/{id}/volume-exclusions
func (m *module) listVolumeExclusions(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	if _, err := m.deviceBrief(r.Context(), id); err != nil {
		return err
	}
	items, err := m.volumeExclusions(r.Context(), id)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}

// POST /rmm/devices/{id}/volume-exclusions {volume, reason}: stop monitoring a volume. Again for a volume that is
// out already, it changes the reason.
func (m *module) excludeVolume(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Volume string `json:"volume"`
		Reason string `json:"reason"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	vol, reason := volumeKey(in.Volume), strings.TrimSpace(in.Reason)
	if err := checkVolumeName(vol); err != nil {
		return err
	}
	switch {
	case reason == "":
		return httpx.BadRequest("say why this volume is not monitored")
	case utf8.RuneCountInString(reason) > maxExclusionReason:
		return httpx.BadRequest(fmt.Sprintf("the reason can be at most %d characters", maxExclusionReason))
	}
	ctx := r.Context()
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	u := auth.From(ctx)
	// A volume in the device's last heartbeat is kept under the name the agent gives it, with its label, so it can
	// still be named once it is no longer reported (a backup disk that is unplugged).
	var reported, label *string
	err = m.a.DB.QueryRow(ctx, `select v ->> 'name', v ->> 'label' from devices d, jsonb_array_elements(case when jsonb_typeof(d.metrics -> 'volumes') = 'array'
			then d.metrics -> 'volumes' else '[]'::jsonb end) v
		where d.id = $1 and lower(rtrim(v ->> 'name', '\/')) = lower($2) limit 1`, id, vol).Scan(&reported, &label)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if k := volumeKey(deref(reported)); k != "" {
		vol = k
	}
	var userID *int64
	if u != nil && u.ID != 0 {
		userID = &u.ID
	}
	var added bool
	if err := m.a.DB.QueryRow(ctx, `insert into device_volume_exclusions(device_id, volume, label, reason, excluded_by)
			values($1, $2, nullif($3, ''), $4, $5)
		on conflict (device_id, lower(volume)) do update set reason = excluded.reason, excluded_by = excluded.excluded_by, excluded_at = now(),
			volume = case when $6 then excluded.volume else device_volume_exclusions.volume end,
			label = coalesce(excluded.label, device_volume_exclusions.label)
		returning volume, (xmax = 0)`, id, vol, deref(label), reason, userID, reported != nil).Scan(&vol, &added); err != nil {
		return err
	}
	resolved := m.resolveVolumeAlerts(ctx, id, vol, fmt.Sprintf("Volume %s is no longer monitored: %s", vol, reason))
	msg := fmt.Sprintf("Stopped monitoring volume %s: %s", vol, reason)
	if !added {
		msg = fmt.Sprintf("Changed the reason volume %s is not monitored: %s", vol, reason)
	}
	m.a.Audit(r, "stop_monitoring", "device", id, dev.ClientID, dev.Name+": "+msg)
	act := app.Activity{DeviceID: id, Kind: "device.volume_monitoring", Message: msg, Data: map[string]any{"volume": vol, "monitored": false}}
	if u != nil {
		act.UserID = u.ID
	}
	m.a.LogActivity(ctx, act)
	if resolved > 0 {
		m.recomputeHealth(ctx, id)
	}
	httpx.OK(w, map[string]any{"ok": true, "volume": vol, "resolved_alerts": resolved})
	return nil
}

// DELETE /rmm/devices/{id}/volume-exclusions?volume=E: monitors a volume again, from the device's next heartbeat.
func (m *module) includeVolume(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	vol := volumeKey(r.URL.Query().Get("volume"))
	if err := checkVolumeName(vol); err != nil {
		return err
	}
	ctx := r.Context()
	dev, err := m.deviceBrief(ctx, id)
	if err != nil {
		return err
	}
	var stored string
	err = m.a.DB.QueryRow(ctx, `delete from device_volume_exclusions where device_id = $1 and lower(volume) = lower($2) returning volume`, id, vol).Scan(&stored)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("volume " + vol + " among the volumes not monitored on this device")
	}
	if err != nil {
		return err
	}
	msg := "Resumed monitoring volume " + stored
	m.a.Audit(r, "resume_monitoring", "device", id, dev.ClientID, dev.Name+": "+msg)
	act := app.Activity{DeviceID: id, Kind: "device.volume_monitoring", Message: msg, Data: map[string]any{"volume": stored, "monitored": true}}
	if u := auth.From(ctx); u != nil {
		act.UserID = u.ID
	}
	m.a.LogActivity(ctx, act)
	httpx.OK(w, map[string]any{"ok": true, "volume": stored})
	return nil
}

func checkVolumeName(vol string) error {
	if vol == "" {
		return httpx.BadRequest("volume is required, as the device reports it (for example E:)")
	}
	if utf8.RuneCountInString(vol) > maxVolumeName || !utf8.ValidString(vol) || strings.IndexFunc(vol, unicode.IsControl) >= 0 {
		return httpx.BadRequest("volume must be a mount point such as E: or D:\\Mounts\\Archive")
	}
	return nil
}

// resolveVolumeAlerts resolves the open disk space alerts about one volume of a device and returns how many it
// resolved. A disk space alert names its volume in data.volume; one raised before alerts did names it only in its
// message, "Volume E: has ...".
func (m *module) resolveVolumeAlerts(ctx context.Context, deviceID int64, volume, note string) int {
	rows, err := m.a.DB.Query(ctx, `update alerts set status = 'resolved', resolved_at = now()
		where device_id = $1 and kind = 'disk_free' and status <> 'resolved'
			and (lower(data ->> 'volume') = lower($2)
				or (data ->> 'volume' is null and starts_with(lower(message), lower('Volume ' || $2 || ' has '))))
		returning id, ticket_id, title`, deviceID, volume)
	if err != nil {
		return 0
	}
	type reset struct {
		id       int64
		ticketID *int64
		title    string
	}
	var done []reset
	for rows.Next() {
		var x reset
		if rows.Scan(&x.id, &x.ticketID, &x.title) == nil {
			done = append(done, x)
		}
	}
	rows.Close()
	for _, x := range done {
		m.alertWasReset(ctx, deviceID, x.id, x.ticketID, x.title, note)
	}
	return len(done)
}
