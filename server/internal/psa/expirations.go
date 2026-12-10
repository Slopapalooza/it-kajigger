package psa

import (
	"net/http"

	"kajigger/internal/httpx"
)

// expirations lists domains, certificates, and software licenses that have expired or will within ?days=
// (default 45), soonest first. Archived records and records of archived clients are left out.
func (m *module) expirations(w http.ResponseWriter, r *http.Request) error {
	f := &filter{}
	f.add("e.days_left <= ?", httpx.QInt(r, "days", 45, 0, 3650))
	if cid, ok, err := qID(r, "client_id"); err != nil {
		return err
	} else if ok {
		f.add("e.client_id = ?", cid)
	}
	f.access(r, "e.client_id", false)
	// expires_at is formatted in UTC so that date-only values (domains, software) read as midnight UTC, the same
	// way the generated handlers return date columns, whatever the database session time zone is.
	items, err := m.a.QueryMaps(r.Context(), `select e.kind, e.id, e.name, e.client_id, c.name as client_name,
			to_char(e.expires_at at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS"Z"') as expires_at,
			e.days_left, e.days_left < 0 as expired
		from (
			select 'domain' as kind, id, name, client_id, expires_at::timestamp at time zone 'UTC' as expires_at,
				expires_at - current_date as days_left
			from domains where archived_at is null and expires_at is not null
			union all
			select 'certificate', id, name, client_id, expires_at,
				floor(extract(epoch from expires_at - now()) / 86400)::int
			from certificates where archived_at is null and expires_at is not null
			union all
			select 'software', id, name, client_id, expires_at::timestamp at time zone 'UTC',
				expires_at - current_date
			from software where archived_at is null and expires_at is not null
		) e join clients c on c.id = e.client_id and c.archived_at is null
		where `+f.sql()+` order by e.expires_at, e.kind, e.id`, f.args...)
	if err != nil {
		return err
	}
	httpx.OK(w, httpx.List{Items: items, Total: int64(len(items))})
	return nil
}
