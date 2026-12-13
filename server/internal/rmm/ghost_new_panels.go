package rmm

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"
)

// ghostPanelsAddedKey records the panels that existing policies have been given (addNewGhostPanels).
const ghostPanelsAddedKey = "ghost_panels_added"

// ghostPanelsBefore are the panels every install had before new panels started to come on by themselves (0.1.6).
var ghostPanelsBefore = []string{"events", "services", "printers", "processes"}

// addNewGhostPanels turns a panel that a release adds on in the policies that already exist. A policy that lists its
// panels gets the new one in each list it has: "read", and "write" when the panel can change things by default.
// A policy without lists already has every panel. Each panel is added once, so a policy that turns it off afterwards
// keeps it off. On a fresh install the built-in policies list every panel, so only the record is written.
// The caller holds the seed lock.
func (m *module) addNewGhostPanels(ctx context.Context, fresh bool) error {
	var done []string
	found, err := m.a.GetSetting(ctx, ghostPanelsAddedKey, &done)
	if err != nil {
		return err
	}
	if !found {
		done = ghostPanelsBefore
	}
	var add []string
	for _, p := range ghostPanels {
		if !slices.Contains(done, p) {
			add = append(add, p)
		}
	}
	if len(add) == 0 {
		return nil
	}
	var changed []string
	err = pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if !fresh {
			if changed, err = addGhostPanelsToPolicies(ctx, tx, add); err != nil {
				return err
			}
		}
		raw, _ := json.Marshal(slices.Concat(done, add))
		_, err := tx.Exec(ctx, `insert into settings(key, value, updated_at) values($1, $2::text::jsonb, now())
			on conflict (key) do update set value = excluded.value, updated_at = now()`, ghostPanelsAddedKey, string(raw))
		return err
	})
	if err != nil {
		return err
	}
	if len(changed) > 0 {
		labels := make([]string, len(add))
		for i, p := range add {
			labels[i] = strings.ToUpper(p[:1]) + p[1:]
		}
		where := fmt.Sprintf("%d policies", len(changed))
		if len(changed) == 1 {
			where = "1 policy"
		}
		m.a.AuditAs(ctx, 0, "", "update", "policy", "", fmt.Sprintf("New Ghost Shell panels turned on (%s) in %s: %s",
			strings.Join(labels, ", "), where, strings.Join(changed, ", ")))
	}
	return nil
}

// addGhostPanelsToPolicies adds the panels to the lists of every policy that has them, and returns the names of the
// policies it changed.
func addGhostPanelsToPolicies(ctx context.Context, tx pgx.Tx, add []string) ([]string, error) {
	type row struct {
		id    int64
		name  string
		ghost map[string]any
	}
	rows, err := tx.Query(ctx, `select id, name, config -> 'ghost' from policies
		where jsonb_typeof(config -> 'ghost') = 'object' order by name for update`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
		var x row
		return x, r.Scan(&x.id, &x.name, &x.ghost)
	})
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, x := range list {
		if !addGhostPanels(x.ghost, add) {
			continue
		}
		raw, _ := json.Marshal(x.ghost)
		if _, err := tx.Exec(ctx, `update policies set config = jsonb_set(config, '{ghost}', $2::text::jsonb),
			version = version + 1, updated_at = now() where id = $1`, x.id, string(raw)); err != nil {
			return nil, err
		}
		changed = append(changed, x.name)
	}
	return changed, nil
}

// addGhostPanels adds the panels to a policy's "ghost" section in place and says whether it changed anything.
func addGhostPanels(ghost map[string]any, add []string) bool {
	changed := false
	for _, key := range []string{"read", "write"} {
		list, ok := ghost[key].([]any)
		if !ok {
			continue // not set here: the policy above it or the default decides
		}
		for _, p := range add {
			if key == "write" && !slices.Contains(ghostDefaultWrite, p) {
				continue
			}
			if !slices.Contains(list, any(p)) {
				list = append(list, p)
				changed = true
			}
		}
		ghost[key] = list
	}
	return changed
}
