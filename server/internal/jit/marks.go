package jit

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5/pgconn"
)

// Execer runs a statement: the database pool, or a transaction the caller holds.
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// MarkDevices flags the admin access policy of the given devices for rebuilding, and bumps the generation of their
// configuration (markPolicySQL), so a bundle pass in flight does not count its bundle as current. Call it from a
// change that alters which rules and guardrails apply to a device outside this package (a folder move, review
// W1T3d3-L3), in the change's own transaction where there is one, then SyncMarked once that commits.
func MarkDevices(ctx context.Context, q Execer, deviceIDs []int64) error {
	if len(deviceIDs) == 0 {
		return nil
	}
	if _, err := q.Exec(ctx, `update jit_brokers set `+markPolicySQL+` where device_id = any($1)`, deviceIDs); err != nil {
		return fmt.Errorf("mark the admin access policies for rebuilding: %w", err)
	}
	return nil
}

// MarkFolderDevices is MarkDevices for every device in a folder and the folders under it (a folder moved to another
// parent, or deleted with its devices moved up).
func MarkFolderDevices(ctx context.Context, q Execer, folderID int64) error {
	if _, err := q.Exec(ctx, `with recursive down as (select id from device_folders where id = $1
			union all select c.id from device_folders c join down on c.parent_id = down.id)
		update jit_brokers b set `+markPolicySQL+` from devices d where d.id = b.device_id and d.folder_id in (select id from down)`,
		folderID); err != nil {
		return fmt.Errorf("mark the admin access policies for rebuilding: %w", err)
	}
	return nil
}

// SyncMarked rebuilds, in the background, the marked bundles of connected devices: call it after the transaction
// that marked them commits. Devices that are not connected get theirs when they next report. Nothing runs before
// the module is mounted.
func SyncMarked() {
	if m := instance; m != nil {
		go m.syncDirty()
	}
}
