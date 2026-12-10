package db

import (
	"io/fs"
	"sort"
	"strings"
)

// LatestMigration is the name of the newest migration built into this server ("0094_server_updates.sql").
func LatestMigration() string {
	names, _ := fs.Glob(migrationFS, "migrations/*.sql")
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return strings.TrimPrefix(names[len(names)-1], "migrations/")
}
