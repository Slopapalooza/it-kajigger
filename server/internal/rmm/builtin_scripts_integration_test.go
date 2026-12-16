//go:build integration

package rmm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"kajigger/internal/db"
)

// A built-in script that a release fixes is updated on an install whose copy is exactly an earlier release's content;
// the old content goes to the script's history. An edited or archived copy is left alone, and a second start changes
// nothing.
func TestUpdateBuiltinScript(t *testing.T) {
	if !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_features") && !strings.Contains(testApp.Cfg.DatabaseURL, "kajigger_cr_") {
		t.Skip("set KAJIGGER_DATABASE_URL to the kajigger_features database or a kajigger_cr_ review copy")
	}
	ctx := context.Background()
	a := testApp
	if err := db.Migrate(ctx, a.DB); err != nil {
		t.Fatal(err)
	}
	m := &module{a: a, hub: newHub(), policies: &policyCache{m: map[int64]cachedPolicy{}}, ghost: newGhostState()}
	stamp := strings.ReplaceAll(time.Now().Format("150405.000"), ".", "")
	sum := func(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
	t.Cleanup(func() {
		_, _ = a.DB.Exec(context.Background(), `delete from scripts where name like 'Builtin test %' || $1`, stamp)
	})
	add := func(name, content string, builtin, archived bool) int64 {
		t.Helper()
		var id int64
		if err := a.DB.QueryRow(ctx, `insert into scripts(name, content, builtin, archived_at)
			values($1, $2, $3, case when $4 then now() end) returning id`, name, content, builtin, archived).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	state := func(id int64) (content string, versions int) {
		t.Helper()
		if err := a.DB.QueryRow(ctx, `select content, (select count(*) from script_versions where script_id = $1) from scripts where id = $1`,
			id).Scan(&content, &versions); err != nil {
			t.Fatal(err)
		}
		return content, versions
	}
	old, current := "Write-Output 'old'\n# é", "Write-Output 'new'"
	before := []string{sum("Write-Output 'older'"), sum(old)}

	shipped := add("Builtin test shipped "+stamp, old, true, false)
	edited := add("Builtin test edited "+stamp, old+"\n# mine", true, false)
	archived := add("Builtin test archived "+stamp, old, true, true)
	custom := add("Builtin test custom "+stamp, old, false, false)
	for i := 0; i < 2; i++ {
		for _, name := range []string{"shipped", "edited", "archived", "custom"} {
			if err := m.updateBuiltinScript(ctx, "builtin TEST "+name+" "+stamp, current, before); err != nil {
				t.Fatal(err)
			}
		}
	}
	if content, versions := state(shipped); content != current || versions != 1 {
		t.Errorf("shipped copy: %q, %d versions", content, versions)
	}
	var kept string
	_ = a.DB.QueryRow(ctx, `select content from script_versions where script_id = $1`, shipped).Scan(&kept)
	if kept != old {
		t.Errorf("history: %q", kept)
	}
	for what, id := range map[string]int64{"edited": edited, "archived": archived, "not built-in": custom} {
		if content, versions := state(id); content == current || versions != 0 {
			t.Errorf("%s copy changed: %q, %d versions", what, content, versions)
		}
	}
	// No earlier versions listed: nothing to do.
	if err := m.updateBuiltinScript(ctx, "Builtin test edited "+stamp, current, nil); err != nil {
		t.Fatal(err)
	}

	// On this database the SQL Server report script is the current one after the defaults are seeded: either it was
	// added now, or it was an earlier release's unedited copy and was updated.
	if err := m.seedDefaults(ctx); err != nil {
		t.Fatal(err)
	}
	var sql string
	if err := a.DB.QueryRow(ctx, `select content from scripts where name = 'Report backup status: SQL Server' and archived_at is null`).Scan(&sql); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(sql, "agent_datetime") {
		t.Error("the SQL Server report script still calls msdb.dbo.agent_datetime")
	}
}
