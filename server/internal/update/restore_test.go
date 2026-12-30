package update

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"kajigger/internal/app"
	"kajigger/internal/config"
	"kajigger/internal/release"
)

func TestConfirmNameIsTheHostName(t *testing.T) {
	for url, want := range map[string]string{
		"https://itkj.example.com":      "itkj.example.com",
		"http://localhost:8080":         "localhost",
		"https://10.0.0.5:8443/kajiger": "10.0.0.5",
		"":                              "restore",
	} {
		m := &module{a: &app.App{Cfg: &config.Config{PublicURL: url}}}
		if got := m.confirmName(); got != want {
			t.Errorf("%q: %q, want %q", url, got, want)
		}
	}
}

func TestRestoreSummaries(t *testing.T) {
	cases := []struct {
		kind, state, want string
	}{
		{release.RunRestore, release.StateSucceeded, "Restored the server backup B; changes made after it are gone"},
		{release.RunRollback, release.StateSucceeded, "Rolled IT-Kajigger back from 0.1.20 to 0.1.19 with the backup B"},
		{release.RunRestore, release.StateRolledBack, "failed, and the server was put back as it was: why"},
		{release.RunRestore, release.StateRollbackFailed, "restore by hand from /srv/fresh"},
		{release.RunRestore, release.StateCanceled, "was canceled"},
		{release.RunRestore, release.StateFailed, "failed before anything was changed: why"},
	}
	for _, c := range cases {
		got := restoreSummary(c.kind, c.state, "B", "0.1.20", "0.1.19", "why", "/srv/fresh")
		if !strings.Contains(got, c.want) {
			t.Errorf("%s %s: %q, want it to contain %q", c.kind, c.state, got, c.want)
		}
	}
	if runNoun(release.RunUpdate) != "update" || runNoun(release.RunRollback) != "roll back" {
		t.Error("run nouns")
	}
}

// notLost are the tables with a created_at that a restore preview does not count: parts and versions of something it
// counts, what the server or a device writes by itself, and settings an administrator makes once.
var notLost = strings.Fields(`
	configuration_parts document_versions library_versions script_versions software_assignments ticket_materials
	backup_monitor_jobs client_exports compliance_exceptions jit_rule_revisions jit_exceptions jit_grants jit_catalog_items
	accounting_payouts agent_releases agent_rollouts agent_update_attempts deploy_id_aliases email_inbound email_outbox
	enrollment_claims jobs jit_attempts jit_blocked_digests jit_capability_history jit_decisions jit_events jit_halts jit_keys
	jit_leases jit_qr_challenges jit_requests jit_technician_suspensions library_uploads portal_sessions portal_tokens
	remote_guest_links remote_sessions remote_support_requests sessions software_icons update_repairs
	acme_accounts tls_certificates tls_orders signing_certificates signing_list_keys signing_lists ghost_operations
	ghost_workspaces
	business_calendars canned_replies choco_catalog custom_fields device_folders enrollment_tokens folder_template folders
	jit_blocklist_entries jit_blocklist_profiles mailboxes notification_channels purchase_payment_methods roles sla_policies
	tax_rates work_types`)

// Every table with a created_at is either counted before a restore or left out on purpose: whoever adds a table decides.
func TestRestorePreviewKnowsEveryTable(t *testing.T) {
	files, err := filepath.Glob("../db/migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("migrations: %v %v", files, err)
	}
	slices.Sort(files)
	create := regexp.MustCompile(`(?s)\ncreate table (?:if not exists )?(\w+) \((.*?)\n\)`)
	drop := regexp.MustCompile(`\ndrop table (?:if exists )?(\w+)`)
	columns := map[string]string{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		sql := "\n" + strings.ReplaceAll(string(raw), "\r\n", "\n")
		for _, m := range create.FindAllStringSubmatch(sql, -1) {
			columns[m[1]] = m[2]
		}
		for _, m := range drop.FindAllStringSubmatch(sql, -1) {
			delete(columns, m[1])
		}
	}
	has := func(table, column string) bool {
		return regexp.MustCompile(`(?m)^\s*` + column + `\s+timestamptz`).MatchString(columns[table])
	}
	counted, labels := map[string]bool{}, map[string]bool{}
	for _, l := range lostSince {
		if !has(l.table, l.column) {
			t.Errorf("%s has no %s", l.table, l.column)
		}
		if counted[l.table] || labels[l.label] || slices.Contains(notLost, l.table) {
			t.Errorf("%s (%s) is listed twice", l.table, l.label)
		}
		counted[l.table], labels[l.label] = true, true
	}
	for table := range columns {
		if has(table, "created_at") && !counted[table] && !slices.Contains(notLost, table) {
			t.Errorf("%s: count it in lostSince (restore.go), or add it to notLost", table)
		}
	}
	for _, table := range notLost {
		if !has(table, "created_at") && !has(table, "started_at") {
			t.Errorf("notLost: there is no table %s with a time", table)
		}
	}
}
