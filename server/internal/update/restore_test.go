package update

import (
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
