package main

import (
	"strings"
	"testing"
	"time"

	"kajigger/internal/release"
)

func TestClosedTextSaysHowTheServerWasSetUp(t *testing.T) {
	at := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	for want, rec := range map[string]*release.SetupDone{
		"The backup b1 was restored on it on 2026-12-22 10:00 UTC, from the address 192.0.2.10.":    {How: release.SetupRestore, At: at, Backup: "b1", From: "192.0.2.10"},
		"Its first administrator was created on 2026-12-22 10:00 UTC, from the address 192.0.2.10.": {How: release.SetupAccount, At: at, From: "192.0.2.10"},
		"It had accounts on 2026-12-22 10:00 UTC.":                                                  {How: release.SetupAccount, At: at},
		"was set up before": {}, // a record that cannot be read
	} {
		text := closedText(rec)
		if !strings.Contains(text, want) || !strings.Contains(text, "setup-code --reopen") {
			t.Errorf("want %q in:\n%s", want, text)
		}
	}
	if text := closedText(nil); strings.Contains(text, "0001") || !strings.Contains(text, "--reopen") {
		t.Errorf("without a record:\n%s", text)
	}
}
