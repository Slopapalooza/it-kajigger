//go:build integration

// What reaches an alert channel, against a real database:
//
//	KAJIGGER_DATABASE_URL=postgres://.../kajigger_cr_notify go test -tags integration ./internal/rmm -run NotifySeverity -v
package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// testHook is a webhook channel whose posts the test reads.
type testHook struct{ got chan map[string]any }

// webhookChannel adds an enabled webhook channel to the database that posts to the test, until the test ends.
func webhookChannel(t *testing.T, m *module, minSeverity string) *testHook {
	t.Helper()
	allowLoopbackChannels(t)
	h := &testHook{got: make(chan map[string]any, 16)}
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		h.got <- body
	}))
	t.Cleanup(srv.Close)
	enc, err := m.a.Vault.Seal(srv.URL)
	mustDo(t, err)
	var id int64
	mustDo(t, m.a.DB.QueryRow(context.Background(), `insert into notification_channels(name, type, config_enc, min_severity)
		values('test hook', 'webhook', $1, $2) returning id`, enc, minSeverity).Scan(&id))
	t.Cleanup(func() {
		_, _ = m.a.DB.Exec(context.Background(), `delete from notification_channels where id = $1`, id)
	})
	return h
}

// next is the next message posted.
func (h *testHook) next(t *testing.T) map[string]any {
	t.Helper()
	select {
	case n := <-h.got:
		return n
	case <-time.After(20 * time.Second):
		t.Fatal("nothing reached the channel")
		return nil
	}
}

// A severity the channels do not know counts as moderate, as raiseAlert has it, instead of reaching nobody.
func TestNotifySeverity(t *testing.T) {
	_, m, _ := reviewDB(t)
	moderate, major := webhookChannel(t, m, "moderate"), webhookChannel(t, m, "major")
	m.notify(notification{Severity: "warning", Title: "unknown"})
	if n := moderate.next(t); n["title"] != "unknown" || n["severity"] != "moderate" {
		t.Errorf("an unknown severity: %v", n)
	}
	m.notify(notification{Severity: "minor", Title: "minor"})
	m.notify(notification{Severity: "major", Title: "major"})
	// notify returns once every channel was tried, so what a channel skipped is not on its way.
	if n := moderate.next(t); n["title"] != "major" {
		t.Errorf("the moderate channel after a minor and a major one: %v", n)
	}
	if n := major.next(t); n["title"] != "major" || len(major.got) != 0 {
		t.Errorf("the major channel: %v, %d more", n, len(major.got))
	}
}
