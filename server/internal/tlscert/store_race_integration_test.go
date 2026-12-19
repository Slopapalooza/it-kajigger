//go:build integration

// An order that finishes after an administrator chose another certificate keeps it but does not activate it (review
// D1-17). Needs a migrated throwaway database (see acme_integration_test.go); it removes what it creates.
package tlscert

import (
	"context"
	"testing"
)

func TestOrderDoesNotReplaceAnAdministratorsChoice(t *testing.T) {
	a := testApp(t)
	s := New(a)
	ctx := context.Background()
	save := func(expect *int64) (int64, bool) {
		t.Helper()
		leaf, inter, _, key := testChain(t, "rmm.example.com")
		keyPEM, _ := keyToPEM(key)
		ac, err := parsePair([]byte(pemOf(leaf, inter)), []byte(keyPEM))
		if err != nil {
			t.Fatal(err)
		}
		id, activated, err := s.store(ctx, "acme", pemOf(leaf, inter), keyPEM, ac, "", nil, true, expect)
		if err != nil {
			t.Fatal(err)
		}
		return id, activated
	}
	active := func() int64 {
		id, err := s.activeID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return id
	}

	// The order starts with nothing active and finishes with nothing changed: it activates.
	none := active()
	first, ok := save(&none)
	if !ok || active() != first {
		t.Fatalf("first order: activated %v, active %d, want %d", ok, active(), first)
	}
	// An upload (no expectation) replaces it, as an administrator chose.
	upload, ok := save(nil)
	if !ok || active() != upload {
		t.Fatalf("upload: activated %v, active %d", ok, active())
	}
	// An order that started while the first certificate was active finishes after the upload: kept, not activated.
	late, ok := save(&first)
	if ok || active() != upload {
		t.Fatalf("late order: activated %v, active %d, want %d", ok, active(), upload)
	}
	var stored bool
	if err := a.DB.QueryRow(ctx, `select exists(select 1 from tls_certificates where id = $1 and not active)`, late).Scan(&stored); err != nil || !stored {
		t.Fatalf("the late certificate was not kept: %v", err)
	}
	if cur := s.active.Load(); cur == nil || cur.ID != upload {
		t.Fatalf("served certificate is not the upload")
	}
}
