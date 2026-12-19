package crud

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

func TestOrderByWhitelist(t *testing.T) {
	h := &handler{res: &Resource{Table: "things", Sort: "t.name", Fields: []Field{{Name: "name"}, {Name: "rank", Kind: Int}}}}
	cases := map[string]string{
		"":                       "t.name",
		"rank":                   "t.rank asc nulls last, t.id",
		"-name":                  "t.name desc nulls last, t.id",
		"updated_at":             "t.updated_at asc nulls last, t.id",
		"name; drop table users": "t.name",
		"-secret_enc":            "t.name",
	}
	for in, want := range cases {
		if got := h.orderBy(in); got != want {
			t.Errorf("orderBy(%q) = %q, want %q", in, got, want)
		}
	}
	h.res.NoUpdatedAt = true
	if got := h.orderBy("updated_at"); got != "t.name" {
		t.Errorf("updated_at on a table without it = %q", got)
	}
}

func TestCoerce(t *testing.T) {
	ok := []struct {
		f    Field
		in   any
		want any
	}{
		{Field{Name: "a"}, "  ", nil},
		{Field{Name: "a"}, "x", "x"},
		{Field{Name: "n", Kind: Int}, float64(7), int64(7)},
		{Field{Name: "n", Kind: Int}, " 12 ", int64(12)},
		{Field{Name: "n", Kind: Int}, "", nil},
		{Field{Name: "m", Kind: Numeric}, 1.5, "1.5"},
		{Field{Name: "b", Kind: Bool}, true, true},
	}
	for _, c := range ok {
		got, err := coerce(c.f, c.in)
		if err != nil || got != c.want {
			t.Errorf("coerce(%s, %#v) = %#v, %v; want %#v", c.f.Name, c.in, got, err, c.want)
		}
	}
	bad := []struct {
		f  Field
		in any
	}{
		{Field{Name: "n", Kind: Int}, 1.5},
		{Field{Name: "n", Kind: Int}, "seven"},
		{Field{Name: "b", Kind: Bool}, "yes"},
		{Field{Name: "d", Kind: Date}, true},
		{Field{Name: "l", Kind: TextArray}, []any{"a", 1.0}},
	}
	for _, c := range bad {
		if _, err := coerce(c.f, c.in); err == nil {
			t.Errorf("coerce(%s, %#v) should fail", c.f.Name, c.in)
		}
	}
	got, err := coerce(Field{Name: "l", Kind: TextArray}, []any{" a ", "", "b"})
	if l, _ := got.([]string); err != nil || len(l) != 2 || l[0] != "a" || l[1] != "b" {
		t.Errorf("text array = %#v, %v", got, err)
	}
}

// A record whose delete cascades far is deleted for good only by an administrator; anyone else gets 403 before
// anything is read or changed.
func TestAdminPermanentDelete(t *testing.T) {
	h := &handler{res: &Resource{Table: "clients", Label: "client", SoftDelete: true, AdminPermanentDelete: true}}
	tech := &auth.User{ID: 2, Role: "technician", Perms: map[string]bool{"clients.edit": true}, AllClients: true}
	req := httptest.NewRequest(http.MethodDelete, "/clients/5?permanent=1", nil)
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", "5")
	req = req.WithContext(context.WithValue(auth.WithUser(req.Context(), tech), chi.RouteCtxKey, rc))
	err := h.delete(httptest.NewRecorder(), req)
	var he *httpx.Error
	if !errors.As(err, &he) || he.Status != http.StatusForbidden {
		t.Fatalf("permanent delete by a technician: %v", err)
	}
}
