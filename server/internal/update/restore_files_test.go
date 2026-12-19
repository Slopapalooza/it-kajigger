package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
)

// fakeRows answers a query with fixed rows of strings and ints.
type fakeRows struct {
	rows [][]any
	i    int
}

func (r *fakeRows) Close()                                       {}
func (r *fakeRows) Err() error                                   { return nil }
func (r *fakeRows) CommandTag() pgconn.CommandTag                { return pgconn.CommandTag{} }
func (r *fakeRows) FieldDescriptions() []pgconn.FieldDescription { return nil }
func (r *fakeRows) Values() ([]any, error)                       { return r.rows[r.i-1], nil }
func (r *fakeRows) RawValues() [][]byte                          { return nil }
func (r *fakeRows) Conn() *pgx.Conn                              { return nil }
func (r *fakeRows) TypeMap() *pgtype.Map                         { return nil }
func (r *fakeRows) Next() bool {
	r.i++
	return r.i <= len(r.rows)
}
func (r *fakeRows) Scan(dest ...any) error {
	for i, d := range dest {
		switch p := d.(type) {
		case *string:
			*p = r.rows[r.i-1][i].(string)
		case *int:
			*p = r.rows[r.i-1][i].(int)
		}
	}
	return nil
}

type fakeDB map[string][][]any

func (f fakeDB) Query(_ context.Context, sql string, _ ...any) (pgx.Rows, error) {
	for k, rows := range f {
		if strings.Contains(sql, k) {
			return &fakeRows{rows: rows}, nil
		}
	}
	return nil, errors.New("relation does not exist")
}

func TestMissingFilesAfterARestore(t *testing.T) {
	data := t.TempDir()
	sum := strings.Repeat("ab", 32)
	gone := strings.Repeat("cd", 32)
	for _, p := range []string{filepath.Join(data, "agents", "agent-1.bin"), filepath.Join(data, "library", sum[:2], sum)} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	db := fakeDB{
		"from agent_releases":   {{"agent", "0.1.40", "agent-1.bin"}, {"tray", "0.1.41", "tray-2.s123.bin"}},
		"from library_versions": {{"Installer", 1, sum}, {"Installer", 2, gone}},
	}
	missing, total := missingFiles(context.Background(), db, data)
	if total != 2 || strings.Join(missing, "|") != "tray 0.1.41|Installer version 2" {
		t.Fatalf("missing %v (%d)", missing, total)
	}
	// A database without these tables reports nothing.
	if missing, total := missingFiles(context.Background(), fakeDB{}, data); total != 0 || len(missing) != 0 {
		t.Fatalf("without the tables: %v %d", missing, total)
	}
}
