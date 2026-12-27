//go:build integration

package app

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"reflect"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/db"
)

// TestIntegrationRowsJSONCannotHold: a row stored before the server refused impossible times and numbers from a device
// costs its own value and not the answer, and every other value has the type pgx gives it. Needs
// KAJIGGER_DATABASE_URL (a throwaway database) and changes nothing in it.
func TestIntegrationRowsJSONCannotHold(t *testing.T) {
	url := os.Getenv("KAJIGGER_DATABASE_URL")
	if url == "" {
		t.Skip("KAJIGGER_DATABASE_URL is not set")
	}
	ctx := context.Background()
	pool, err := db.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	a := &App{DB: pool}

	rows, err := a.QueryMaps(ctx, `select n, at, numbers from (values
		(1, '10000-01-01 23:58:59+00'::timestamptz, '{"a": 1e400, "b": [2, {"c": -1e400}], "d": "1e400", "e": null}'::jsonb),
		(2, '0044-03-15 12:00:00+00 BC'::timestamptz, '[1]'::jsonb),
		(3, 'infinity'::timestamptz, null::jsonb),
		(4, '-infinity'::timestamptz, 'null'::jsonb),
		(5, '2026-12-26 12:00:00+00'::timestamptz, '{"a": 1.5}'::jsonb)) v(n, at, numbers) order by n`)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 5 {
		t.Fatalf("%d rows", len(rows))
	}
	for i, row := range rows[:4] {
		if row["at"] != nil {
			t.Errorf("row %d: a time JSON cannot hold came as %v", i+1, row["at"])
		}
	}
	if at, ok := rows[4]["at"].(time.Time); !ok || !at.Equal(time.Date(2026, 12, 26, 12, 0, 0, 0, time.UTC)) {
		t.Errorf("an ordinary time came as %v", rows[4]["at"])
	}
	huge, _ := json.Marshal(rows[0]["numbers"])
	var back map[string]any
	if err := json.Unmarshal(huge, &back); err != nil {
		t.Fatalf("a number too large for a float64: %s: %v", huge, err)
	}
	if want := []any{2.0, map[string]any{"c": "-1e+400"}}; back["a"] != "1e+400" || !reflect.DeepEqual(back["b"], want) || back["d"] != "1e400" || back["e"] != nil {
		t.Errorf("a value with a number too large for a float64 came as %s", huge)
	}
	if !reflect.DeepEqual(rows[1]["numbers"], []any{1.0}) || rows[2]["numbers"] != nil || rows[3]["numbers"] != nil ||
		!reflect.DeepEqual(rows[4]["numbers"], map[string]any{"a": 1.5}) {
		t.Errorf("ordinary jsonb values came as %v, %v, %v, %v", rows[1]["numbers"], rows[2]["numbers"], rows[3]["numbers"], rows[4]["numbers"])
	}

	one, err := a.QueryMap(ctx, `select 'infinity'::date as day, 'NaN'::float8 as rate, '-infinity'::float8 as low, date '2026-12-26' as today`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := json.Marshal(one); err != nil || one["day"] != nil || one["rate"] != nil || one["low"] != nil || one["today"] == nil {
		t.Errorf("one row: %v, %v", one, err)
	}
	if _, err := a.QueryMap(ctx, `select 1 as n where false`); err != pgx.ErrNoRows {
		t.Errorf("no row: %v", err)
	}
	if _, err := a.QueryMap(ctx, `select 1 / 0 as n`); err == nil {
		t.Error("an error of the query was lost")
	}

	// Every type a query can return, as pgx reads it.
	const all = `select 1::int2 as a, 2::int4 as b, 3::int8 as c, 4.5::float8 as d, 4.5::float4 as e, 4.50::numeric as f, true as g, 'x'::text as h,
		'x'::varchar as i, 'e@example.com'::citext as j, '\x0102'::bytea as k, '2026-12-26'::date as l, '12:30'::time as m, now() as n,
		now()::timestamp as o, '1 day'::interval as p, array['a', null]::text[] as q, array[1, 2]::int8[] as r, '{"a": [1, "b"]}'::json as s,
		'00000000-0000-4000-8000-000000000001'::uuid as u, '192.0.2.1'::inet as v, '02:00:00:00:00:01'::macaddr as w, null::text as x,
		array[]::text[] as y, row(1, 'a') as z`
	want := func() map[string]any {
		rows, err := pool.Query(ctx, all)
		if err != nil {
			t.Fatal(err)
		}
		m, err := pgx.CollectExactlyOneRow(rows, pgx.RowToMap)
		if err != nil {
			t.Fatal(err)
		}
		return m
	}()
	got, err := a.QueryMap(ctx, all)
	if err != nil {
		t.Fatal(err)
	}
	for k, w := range want {
		if k == "n" || k == "o" { // now() differs between the two queries
			w, got[k] = reflect.TypeOf(w), reflect.TypeOf(got[k])
		}
		if !reflect.DeepEqual(got[k], w) {
			t.Errorf("column %s: %T %v, pgx reads %T %v", k, got[k], got[k], w, w)
		}
	}
	if len(got) != len(want) || math.IsNaN(want["d"].(float64)) {
		t.Errorf("%d columns, pgx reads %d", len(got), len(want))
	}
}
