package app

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

// rowToMap is pgx.RowToMap for rows that go out as JSON. PostgreSQL holds values that JSON or a float64 cannot: a time
// after the year 9999, 'infinity', NaN, and a jsonb number like 1e400. A device could once report such a value, and one
// row with it made every list that shows the row fail. Here it costs only itself: it reads as nil, and a number in a
// jsonb value as a short text.
func rowToMap(row pgx.CollectableRow) (map[string]any, error) {
	var m jsonRow
	err := row.Scan(&m)
	return m, err
}

type jsonRow map[string]any

// ScanRow does what pgx's own Values does, which gives up on the whole result at the first jsonb value it cannot decode.
func (m *jsonRow) ScanRow(rows pgx.Rows) error {
	types, fields := rows.Conn().TypeMap(), rows.FieldDescriptions()
	*m = make(jsonRow, len(fields))
	for i, raw := range rows.RawValues() {
		f := &fields[i]
		var v any
		var err error
		switch t, known := types.TypeForOID(f.DataTypeOID); {
		case raw == nil:
		case known:
			v, err = t.Codec.DecodeValue(types, f.DataTypeOID, f.Format, raw)
			if err != nil && (f.DataTypeOID == pgtype.JSONBOID || f.DataTypeOID == pgtype.JSONOID) {
				v, err = decodeHugeNumbers(raw)
			}
			if err != nil {
				return fmt.Errorf("column %s: %w", f.Name, err)
			}
			v = jsonValue(v)
		case f.Format == pgx.TextFormatCode:
			v = string(raw)
		default:
			v = bytes.Clone(raw)
		}
		(*m)[f.Name] = v
	}
	return nil
}

// jsonValue is a column's value, or nil when JSON cannot hold it.
func jsonValue(v any) any {
	switch x := v.(type) {
	case time.Time:
		if y := x.Year(); y < 0 || y > 9999 {
			return nil
		}
	case pgtype.InfinityModifier:
		return nil
	case float64:
		if math.IsNaN(x) || math.IsInf(x, 0) {
			return nil
		}
	case float32:
		if f := float64(x); math.IsNaN(f) || math.IsInf(f, 0) {
			return nil
		}
	}
	return v
}

// decodeHugeNumbers decodes JSON that has a number too large for a float64. That number becomes a short text; every other
// value has the type it always has.
func decodeHugeNumbers(raw []byte) (v any, err error) {
	err = json.Unmarshal(shortNumbers(raw), &v)
	return v, err
}
