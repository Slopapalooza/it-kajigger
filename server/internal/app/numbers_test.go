package app

import (
	"math"
	"reflect"
	"strconv"
	"strings"
	"testing"
)

func TestStorableNumbers(t *testing.T) {
	for in, want := range map[string]string{
		`{"a":1e131071,"b":2}`:                 `{"a":null,"b":2}`,
		`[-1e400,1E+31,1e30,3]`:                `[null,null,null,3]`,
		`[1e-16383,-2.5e-31,0e-16383,3]`:       `[0,0,0,3]`,
		`[1` + strings.Repeat("0", 30) + `]`:   `[null]`,
		`[0.` + strings.Repeat("0", 40) + `1]`: `[0]`,
		`1e131071`:                             `null`,
		// Numbers a device can have, and texts, stay as they are to the character.
		`[1e29, -1.5E+3,1e-29,18446744073709551615,0.1,-0,0.10000000000000000555111512312578]`: `[1e29, -1.5E+3,1e-29,18446744073709551615,0.1,-0,0.10000000000000000555111512312578]`,
		`{"1e400":"1e400","a\"1e400":"\\","b":"\\\"1e400"}`:                                    `{"1e400":"1e400","a\"1e400":"\\","b":"\\\"1e400"}`,
		`{"é":true,"b":[null,false],"c":{}}`:                                                   `{"é":true,"b":[null,false],"c":{}}`,
	} {
		if got := string(StorableNumbers([]byte(in))); got != want {
			t.Errorf("%.80s: %.80s", in, got)
		}
	}
	// What is not JSON is refused later, by whoever decodes it.
	for _, in := range []string{``, `"`, `"\`, `-`, `[1e`, `{"a":1e5`} {
		StorableNumbers([]byte(in))
		shortNumbers([]byte(in))
	}
}

func TestDecodeHugeNumbers(t *testing.T) {
	zeros := strings.Repeat("0", 131071)
	got, err := decodeHugeNumbers([]byte(`{"a":[1` + zeros + `,-25` + zeros + `.5,7],"b":"1` + zeros + `","c":1e400,"d":0.` + zeros + `1,"e":null}`))
	want := map[string]any{"a": []any{"1e+131071", "-2e+131072", 7.0}, "b": "1" + zeros, "c": "1e400", "d": 0.0, "e": nil}
	if err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("came as %.200v, %v", got, err)
	}
	// The largest float64 has 309 digits.
	largest := strconv.FormatFloat(math.MaxFloat64, 'f', 0, 64)
	got, err = decodeHugeNumbers([]byte(`[` + largest + `,-` + largest + `,` + largest + `0]`))
	if want := []any{math.MaxFloat64, -math.MaxFloat64, "1e+309"}; err != nil || !reflect.DeepEqual(got, want) {
		t.Errorf("around the largest float64: %.300v, %v", got, err)
	}
	if _, err := decodeHugeNumbers([]byte(`{"a":`)); err == nil {
		t.Error("half a value was decoded")
	}
}
