package jit

import (
	"encoding/json"
	"testing"
)

// TestJSONBSafe: the event guard finds exactly the escapes jsonb refuses (B-22).
func TestJSONBSafe(t *testing.T) {
	for s, want := range map[string]bool{
		`{"a":"plain","b":"\n\t\"","c":"é"}`: true,
		`{"a":"\ud83d\ude00"}`:               true,
		`{"a":"\\u0000"}`:                    true,
		`{"a":"\u0000"}`:                     false,
		`{"a":"x\ud800"}`:                    false,
		`{"a":"\ud800\u0041"}`:               false,
		`{"a":"\udc00"}`:                     false,
		`{"a":"\u00`:                         false,
	} {
		if got := jsonbSafe([]byte(s)); got != want {
			t.Errorf("jsonbSafe(%s) = %v, want %v", s, got, want)
		}
	}
}

// TestDeviceJSON: device data is decoded, its strings and keys clipped, and what it encodes to is jsonb-safe.
func TestDeviceJSON(t *testing.T) {
	v := deviceJSON(json.RawMessage(`{"k\u0000":"a\u0000b\ud800","n":12345678901234567890,"l":["xxxxxxxx"]}`), 5)
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	if !jsonbSafe(b) || string(b) != `{"k":"ab�","l":["xxxxx"],"n":12345678901234567890}` {
		t.Fatalf("got %s", b)
	}
	if deviceJSON(json.RawMessage(`{`), 10) != nil {
		t.Fatal("broken JSON was kept")
	}
	if b, _ := json.Marshal(scrubJSON(map[string]any{"x": "a\x00b", "r": json.RawMessage(`"\udc01"`)})); !jsonbSafe(b) {
		t.Fatalf("scrubJSON left %s", b)
	}
}
