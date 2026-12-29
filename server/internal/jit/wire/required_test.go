package wire

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// without returns a sample with one field taken out; path names it, dots between levels.
func without(t *testing.T, name, path string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(samples, name))
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	keys, at := strings.Split(path, "."), body
	for _, k := range keys[:len(keys)-1] {
		next, ok := at[k].(map[string]any)
		if !ok {
			t.Fatalf("%s has no %s", name, path)
		}
		at = next
	}
	last := keys[len(keys)-1]
	if _, ok := at[last]; !ok {
		t.Fatalf("%s has no %s", name, path)
	}
	delete(at, last)
	out, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// A state the device left out makes the message invalid, as an unknown one does (D31).
func TestLeftOutStatesAreRefused(t *testing.T) {
	for _, c := range []struct {
		sample string
		into   func() any
		paths  []string
	}{
		{"up-attempt-update.json", func() any { return new(AttemptUpdate) }, []string{"state"}},
		{"up-grant-state.json", func() any { return new(GrantState) }, []string{"state"}},
		{"up-native-attempt.json", func() any { return new(NativeAttempt) }, []string{"state", "evidence_class", "observation.kind", "observation"}},
		{"up-lease-managed.json", func() any { return new(Lease) }, []string{"route", "kind", "state", "disposal.state", "disposal"}},
		{"up-lease-native.json", func() any { return new(Lease) }, []string{"exchange.state", "workload.state"}},
	} {
		for _, path := range c.paths {
			if err := json.Unmarshal(without(t, c.sample, path), c.into()); err == nil || !strings.Contains(err.Error(), "is missing") {
				t.Errorf("%s without %s: %v", c.sample, path, err)
			}
		}
	}
}

// What only the display uses may be left out: the message still reads.
func TestLeftOutPreviewReadsAsUnavailable(t *testing.T) {
	var n NativeAttempt
	if err := json.Unmarshal(without(t, "up-native-attempt.json", "preview"), &n); err != nil || n.Preview != TileUnavailable {
		t.Fatalf("preview %q, %v", n.Preview, err)
	}
}
