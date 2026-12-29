package wire

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// What a device's broker sends up, by message. The samples are the contract's own (docs/jit-samples).
var upSamples = [][]string{
	{"up-register.json"},
	{"up-request-managed.json", "up-request-native.json", "up-request-native-details-not-read.json"},
	{"up-attempt-managed.json", "up-attempt-native.json"},
	{"up-attempt-update.json"},
	{"up-grant-state.json"},
	{"up-native-attempt.json"},
	{"up-lease-managed.json", "up-lease-native.json"},
}

// FuzzUp reads each message a device sends up, as the server reads it. A message that reads is written and read
// again, and must come back the same: a field that changed on the way would be stored as something the device
// never said.
func FuzzUp(f *testing.F) {
	for kind, names := range upSamples {
		for _, name := range names {
			raw, err := os.ReadFile(filepath.Join(samples, name))
			if err != nil {
				f.Fatal(err)
			}
			f.Add(uint8(kind), raw)
		}
	}
	f.Fuzz(func(t *testing.T, kind uint8, raw []byte) {
		switch int(kind) % len(upSamples) {
		case 0:
			readsTheSameTwice[Register](t, raw, false)
		case 1:
			readsTheSameTwice[Request](t, raw, false)
		case 2:
			readsTheSameTwice[Attempt](t, raw, false)
		case 3:
			readsTheSameTwice[AttemptUpdate](t, raw, true)
		case 4:
			readsTheSameTwice[GrantState](t, raw, true)
		case 5:
			readsTheSameTwice[NativeAttempt](t, raw, true)
		case 6:
			readsTheSameTwice[Lease](t, raw, true)
		}
	})
}

// complete says the reader refuses a message that leaves out a value it depends on (required.go), so whatever reads
// must read again once written. For the other messages a left-out route or state reads as empty and the handlers
// decide what that means: the written message does not read, and the comparison stops there.
func readsTheSameTwice[T any](t *testing.T, raw []byte, complete bool) {
	var first T
	if json.Unmarshal(raw, &first) != nil {
		return
	}
	written, err := json.Marshal(first)
	if err != nil {
		t.Fatalf("read, but cannot be written: %v", err)
	}
	var second T
	if err := json.Unmarshal(written, &second); err != nil {
		if complete {
			t.Fatalf("read once, but not again: %v\n%s", err, written)
		}
		return
	}
	again, err := json.Marshal(second)
	if err != nil || !bytes.Equal(written, again) {
		t.Fatalf("not the same the second time (%v):\n%s\n%s", err, written, again)
	}
}
