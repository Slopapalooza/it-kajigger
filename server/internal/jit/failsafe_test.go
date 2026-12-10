package jit

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"kajigger/internal/jit/wire"
)

// N5: the fail-safe bundle is the last bundle without automatic rules, addressed to the current key, and building it
// again from itself gives the same digest.
func TestFailSafePolicy(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cid := int64(7)
	p := wire.Policy{V: 2, DeviceID: 3, ClientID: &cid, Aud: "old-key", Halt: true,
		Settings:       wire.Settings{AppMaxS: 900, WarnBeforeS: []int{}},
		Offline:        wire.OfflineSettings{MaxPolicyAgeS: 86400, MaxLeaseS: 900},
		RouteOverrides: []wire.RouteOverride{}, Catalog: []wire.CatalogItem{},
		HardDenies: []wire.HardDeny{{ID: "bl-1", Revision: 1, Category: "tool",
			Match: fullMatch([]string{strings.Repeat("a", 64)}, nil, nil, nil, nil, nil)}},
		AutoRules: []wire.AutoRule{
			{ID: "r-1", Revision: 2, Kind: "app", Routes: []wire.Route{wire.RouteManagedLaunch}, MaxS: 600, ChildPolicy: "none",
				Match: fullMatch([]string{strings.Repeat("b", 64)}, nil, nil, new(string), nil, nil)},
			{ID: "r-2", Revision: 1, Kind: "app", Routes: []wire.Route{wire.RouteManagedLaunch}, MaxS: 600, ChildPolicy: "none",
				Offline: true, Match: fullMatch([]string{strings.Repeat("c", 64)}, nil, nil, new(string), nil, nil)}}}
	last, err := json.Marshal(stampPolicy(p, 1765000000, now))
	if err != nil {
		t.Fatal(err)
	}
	b := &broker{KeyID: "new-key", Proto: 2, PolicyStatement: last}
	digest, statementFor, denies, halt, err := failSafePolicy(b, nil)
	if err != nil || !isFailSafe(digest) || denies != 1 || !halt {
		t.Fatalf("fail-safe: %q %d %v %v", digest, denies, halt, err)
	}
	out, err := statementFor(1765000100, now.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	var got wire.Policy
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if got.AutoRules == nil || len(got.AutoRules) != 0 {
		t.Fatalf("automatic rules kept: %+v", got.AutoRules)
	}
	if got.Aud != "new-key" || got.Revision != 1765000100 || got.IssuedAt != "2026-12-08T12:01:00Z" || got.DeviceID != 3 ||
		len(got.HardDenies) != 1 || got.HardDenies[0].ID != "bl-1" || !got.Halt || got.Settings.AppMaxS != 900 ||
		got.Offline.MaxPolicyAgeS != 86400 {
		t.Fatalf("fail-safe bundle: %s", out)
	}
	if !strings.Contains(string(out), `"auto_rules":[]`) {
		t.Fatalf("auto_rules must be an empty list: %s", out)
	}
	// Built again from the fail-safe bundle itself (the next pass): the same content, so the same digest.
	again, _, _, _, err := failSafePolicy(&broker{KeyID: "new-key", Proto: 2, PolicyStatement: out}, nil)
	if err != nil || again != digest {
		t.Fatalf("digest changed: %q -> %q (%v)", digest, again, err)
	}

	// No last bundle, or a last bundle that is not version 2 (decision 79): no fail-safe bundle.
	if _, _, _, _, err := failSafePolicy(&broker{Proto: 2}, nil); !errors.Is(err, errNoLastBundle) {
		t.Fatalf("no last bundle: %v", err)
	}
	if _, _, _, _, err := failSafePolicy(&broker{Proto: 2, PolicyStatement: []byte(`{"v":1,"revision":5,"auto_rules":[]}`)}, nil); err == nil {
		t.Fatal("a version 1 bundle was accepted")
	}
	if _, _, _, _, err := failSafePolicy(&broker{Proto: 2, PolicyStatement: []byte("null")}, nil); err == nil {
		t.Fatal("a null bundle was accepted")
	}

	// The current halt flag replaces the last bundle's (review W1T3-L1), in both directions.
	for _, want := range []bool{false, true} {
		_, sf, _, h, err := failSafePolicy(b, &want)
		if err != nil || h != want {
			t.Fatalf("halt %v: %v %v", want, h, err)
		}
		out, err := sf(1765000200, now)
		var got wire.Policy
		if err != nil || json.Unmarshal(out, &got) != nil || got.Halt != want {
			t.Fatalf("halt %v: %s", want, out)
		}
	}

	// The halt lookup (review W1T3d-N2): a halt now, or a lookup that failed, halts; only "no halt" keeps the last
	// bundle's flag.
	for _, c := range []struct {
		on   bool
		err  error
		want *bool
	}{{false, nil, nil}, {true, nil, &[]bool{true}[0]}, {false, errors.New("lookup failed"), &[]bool{true}[0]},
		{true, errors.New("lookup failed"), &[]bool{true}[0]}} {
		if got := failSafeHalt(c.on, c.err); (got == nil) != (c.want == nil) || (got != nil && *got != *c.want) {
			t.Fatalf("failSafeHalt(%v, %v) = %v", c.on, c.err, got)
		}
	}

	// failSafeCurrent: the current policy without automatic rules, its own halt and hard denies kept.
	cur := p
	cur.Halt = true
	cd, csf, cdenies, chalt, err := failSafeCurrent(cur)
	if err != nil || !isFailSafe(cd) || cdenies != 1 || !chalt || len(cur.AutoRules) != 2 {
		t.Fatalf("current fail-safe: %q %d %v %v (rules left in the policy %d)", cd, cdenies, chalt, err, len(cur.AutoRules))
	}
	out, err = csf(1765000300, now)
	var got2 wire.Policy
	if err != nil || json.Unmarshal(out, &got2) != nil || len(got2.AutoRules) != 0 || !got2.Halt || len(got2.HardDenies) != 1 ||
		got2.Revision != 1765000300 || !strings.Contains(string(out), `"auto_rules":[]`) {
		t.Fatalf("current fail-safe bundle: %s", out)
	}
	// Still too large without automatic rules: refused with the size.
	big := p
	big.HardDenies = []wire.HardDeny{{ID: "bl-big", Revision: 1, Category: "tool", UserMessage: strings.Repeat("x", maxBundleBytes),
		Match: fullMatch([]string{strings.Repeat("a", 64)}, nil, nil, nil, nil, nil)}}
	var tooLarge *bundleTooLargeError
	if _, _, _, _, err := failSafeCurrent(big); !errors.As(err, &tooLarge) || tooLarge.Size <= maxBundleBytes {
		t.Fatalf("a current fail-safe over the limit: %v", err)
	}
}
