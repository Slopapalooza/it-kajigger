package jit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/jit/wire"
)

// Fail-safe policy (WS2 security review N5, decided in WS8). While the server cannot load a device's configuration
// (a rule body it cannot read, a guardrail it cannot parse, a failed query), it cannot build that device's bundle, and
// its own evaluation and grant issuing already fail. Keeping the device's last bundle would let the device go on
// approving by itself from rules the server can no longer check. Instead the device gets the bundle it holds with
// every automatic rule removed (offline rules are automatic rules), signed as a new revision. Hard denies, settings,
// the catalog, and branding stay as they were, so the device still refuses what it refused and approves nothing by
// itself: every request goes to the server, which refuses until the configuration loads. A major alert says so, and
// the bundle stays marked for rebuilding, so a later pass sends the full bundle once the configuration loads.

// failSafePrefix marks the stored digest of a fail-safe bundle.
const failSafePrefix = "failsafe:"

// failSafeAlertKey is the alert open while a device's configuration does not load.
const failSafeAlertKey = "jit:policy_config"

var errNoLastBundle = errors.New("the device was never sent a bundle")

// isFailSafe reports whether a stored bundle digest is a fail-safe bundle's.
func isFailSafe(digest string) bool { return strings.HasPrefix(digest, failSafePrefix) }

// failSafeHalt is the haltNow a fail-safe bundle is built with, from the halt lookup: true when a halt applies now, and
// when whether one applies cannot be read (review W1T3d-N2), since the last bundle's flag may be a stale false; nil,
// keeping the last bundle's flag, only when the lookup says no halt applies. A halt never touches a native prompt (D5).
func failSafeHalt(on bool, err error) *bool {
	if err != nil || on {
		halted := true
		return &halted
	}
	return nil
}

// failSafePolicy returns the digest and statement builder of the fail-safe bundle: the last bundle the device was
// sent, without automatic rules, addressed to its current key. haltNow, when set, replaces the last bundle's halt flag
// (review W1T3-L1): the broker lifts a halt the halt frame set when it takes a policy with halt false, so a stale false
// would lift a halt the server holds. It fails when there is no last bundle (the device then holds no policy and
// refuses everything already) or when the last bundle is not version 2, the only version a broker accepts (decision
// 79).
func failSafePolicy(b *broker, haltNow *bool) (digest string, statement func(rev int64, now time.Time) ([]byte, error), hardDenies int, halt bool, err error) {
	if len(b.PolicyStatement) == 0 {
		return "", nil, 0, false, errNoLastBundle
	}
	dec := json.NewDecoder(bytes.NewReader(b.PolicyStatement))
	dec.UseNumber() // numbers keep their exact text
	var last map[string]any
	if err := dec.Decode(&last); err != nil || last == nil {
		return "", nil, 0, false, fmt.Errorf("the last bundle does not parse: %v", err)
	}
	want := strconv.Itoa(wire.PolicyVersion)
	if v, _ := last["v"].(json.Number); v.String() != want {
		return "", nil, 0, false, fmt.Errorf("the last bundle is version %q; a broker accepts version %s only", v.String(), want)
	}
	last["auto_rules"] = []any{}
	last["aud"] = b.KeyID
	if haltNow != nil {
		last["halt"] = *haltNow
	}
	delete(last, "revision")
	delete(last, "issued_at")
	raw, err := json.Marshal(last)
	if err != nil {
		return "", nil, 0, false, err
	}
	sum := sha256.Sum256(raw)
	denies, _ := last["hard_denies"].([]any)
	halt, _ = last["halt"].(bool)
	return failSafePrefix + hex.EncodeToString(sum[:]), func(rev int64, now time.Time) ([]byte, error) {
		out := maps.Clone(last)
		out["revision"], out["issued_at"] = rev, now.UTC().Format(time.RFC3339)
		return json.Marshal(out)
	}, len(denies), halt, nil
}

// failSafeCurrent is the fail-safe bundle for a bundle too large to send while the configuration loads (review
// W1T3-L1): the current policy p without automatic rules, so the device learns the current halt, hard denies,
// settings, route overrides, and catalog. It fails with bundleTooLargeError when that is still too large.
func failSafeCurrent(p wire.Policy) (digest string, statement func(rev int64, now time.Time) ([]byte, error), hardDenies int, halt bool, err error) {
	p.AutoRules = []wire.AutoRule{}
	size, err := bundleBytes(p)
	if err != nil {
		return "", nil, 0, false, err
	}
	if size > maxBundleBytes {
		return "", nil, 0, false, &bundleTooLargeError{Size: size}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", nil, 0, false, err
	}
	sum := sha256.Sum256(raw)
	return failSafePrefix + "v2:" + hex.EncodeToString(sum[:]), func(rev int64, now time.Time) ([]byte, error) {
		return json.Marshal(stampPolicy(p, rev, now))
	}, len(p.HardDenies), p.Halt, nil
}

// configFailed logs a configuration that does not load and opens the device's alert (once while it stays open).
func (m *module) configFailed(ctx context.Context, d *deviceCtx, loadErr error, failSafeErr error) {
	msg := "The server cannot load this device's admin access configuration (rules, guardrails, blocklist, or settings), so " +
		"it cannot check them. The device now holds its last policy without automatic or offline rules: it approves nothing " +
		"by itself, and requests and grants are refused until the configuration loads. The server log has the error."
	if failSafeErr != nil {
		msg = "The server cannot load this device's admin access configuration (rules, guardrails, blocklist, or settings), " +
			"and it could not send the device a policy without automatic rules (" + failSafeErr.Error() + "). The server " +
			"refuses requests and grants until the configuration loads, but the device may still approve by itself from " +
			"its last policy until that policy is too old. The server log has the error."
	}
	slog.Error("jit configuration does not load", "device", d.ID, "client", d.ClientID, "err", loadErr, "fail_safe_err", failSafeErr)
	m.raiseAlert(ctx, Alert{DeviceID: d.ID, Key: failSafeAlertKey, Kind: "jit", Severity: "major",
		Title: "Admin access: configuration does not load", Message: msg,
		Data: map[string]any{"error": clip(loadErr.Error(), 300), "fail_safe": failSafeErr == nil}, Notify: true})
}
