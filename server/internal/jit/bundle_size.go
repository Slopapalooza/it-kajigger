package jit

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
	"kajigger/internal/jit/wire"
)

// Bundle size (gate review, "suspected, not confirmed": no size limit at the server against 4 MiB at every hop after
// it). The signed statement travels in base64 inside the policy frame: to the agent, over the agent's pipe to the
// broker (4 MiB a frame), and into the broker's policy file (read with a 4 MiB cap). A statement of maxBundleBytes is
// 2.67 MiB in base64, which leaves 1.3 MiB under 4 MiB for the frame's other fields and the envelope.
//
// A change a technician saves that would push a bundle over saveLimit is refused (bundleCheck). What no save the server
// checks can catch gives the device the fail-safe bundle and opens a major alert (syncPolicyErr, bundleTooLarge): a
// digest VirusTotal flags as malicious (it joins every bundle's hard denies on its own), an emergency digest block
// (never refused: blocking matters more), a settings change, and two saves at once that each fit alone (each
// transaction sees only its own change).
const maxBundleBytes = 2 << 20

// saveLimit is the most a save may leave a client's widest bundle (review W1T3-L2): 90% of what a device can take. The
// margin is for the changes listed above, and for the few bytes by which a real device's bundle can be longer than the
// widest one (require_scan false is one byte longer than the true the check forces).
const saveLimit = maxBundleBytes / 10 * 9

// bundleSizeAlertKey is the alert open while a device's bundle is too large to send.
const bundleSizeAlertKey = "jit:policy_size"

// tooLargeRetry is how long a device's state reports leave a bundle that was too large alone (review W1T3-N7). A
// change to the configuration rebuilds it at once (markDirty), and so do a connect and a register.
const tooLargeRetry = 5 * time.Minute

// bundleTooLargeError is a bundle over maxBundleBytes. policy is the bundle that was too large, kept so the fail-safe
// bundle can be built from it without its automatic rules.
type bundleTooLargeError struct {
	Size   int
	policy wire.Policy
}

func (e *bundleTooLargeError) Error() string {
	return fmt.Sprintf("the policy bundle is %d bytes, over the limit of %d", e.Size, maxBundleBytes)
}

// mib writes a size for technicians.
func mib(n int) string { return fmt.Sprintf("%.2f MiB", float64(n)/(1<<20)) }

// bundleBytes is the size of the signed statement a policy makes at its largest: stamped with a revision longer than
// any the server writes.
func bundleBytes(p wire.Policy) (int, error) {
	raw, err := json.Marshal(stampPolicy(p, math.MaxInt64, time.Now()))
	return len(raw), err
}

// widestBroker stands for any broker in the size check: a key id as long as a real one, and nothing that keeps an
// offline rule out (it is not a virtual machine).
var widestBroker = &broker{KeyID: strings.Repeat("f", 64), Proto: wire.Proto}

// sizeCheck is the bundle size check of one save: the widest bundle of each client the save can change, measured in
// the save's transaction before the change.
type sizeCheck struct {
	m        *module
	clientID int64
	before   map[int64]int
}

// bundleCheck starts the size check of a save that can grow a bundle. Call it in the save's transaction before the
// change, and fits in the same transaction after it, so the bundle is built from the configuration as the change
// leaves it and a refusal rolls the change back. clientID 0 (a global change) checks every client that has a broker.
// The bundle is built for the widest device of the client (widestBundle), an upper bound for every device of it.
//
// Each check builds the widest bundle of every client it covers twice, before and after: for a global change that is
// every client with a broker, inside the save's transaction.
func (m *module) bundleCheck(ctx context.Context, q configQuerier, clientID int64) (*sizeCheck, error) {
	c := &sizeCheck{m: m, clientID: clientID, before: map[int64]int{}}
	clients, err := c.clients(ctx, q)
	if err != nil {
		return nil, err
	}
	for _, cid := range clients {
		_, size, err := m.widestBundle(ctx, q, cid)
		if errors.Is(err, errConfigNotLoaded) {
			continue // not known: counts as 0
		}
		if err != nil {
			return nil, err
		}
		c.before[cid] = size
	}
	return c, nil
}

// clients lists the clients the check covers.
func (c *sizeCheck) clients(ctx context.Context, q configQuerier) ([]int64, error) {
	if c.clientID != 0 {
		return []int64{c.clientID}, nil
	}
	rows, err := q.Query(ctx, `select distinct d.client_id from jit_brokers b join devices d on d.id = b.device_id order by 1`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// fits refuses the change when it leaves a client's widest bundle over saveLimit and larger than before. A change that
// keeps or shrinks a bundle already over the limit is accepted (review W1T3-N1): it is how a technician brings it
// back. A configuration that does not load is not refused here: the fail-safe bundle and its alert handle it, and
// refusing would block the change that fixes it.
func (c *sizeCheck) fits(ctx context.Context, q configQuerier) error {
	clients, err := c.clients(ctx, q)
	if err != nil {
		return err
	}
	for _, cid := range clients {
		name, size, err := c.m.widestBundle(ctx, q, cid)
		if errors.Is(err, errConfigNotLoaded) {
			slog.Warn("jit bundle size check: the configuration does not load", "client", cid, "err", err)
			continue
		}
		if err != nil {
			return err
		}
		before := c.before[cid]
		if size <= saveLimit || size <= before {
			continue
		}
		if before > saveLimit {
			return httpx.BadRequest(fmt.Sprintf("the admin access policy for %s's devices is already %s, over the %s a change may "+
				"leave it, and this change would make it %s. A change that makes it smaller is accepted: remove or disable rules, "+
				"catalog items, or blocklist entries that apply to them first.", name, mib(before), mib(saveLimit), mib(size)))
		}
		return httpx.BadRequest(fmt.Sprintf("this change would make the admin access policy for %s's devices %s. A change may "+
			"leave it at most %s, so that rules that start later and emergency blocks still fit in the %s a device can take. "+
			"Remove rules, catalog items, or blocklist entries that apply to them first.", name, mib(size), mib(saveLimit), mib(maxBundleBytes)))
	}
	return nil
}

var errConfigNotLoaded = errors.New("the configuration does not load")

// widestBundle is the size of the bundle for the widest device of a client, read through q: every rule of the client
// in scope, whatever folder or device it names, and every rule that needs a scan counted as if a guardrail required
// scans everywhere. With everyScope the rules also count as they could become (review W1T3-L2, bundleAutoRules and
// hardDeniesFor): a rule that starts later as in force, a rule another rule holds back as carried, every digest of a
// rule whether VirusTotal flags it or not, and each deny rule's message with the client's denied_text. A client that
// does not exist has size 0.
func (m *module) widestBundle(ctx context.Context, q configQuerier, clientID int64) (name string, size int, err error) {
	if err := q.QueryRow(ctx, `select name from clients where id = $1`, clientID).Scan(&name); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return "", 0, nil
		}
		return "", 0, err
	}
	d := &deviceCtx{ID: math.MaxInt64, ClientID: clientID, ClientName: name, everyScope: true}
	cfg, err := m.loadConfigQ(ctx, q, d)
	if err != nil {
		if ctx.Err() != nil {
			return name, 0, err
		}
		return name, 0, fmt.Errorf("%w: %w", errConfigNotLoaded, err)
	}
	cfg.Guard.RequireScan = true
	size, err = bundleBytes(buildPolicyV2(d, widestBroker, cfg))
	return name, size, err
}

// overLimit names the clients whose widest bundle is over what a device can take, read on the pool after a change that
// is never refused for size (an emergency digest block). clientID 0 checks every client that has a broker.
func (m *module) overLimit(ctx context.Context, clientID int64) []string {
	c := &sizeCheck{m: m, clientID: clientID}
	clients, err := c.clients(ctx, m.a.DB)
	if err != nil {
		return nil
	}
	var over []string
	for _, cid := range clients {
		if name, size, err := m.widestBundle(ctx, m.a.DB, cid); err == nil && size > maxBundleBytes {
			over = append(over, name)
		}
	}
	return over
}

// bundleTooLarge opens the alert for a bundle too large to send (once while it stays open). current says the fail-safe
// bundle sent is the current policy without automatic rules (else the last bundle without them); failSafeErr says why
// no fail-safe bundle could be sent, when none could.
func (m *module) bundleTooLarge(ctx context.Context, d *deviceCtx, size int, current bool, failSafeErr error) {
	held := "its last policy"
	if current {
		held = "its current policy"
	}
	msg := fmt.Sprintf("This device's admin access policy would be %s, over the %s a device can take, so the server did not "+
		"send it. The device now holds %s without automatic or offline rules: it approves nothing by itself, "+
		"and grants are refused until it holds a current policy. Remove rules, catalog items, blocklist entries, or blocked "+
		"digests that apply to it.", mib(size), mib(maxBundleBytes), held)
	switch {
	case errors.Is(failSafeErr, errNoLastBundle):
		msg = fmt.Sprintf("This device's admin access policy would be %s, over the %s a device can take, so the server did not "+
			"send it. The device was never sent a policy, so it refuses every request. Remove rules, catalog items, blocklist "+
			"entries, or blocked digests that apply to it.", mib(size), mib(maxBundleBytes))
	case failSafeErr != nil:
		msg = fmt.Sprintf("This device's admin access policy would be %s, over the %s a device can take, so the server did not "+
			"send it, and it could not send the device a policy without automatic rules (%s). Grants are refused until the "+
			"device holds a current policy, but the device may still approve by itself from its last policy until that policy "+
			"is too old. Remove rules, catalog items, blocklist entries, or blocked digests that apply to it.",
			mib(size), mib(maxBundleBytes), failSafeErr.Error())
	}
	slog.Warn("jit policy bundle too large", "device", d.ID, "client", d.ClientID, "bytes", size, "fail_safe_err", failSafeErr)
	m.raiseAlert(ctx, Alert{DeviceID: d.ID, Key: bundleSizeAlertKey, Kind: "jit", Severity: "major",
		Title: "Admin access: policy too large for the device", Message: msg,
		Data: map[string]any{"bytes": size, "limit": maxBundleBytes, "fail_safe": failSafeErr == nil}, Notify: true})
}

// noteTooLarge records that a device's bundle was too large now, or that it fits again (review W1T3-N7).
func (m *module) noteTooLarge(deviceID int64, tooLarge bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !tooLarge {
		delete(m.tooLargeAt, deviceID)
		return
	}
	if m.tooLargeAt == nil {
		m.tooLargeAt = map[int64]time.Time{}
	}
	m.tooLargeAt[deviceID] = time.Now()
}

// tooLargeRecently reports whether a device's bundle was too large less than tooLargeRetry ago.
func (m *module) tooLargeRecently(deviceID int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	at, ok := m.tooLargeAt[deviceID]
	return ok && time.Since(at) < tooLargeRetry
}
