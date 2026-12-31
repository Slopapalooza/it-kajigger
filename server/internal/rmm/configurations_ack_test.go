package rmm

import (
	"slices"
	"strings"
	"testing"
)

func TestAcknowledgedFailures(t *testing.T) {
	key := func(k, state, detail string) map[string]any { return map[string]any{"key": k, "state": state, "detail": detail} }
	user := func(account, state, detail string) map[string]any {
		return map[string]any{"sid": "S-1-5-21-1", "account": account, "state": state, "detail": detail}
	}
	one := &dcReport{State: "failed", Detail: "no access", Keys: []map[string]any{key("a", "failed", "no access"), key("b", "applied", "")}}
	two := &dcReport{State: "failed", Detail: "no access", Keys: []map[string]any{key("a", "failed", "no access"), key("b", "failed", "no access")}}
	reasons := func(r *dcReport) []string { return cfgFailReasons(r.Detail, r) }
	ack := func(r *dcReport) *cfgAck { return &cfgAck{Reasons: reasons(r)} }
	if n := len(reasons(one)); n != 1 {
		t.Fatalf("the part's detail repeats the setting's: %d reasons", n)
	}
	if !ack(one).covers(reasons(one)) || !ack(two).covers(reasons(one)) {
		t.Error("the same failure, or fewer of them, stays acknowledged")
	}
	if ack(one).covers(reasons(two)) {
		t.Error("another failing setting is a new failure, even though the part's detail is the same")
	}
	if ack(one).covers(reasons(&dcReport{Detail: "in use", Keys: []map[string]any{key("a", "failed", "in use")}})) {
		t.Error("another reason is a new failure")
	}
	if ack(one).covers(reasons(&dcReport{Detail: "the profiles cannot be read", Keys: one.Keys})) {
		t.Error("a problem of the whole part is a new failure")
	}
	pat := &dcReport{Detail: `PC\pat: H: is in use`, Users: []map[string]any{user(`PC\pat`, "failed", "H: is in use")}}
	sam := &dcReport{Detail: `PC\sam: H: is in use`, Users: []map[string]any{user(`PC\sam`, "failed", "H: is in use"), user(`PC\pat`, "waiting_sign_in", "")}}
	if len(reasons(pat)) != 1 || !ack(pat).covers(reasons(sam)) {
		t.Error("the same problem for another user is not new")
	}
	var none *cfgAck
	if none.covers(reasons(one)) || ack(one).covers(nil) || !(&cfgAck{Reasons: cfgFailReasons("", nil)}).covers(cfgFailReasons("", &dcReport{})) {
		t.Error("no acknowledgment, and a failure without a reason")
	}

	// The part shows as acknowledged and the configuration by its other parts; a new reason brings the failure back.
	rc := &resolvedConfig{ID: 1, Revision: 3, Parts: []resolvedPart{{ID: 11, Type: "wifi", Label: "Office"}, {ID: 12, Type: "bitlocker", Label: "BitLocker", ServerSide: true}}}
	reports := map[int64]*dcReport{11: {PartID: 11, Type: "wifi", Revision: 3, State: "applied"},
		12: {PartID: 12, Type: "bitlocker", Revision: 3, State: "failed", Detail: "TPM: No TPM was found.", Acked: true}}
	acks := map[int64]*cfgAck{12: ack(reports[12])}
	parts, state, _, _ := cfgPartsView(rc, reports, acks, nil)
	if state != "applied" || parts[1]["state"] != "acknowledged" || parts[1]["detail"] != "TPM: No TPM was found." || parts[1]["acknowledged"] == nil {
		t.Fatalf("acknowledged: %s %v", state, parts)
	}
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); len(got.Failed) != 0 || got.Count != 1 {
		t.Errorf("the encryption check reports an acknowledged BitLocker failure: %+v", got)
	}
	rc.Parts[1].Type = "hardening"
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); strings.Join(got.Failed, ",") != rc.Name || len(got.Failed) != 1 || len(got.Excused) != 0 {
		t.Errorf("acknowledging does not make a device compliant: %+v", got)
	}
	acks[12].Excused, acks[12].Note = acks[12].Reasons, "Replaced in March"
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); len(got.Failed) != 0 || len(got.Excused) != 1 ||
		got.Excused[0].Part != "BitLocker" || got.Excused[0].Reason != "Replaced in March" || got.Excused[0].Detail != "TPM: No TPM was found." {
		t.Errorf("excusing the failure does: %+v", got)
	}
	reports[12].Detail = "Secure Boot is off."
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); len(got.Failed) != 1 || len(got.Excused) != 0 {
		t.Errorf("a new reason is not excused: %+v", got)
	}
	// Acknowledged as well, but not excused.
	acks[12].Reasons = append(slices.Clone(acks[12].Reasons), reasons(reports[12])...)
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); len(got.Failed) != 1 || len(got.Excused) != 0 {
		t.Errorf("a reason that is only acknowledged: %+v", got)
	}
	acks[12].Reasons = acks[12].Excused
	if _, state, _, _ := cfgPartsView(rc, reports, acks, nil); state != "failed" {
		t.Errorf("a new reason: %s", state)
	}
	// What the server itself found is acknowledged the same way, whatever an old report said.
	rc.Parts[1].Problem = cfgTooLarge
	acks[12] = &cfgAck{Reasons: cfgFailReasons(cfgTooLarge, nil)}
	if parts, _, _, _ := cfgPartsView(rc, reports, acks, nil); parts[1]["state"] != "acknowledged" {
		t.Errorf("a problem the server found: %v", parts[1])
	}
	acks[12].Excused = acks[12].Reasons
	if got := configurationProgress([]resolvedConfig{*rc}, reports, acks); len(got.Failed) != 0 || len(got.Excused) != 1 {
		t.Errorf("a problem the server found, excused: %+v", got)
	}
	if cfgStateGroup("acknowledged") != "other" {
		t.Error("an acknowledged failure counts as other")
	}
}
