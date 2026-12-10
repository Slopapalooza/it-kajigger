package jit

// TestCrossUp feeds every upstream envelope the broker's own builders wrote (docs/jit-samples/generated/up, made by
// agent/crates/jit-broker/src/broker/cross.rs) to the server's envelope handling (handleUp: signature, sequence,
// dispatch, and each handler's parse and validation), on the fake database (cross_pg_test.go).
//
// A handler that refuses a frame records a *.malformed or *.refused event; one that accepts it goes on to its database
// work. The fake answers none of that work: the first statement it cannot answer ends the handler there, after its
// validation, and the test reports which statement it reached.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"kajigger/internal/jit/wire"
)

// crossUpGaps are upstream frames that fail today, by gate review finding: the file (or "reasons.json/<code>/<kind>")
// and the outcome they still give. One that starts passing fails the test until its entry is removed. None is left:
// C6 (a native lease that ended before its exchange) closed with WS1's 30c6019, and C9 (a local approval's attempt)
// with WS1's b51a914.
var crossUpGaps = map[string]struct{ finding, want string }{}

// crossC2 is the C2 gap when it is open: a native request whose prompt showed a publisher the reader could not
// confirm (publisher_verified null) read as "no verified publisher". nil: fixed (WS1, b9841a9), so the request must
// pass the class check.
var crossC2 *struct{ finding, want string }

// crossEvent is a jit_events row the fake saw inserted.
type crossEvent struct {
	Kind string
	Data map[string]any
}

// upOutcome runs one upstream frame through handleUp and says what became of it.
func (e *crossEnv) upOutcome(raw []byte) (outcome, reached string) {
	e.t.Helper()
	var frame struct {
		Payload Signed `json:"payload"`
	}
	if err := json.Unmarshal(raw, &frame); err != nil {
		e.t.Fatal(err)
	}
	st, err := base64.StdEncoding.DecodeString(frame.Payload.Statement)
	if err != nil {
		e.t.Fatal(err)
	}
	var env envelope
	if err := json.Unmarshal(st, &env); err != nil {
		e.t.Fatal(err)
	}
	e.highest = env.Seq - 1 // the next envelope the server expects
	e.m.mu.Lock()
	e.m.buckets, e.m.gaps = nil, nil // no rate limit across the fixtures
	e.m.mu.Unlock()
	var events []crossEvent
	e.pg.onFn(`insert into jit_events(device_id, seq, client_id, request_id, lease_uid, kind, body, prev_hash, hash)`, func(sql string) crossResult {
		for _, l := range crossLiterals(sql) { // the hashed body names the kind and carries the data
			var b eventBody
			if json.Unmarshal([]byte(l), &b) == nil && b.Kind != "" {
				data, _ := b.Data.(map[string]any)
				events = append(events, crossEvent{Kind: b.Kind, Data: data})
			}
		}
		return crossResult{tag: "INSERT 0 1"}
	})
	e.pg.mu.Lock()
	e.pg.misses = nil
	e.pg.mu.Unlock()
	e.take()
	err = e.m.handleUp(e.ctx, crossDeviceID, crossClientID, raw)
	e.pg.mu.Lock()
	if len(e.pg.misses) > 0 {
		reached = e.pg.misses[0]
	}
	e.pg.mu.Unlock()
	for _, ev := range events {
		if strings.Contains(ev.Kind, "malformed") || strings.Contains(ev.Kind, "refused") {
			out := "refused: " + ev.Kind
			if why, ok := ev.Data["why"].(string); ok {
				out += " why=" + why
			}
			return out, reached
		}
	}
	switch {
	case err == nil, reached != "" && strings.Contains(err.Error(), "cross fake postgres has no answer"):
		return "accepted", reached
	}
	return "error: " + err.Error(), reached
}

func TestCrossUp(t *testing.T) {
	dir := filepath.Join(crossDir, "up")
	files, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	if len(files) == 0 {
		t.Fatalf("no upstream fixtures in %s: generate them with: cd agent && %s=1 cargo test -p kajigger-jit-broker cross", dir, crossUpdate)
	}
	read := func(p string) []byte {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	var report, failures []string
	judge := func(name, outcome, reached string) {
		gap, listed := crossUpGaps[name]
		ok := strings.HasPrefix(outcome, "accepted")
		line := name + ": " + outcome
		if reached != "" {
			line += " (reached: " + clip(reached, 110) + ")"
		}
		switch {
		case ok && !listed:
			report = append(report, line)
		case !ok && !listed:
			failures = append(failures, line)
		case ok && listed:
			failures = append(failures, name+" passes now: remove its "+gap.finding+" entry from crossUpGaps")
		case strings.Contains(outcome, gap.want):
			report = append(report, line+" [known gap "+gap.finding+"]")
		default:
			failures = append(failures, line+" ("+gap.finding+" listed as: "+gap.want+")")
		}
	}
	crossRun(t, 2, func(e *crossEnv) {
		e.world()
		for _, p := range files {
			name := filepath.Base(p)
			if name == "reasons.json" {
				continue
			}
			outcome, reached := e.upOutcome(read(p))
			judge(name, outcome, reached)
			if name == "lease_no_record.json" && !strings.Contains(reached, "set state = 'closure_unverified'") {
				failures = append(failures, name+": not handled as a no-record closure (reached: "+reached+")")
			}
		}
		// Every decision reason code the broker can carry, back in an attempt's end and a grant's void (C17).
		var reasons map[string]map[string]json.RawMessage
		if err := json.Unmarshal(read(filepath.Join(dir, "reasons.json")), &reasons); err != nil {
			t.Fatal(err)
		}
		codes := make([]string, 0, len(reasons))
		for c := range reasons {
			codes = append(codes, c)
		}
		slices.Sort(codes)
		for _, c := range codes {
			for _, kind := range []string{"attempt_update", "grant_state"} {
				outcome, reached := e.upOutcome(reasons[c][kind])
				judge("reasons.json/"+c+"/"+kind, outcome, reached)
			}
			if !slices.Contains(wire.ReasonCodes, wire.ReasonCode(c)) {
				failures = append(failures, "reasons.json/"+c+": the server reads this code as internal")
			}
		}
	})

	// C2: the native request's own parse (requestBody, then the native part as onRequest reads it) and the class check
	// evaluation makes of it (nativeReasonChecked).
	var frame struct {
		Payload Signed `json:"payload"`
	}
	_ = json.Unmarshal(read(filepath.Join(dir, "request_native.json")), &frame)
	st, _ := base64.StdEncoding.DecodeString(frame.Payload.Statement)
	var env envelope
	var body requestBody
	native := &wire.NativeRequest{}
	if json.Unmarshal(st, &env) != nil || json.Unmarshal(env.Body, &body) != nil || json.Unmarshal(body.Native, native) != nil {
		t.Fatal("request_native.json does not parse as the server reads it")
	}
	why := nativeReasonChecked(native, body.Evidence)
	switch {
	case why == "" && crossC2 != nil:
		failures = append(failures, "request_native.json passes the class check now: set crossC2 to nil (C2 is fixed)")
	case why != "" && crossC2 == nil:
		failures = append(failures, "request_native.json: "+why)
	case why != "" && !strings.Contains(why, crossC2.want):
		failures = append(failures, "request_native.json (C2) fails differently now: "+why)
	case why != "":
		report = append(report, "request_native.json class check: "+why+" [known gap C2]")
	default:
		report = append(report, "request_native.json class check: passes")
	}
	for _, l := range report {
		t.Log(l)
	}
	if len(failures) > 0 {
		t.Fatalf("upstream frames:\n%s", strings.Join(failures, "\n"))
	}
}
