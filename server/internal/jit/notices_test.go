package jit

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

// The alert channels rank only these severities (severityRank in internal/rmm); a notice with another one says
// something the channels cannot weigh.
var noticeSeverities = []string{"minor", "moderate", "major", "critical"}

// Every notice the package sends names a severity the alert channels know, and the two about leases closed without
// verified cleanup, which may leave a temporary administrator behind, are major.
func TestNoticeSeverities(t *testing.T) {
	want := map[string]string{
		"Admin access lease closed without a device record":               "major",
		"Admin access leases closed without verified cleanup":             "major",
		"A catalog item named by an admin access rule changed":            "moderate",
		"An admin access rule is out of force until it is reviewed again": "moderate",
		"VirusTotal API key refused":                                      "major",
	}
	seen := map[string]bool{}
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		file, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			lit, ok := n.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if id, ok := lit.Type.(*ast.Ident); !ok || id.Name != "Notice" {
				return true
			}
			field := map[string]string{}
			for _, e := range lit.Elts {
				kv, ok := e.(*ast.KeyValueExpr)
				if !ok {
					continue
				}
				if v, ok := kv.Value.(*ast.BasicLit); ok && v.Kind == token.STRING {
					field[kv.Key.(*ast.Ident).Name], _ = strconv.Unquote(v.Value)
				}
			}
			at := fset.Position(lit.Pos())
			if !slices.Contains(noticeSeverities, field["Severity"]) {
				t.Errorf("%s: notice %q has severity %q, which no alert channel knows", at, field["Title"], field["Severity"])
			}
			if w, ok := want[field["Title"]]; ok {
				seen[field["Title"]] = true
				if field["Severity"] != w {
					t.Errorf("%s: notice %q has severity %q, want %q", at, field["Title"], field["Severity"], w)
				}
			}
			return true
		})
	}
	for title := range want {
		if !seen[title] {
			t.Errorf("no notice titled %q", title)
		}
	}
}

// A request waiting for the user's confirmation that VirusTotal's answer sends to support approval is announced to the
// technicians, once, like a request that waited for them from the start.
func TestReputationReviewAnnounces(t *testing.T) {
	crossRun(t, 3, func(e *crossEnv) {
		e.world()
		var notices []Notice
		h := getHooks()
		h.Notify = func(n Notice) { notices = append(notices, n) }
		SetHooks(h) // crossRun puts the earlier hooks back

		// Two requests for the digest wait for confirmation; the statement that moves them finds them only once.
		waiting := [][]any{{int64(31), crossDeviceID, "Setup", "CONTOSO\\pat"}, {int64(32), crossDeviceID, "Setup", ""}}
		e.pg.onFn(`update jit_requests set state = 'awaiting_approval' ... state = 'awaiting_confirmation' returning`, func(string) crossResult {
			rows := waiting
			waiting = nil
			return crossResult{cols: crossColList("id int8, device_id int8, display_name text, requester_name text"), rows: rows}
		})
		e.pg.onFn(`select device_id, local_id, local_ids, state, user_message, reason_code, cooldown_until, expires_at from jit_requests where id =`,
			func(string) crossResult {
				return crossResult{cols: crossColList("device_id int8, local_id text, local_ids text[], state text, user_message text, reason_code text, " +
					"cooldown_until timestamptz, expires_at timestamptz"),
					rows: [][]any{{crossDeviceID, crossLocal, []string{}, "awaiting_approval", "", nil, nil, crossNow.Add(time.Hour)}}}
			})
		s := VTSettings{DenyAtMalicious: 3, ReviewAtMalicious: 1, ReviewAtSuspicious: 1}
		r := newReputation(crossSHA, "found", "")
		r.Malicious = 1
		apply := func() []Notice {
			e.m.applyReputation(e.ctx, crossSHA, r, "", s)
			synctest.Wait() // notify runs in its own goroutine
			got := notices
			notices = nil
			slices.SortFunc(got, func(a, b Notice) int { return strings.Compare(a.Link, b.Link) })
			return got
		}

		got := apply()
		if len(got) != 2 {
			t.Fatalf("%d notices, want one for each request: %+v (unanswered statements: %v)", len(got), got, e.pg.misses)
		}
		for i, want := range []Notice{
			{Message: `CONTOSO\pat asks for administrator access for Setup.`, Link: "/c/7/jit/requests/31"},
			{Message: "A user asks for administrator access for Setup.", Link: "/c/7/jit/requests/32"},
		} {
			want.Severity, want.Title, want.Device, want.ClientID, want.DeviceID = "moderate", "Admin access requested", "PC-4201", crossClientID, crossDeviceID
			if got[i] != want {
				t.Errorf("notice %d: %+v, want %+v", i, got[i], want)
			}
		}
		states := 0
		for _, f := range e.take() {
			var k struct {
				Kind string `json:"kind"`
			}
			if json.Unmarshal(f, &k) == nil && k.Kind == "request_state" {
				states++
			}
		}
		if states != 2 {
			t.Errorf("%d request_state frames, want 2", states)
		}

		// The same answer again (the daily refresh) moves nothing and tells no one.
		if again := apply(); len(again) != 0 {
			t.Errorf("announced again: %+v", again)
		}

		// notify_new_requests off: moved, but not announced.
		waiting = [][]any{{int64(33), crossDeviceID, "Setup", "pat"}}
		e.pg.on(`select body from jit_settings`, "body jsonb", []any{crossJSON(map[string]any{"notify_new_requests": false})})
		if off := apply(); len(off) != 0 || waiting != nil {
			t.Errorf("announced with notify_new_requests off: %+v", off)
		}
	})
}

// The notice about a refused VirusTotal key is sent once and opens the page where the key is replaced: a page and a tab
// the web app has.
func TestVirusTotalKeyNotice(t *testing.T) {
	var link string
	crossRun(t, 4, func(e *crossEnv) {
		e.world()
		var notices []Notice
		h := getHooks()
		h.Notify = func(n Notice) { notices = append(notices, n) }
		SetHooks(h) // crossRun puts the earlier hooks back
		alerted := false
		e.pg.onFn(`with old as (select invalid_alerted from jit_vt_state ... returning`, func(string) crossResult {
			first := !alerted
			alerted = true
			return crossResult{cols: []string{"alert bool"}, rows: [][]any{{first}}}
		})
		for range 2 {
			e.m.vtError(e.ctx, vtCall{State: "unavailable", Reason: "invalid_key", ErrText: "HTTP 401"})
		}
		synctest.Wait() // notify runs in its own goroutine
		if len(notices) != 1 || notices[0].Title != "VirusTotal API key refused" {
			t.Fatalf("notices for a refused key: %+v (unanswered statements: %v)", notices, e.pg.misses)
		}
		link = notices[0].Link
	})
	u, err := url.Parse(link)
	if err != nil {
		t.Fatal(err)
	}
	const pages = "../../../web/src/pages/automation/"
	for file, want := range map[string]string{
		"routes.tsx":         fmt.Sprintf(`<Route path=%q `, strings.TrimPrefix(u.Path, "/")),
		"admin/Settings.tsx": fmt.Sprintf(`{ id: %q,`, u.Query().Get("tab")),
	} {
		src, err := os.ReadFile(pages + file)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(src), want) {
			t.Errorf("the notice links to %s, but web/src/pages/automation/%s has no %s", link, file, want)
		}
	}
}
