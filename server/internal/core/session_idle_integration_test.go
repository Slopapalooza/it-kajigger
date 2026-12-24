//go:build integration

// Browser sessions against a real database (kajigger_features or a kajigger_cr_* copy). The test removes the account it
// creates and puts the sign_in setting back.
package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"kajigger/internal/auth"
)

func TestSessionEndsWithoutUse(t *testing.T) {
	a := testApp(t)
	ctx := context.Background()
	f := newIdentityFixture(t, a)
	u := f.newUser("idle."+strconv.FormatInt(time.Now().UnixNano(), 36)+"@example.test", "the right password")
	var before json.RawMessage
	had, err := a.GetSetting(ctx, auth.SignInSetting, &before)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = a.SetSetting(ctx, auth.SignInSetting, before)
		} else {
			_, _ = a.DB.Exec(ctx, `delete from settings where key = $1`, auth.SignInSetting)
		}
	})
	if _, err := a.DB.Exec(ctx, `delete from settings where key = $1`, auth.SignInSetting); err != nil {
		t.Fatal(err)
	}

	w := httptest.NewRecorder()
	if err := a.Auth.StartSession(w, httptest.NewRequest("POST", "/", nil), u.ID); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]
	if until := time.Until(cookie.Expires); until < 29*24*time.Hour {
		t.Errorf("the browser drops the cookie after %s, however busy the technician is", until)
	}
	hash := auth.HashToken(cookie.Value)
	unusedFor := func(d time.Duration) {
		t.Helper()
		if _, err := a.DB.Exec(ctx, `update sessions set created_at = now() - interval '20 days', last_active_at = now() - make_interval(secs => $2) where id = $1`,
			hash, int(d.Seconds())); err != nil {
			t.Fatal(err)
		}
	}
	// request sends a request with the X-Idle-Seconds header ("" for none) and reports whether the session still counts.
	request := func(idle string) bool {
		t.Helper()
		r := httptest.NewRequest("GET", "/", nil)
		r.AddCookie(cookie)
		if idle != "" {
			r.Header.Set("X-Idle-Seconds", idle)
		}
		signedIn := false
		a.Auth.Middleware(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { signedIn = auth.From(r.Context()) != nil })).
			ServeHTTP(httptest.NewRecorder(), r)
		return signedIn
	}
	used := func() time.Duration {
		t.Helper()
		var secs float64
		if err := a.DB.QueryRow(ctx, `select extract(epoch from now() - last_active_at)::float8 from sessions where id = $1`, hash).Scan(&secs); err != nil {
			t.Fatal(err)
		}
		return time.Duration(secs * float64(time.Second))
	}

	// 12 hours unless set. A session that began long ago goes on while it is used.
	unusedFor(11 * time.Hour)
	if !request("") || used() < 10*time.Hour {
		t.Errorf("a page refreshing itself: the session ended, or counted as used (%s ago)", used())
	}
	for _, bad := range []string{"-5", "x", "99999999999"} {
		if !request(bad) || used() < 10*time.Hour {
			t.Errorf("X-Idle-Seconds %q counted as use", bad)
		}
	}
	if !request("7200") || used() < 119*time.Minute || used() > 121*time.Minute {
		t.Errorf("used 2 hours ago, recorded as %s ago", used())
	}
	if !request("20000") || used() > 121*time.Minute {
		t.Errorf("another tab's older use replaced the latest: %s ago", used())
	}
	if !request("0") || used() > time.Minute {
		t.Errorf("used now, recorded as %s ago", used())
	}
	unusedFor(12*time.Hour + time.Minute)
	if request("0") {
		t.Error("a session unused for more than 12 hours still counts")
	}
	// The setting applies at once, and its limits hold whatever is stored.
	set := func(v any) {
		t.Helper()
		if err := a.SetSetting(ctx, auth.SignInSetting, v); err != nil {
			t.Fatal(err)
		}
	}
	set(map[string]any{"idle_minutes": 1440})
	if !request("") {
		t.Error("the setting allows a day")
	}
	set(map[string]any{"idle_minutes": 30})
	unusedFor(31 * time.Minute)
	if request("0") {
		t.Error("the setting allows 30 minutes")
	}
	set(map[string]any{"idle_minutes": 0})
	unusedFor(10 * time.Minute)
	if !request("") {
		t.Error("less than the shortest time allowed signed the technician out")
	}
	set(map[string]any{"idle_minutes": "soon"})
	unusedFor(11 * time.Hour)
	if !request("") {
		t.Error("an unreadable setting did not fall back to 12 hours")
	}
	// A session ends after 30 days in any case.
	if _, err := a.DB.Exec(ctx, `update sessions set expires_at = now() - interval '1 minute', last_active_at = now() where id = $1`, hash); err != nil {
		t.Fatal(err)
	}
	if request("0") {
		t.Error("a session past its longest life still counts")
	}
}

func TestSignInSettingLimits(t *testing.T) {
	for _, c := range []struct {
		v  any
		ok bool
	}{{15.0, true}, {720.0, true}, {10080.0, true}, {14.0, false}, {10081.0, false}, {30.5, false}, {"60", false}, {nil, false}} {
		if err := checkSetting(auth.SignInSetting, map[string]any{"idle_minutes": c.v}); (err == nil) != c.ok {
			t.Errorf("%v: %v", c.v, err)
		}
	}
}
