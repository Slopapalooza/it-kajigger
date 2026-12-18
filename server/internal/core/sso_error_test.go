package core

import (
	"net/http/httptest"
	"testing"
)

// The sign-in page shows a fixed sentence for each code; the address never carries the refusal text itself.
func TestSSORefusalCode(t *testing.T) {
	for msg, want := range map[string]string{
		"Your IT-Kajigger account is disabled.":                                                  "disabled",
		"The identity provider did not send an email address, so the account cannot be matched.": "no_email",
		"Your email address could not be confirmed with the identity provider. Ask an administrator to add your email domain to the single sign-on settings.": "unconfirmed_email",
		"There is no IT-Kajigger account for someone@example.test. Ask an administrator to add you.":                                                          "no_account",
		"Call +1 555 0100 to unlock your account.": "refused",
	} {
		if got := ssoRefusalCode(msg); got != want {
			t.Errorf("ssoRefusalCode(%q) = %q, want %q", msg, got, want)
		}
	}
}

func TestSSOFailRedirectsWithCode(t *testing.T) {
	w := httptest.NewRecorder()
	ssoFail(w, httptest.NewRequest("GET", "/api/v1/auth/sso/callback", nil), "bad_state")
	if loc := w.Header().Get("Location"); loc != "/login?sso_error=bad_state" {
		t.Fatalf("Location = %q", loc)
	}
}
