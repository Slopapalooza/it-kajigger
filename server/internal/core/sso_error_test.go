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
		ssoMsgLinked:     "linked_elsewhere",
		ssoMsgUnverified: "unverified_email",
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

// The user name claims stand in for a missing email only when allowed: by default for Entra ID, or when turned on.
func TestSSOEmailClaims(t *testing.T) {
	entra := ssoSettings{Issuer: "https://login.microsoftonline.com/0000/v2.0"}
	other := ssoSettings{Issuer: "https://idp.example.test/realms/msp"}
	on, off := true, false
	cl := ssoClaims{UPN: "Owner@MSP.example", PreferredUsername: "someone@msp.example"}
	if e, fromClaim := cl.email(entra); e != "owner@msp.example" || fromClaim {
		t.Errorf("Entra ID: %q %v", e, fromClaim)
	}
	if e, _ := cl.email(other); e != "" {
		t.Errorf("another provider used the user name %q", e)
	}
	other.UsernameAsEmail = &on
	if e, _ := cl.email(other); e != "owner@msp.example" {
		t.Errorf("turned on: %q", e)
	}
	entra.UsernameAsEmail = &off
	if e, _ := cl.email(entra); e != "" {
		t.Errorf("turned off for Entra ID: %q", e)
	}
	cl.Email = " Real@MSP.example "
	if e, fromClaim := cl.email(entra); e != "real@msp.example" || !fromClaim {
		t.Errorf("email claim: %q %v", e, fromClaim)
	}
}
