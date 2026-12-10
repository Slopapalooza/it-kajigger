package core

import (
	"strings"
	"testing"
)

// Single sign-on counts as a second factor only when the identity provider says the sign-in was multifactor.
func TestSSOMultifactor(t *testing.T) {
	cases := []struct {
		c    ssoClaims
		want bool
	}{
		{ssoClaims{}, false},
		{ssoClaims{AMR: []string{"pwd"}}, false},
		{ssoClaims{AMR: []string{"pwd", "mfa"}}, true},
		{ssoClaims{AMR: []string{"OTP"}}, false},              // one method is one factor
		{ssoClaims{AMR: []string{"hwk", "sc", "pop"}}, false}, // still only something held
		{ssoClaims{AMR: []string{"pwd", "otp"}}, true},
		{ssoClaims{AMR: []string{"hwk", "fpt"}}, true},
		{ssoClaims{ACR: "http://schemas.openid.net/pape/policies/2007/06/multi-factor"}, true},
		{ssoClaims{ACR: "urn:okta:loa:1fa:pwd"}, false},
		{ssoClaims{ACR: "mfa-but-not-configured"}, false},
		{ssoClaims{ACR: "urn:example:acr:strong"}, true}, // configured below
	}
	s := ssoSettings{MFAACRValues: []string{"urn:example:acr:strong"}}
	for _, c := range cases {
		if got := c.c.multifactor(s); got != c.want {
			t.Errorf("%+v: %v", c.c, got)
		}
	}
}

func TestSSOAuditSummary(t *testing.T) {
	old := ssoSettings{Issuer: "https://idp.example/a", MFAACRValues: []string{"x"}}
	if got := ssoAuditSummary(old, old); got != "Updated single sign-on settings" {
		t.Fatalf("unchanged: %s", got)
	}
	s := ssoSettings{Issuer: "https://idp.example/b", MFAACRValues: []string{"x", "urn:mfa"}}
	got := ssoAuditSummary(old, s)
	for _, want := range []string{`issuer "https://idp.example/a" → "https://idp.example/b"`, `multifactor acr values ["x"] → ["x","urn:mfa"]`} {
		if !strings.Contains(got, want) {
			t.Fatalf("summary %q lacks %q", got, want)
		}
	}
	if got := ssoAuditSummary(ssoSettings{}, ssoSettings{MFAACRValues: []string{"a"}}); !strings.Contains(got, `[] → ["a"]`) {
		t.Fatalf("from none: %s", got)
	}
}
