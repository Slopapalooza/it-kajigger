//go:build integration

package rmm

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/signing"
)

// The Artifact Signing settings: the account and the sealed client secret are saved and switched to in one
// request, the secret never comes back (in the view, the settings JSON, or the audit log), a timestamp cannot be
// turned off, the endpoint must be an Artifact Signing host, non-administrators see only the certificate, and the
// certificate seen last becomes the publisher agents accept, by subject.
func TestAzureSigningSettings(t *testing.T) {
	ctx, m, stamp := reviewDB(t)
	a := m.a

	// These are instance-wide settings: put back what was there.
	type saved struct {
		key   string
		value *string
		enc   []byte
		found bool
	}
	var before []saved
	for _, key := range []string{signingSettingKey, azureSecretKey, azureCertificateKey} {
		s := saved{key: key}
		err := a.DB.QueryRow(ctx, `select value::text, value_enc from settings where key = $1`, key).Scan(&s.value, &s.enc)
		s.found = err == nil
		before = append(before, s)
	}
	t.Cleanup(func() {
		bg := context.Background()
		for _, s := range before {
			_, _ = a.DB.Exec(bg, `delete from settings where key = $1`, s.key)
			if s.found {
				_, _ = a.DB.Exec(bg, `insert into settings(key, value, value_enc) values($1, $2::text::jsonb, $3)`, s.key, s.value, s.enc)
			}
		}
	})
	secret := "azsign-secret-" + stamp

	put := func(body string) (map[string]any, error) {
		w := httptest.NewRecorder()
		if err := m.putSigning(w, adminRequest(http.MethodPut, "/api/v1/rmm/signing", body)); err != nil {
			return nil, err
		}
		if strings.Contains(w.Body.String(), secret) {
			t.Fatalf("the response holds the client secret: %s", w.Body.String())
		}
		var out map[string]any
		mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
		return out, nil
	}
	account := `"endpoint": "eus.codesigning.azure.net", "account": "itkj-test", "profile": "itkj-profile",
		"tenant_id": "72f988bf-86f1-41af-91ab-2d7cd011db47", "client_id": "1b730954-1685-4b74-9bfd-dac224a7b894"`

	// Start from a clean slate: no secret, no certificate seen.
	mustDo(t, func() error {
		_, err := a.DB.Exec(ctx, `delete from settings where key = any($1)`, []string{azureSecretKey, azureCertificateKey})
		return err
	}())

	// The mode needs the whole account and the secret.
	if _, err := put(`{"mode": "azure", "azure": {` + account + `}}`); statusOf(err) != 400 || !strings.Contains(err.Error(), "client secret") {
		t.Fatalf("switching without a secret: %v", err)
	}
	if _, err := put(`{"azure": {"endpoint": "https://login.example.com"}}`); statusOf(err) != 400 {
		t.Fatalf("an endpoint outside Artifact Signing: %v", err)
	}
	out, err := put(`{"mode": "azure", "azure": {` + account + `, "client_secret": "` + secret + `"}}`)
	mustDo(t, err)
	az, _ := out["azure"].(map[string]any)
	if out["mode"] != "azure" || out["ready"] != true || az["has_client_secret"] != true || az["endpoint"] != "https://eus.codesigning.azure.net" || az["certificate"] != nil {
		t.Fatalf("after switching: %v", out)
	}
	if out["timestamp"] != true || out["timestamp_urls"].([]any)[0] != "http://timestamp.acs.microsoft.com" {
		t.Errorf("timestamps: %v %v", out["timestamp"], out["timestamp_urls"])
	}
	if _, has := az["client_secret"]; has {
		t.Error("the view has a client_secret field")
	}

	// Stored sealed, apart from the settings JSON.
	var plainValue *string
	var enc []byte
	mustDo(t, a.DB.QueryRow(ctx, `select value::text, value_enc from settings where key = $1`, azureSecretKey).Scan(&plainValue, &enc))
	if plainValue != nil || len(enc) == 0 || strings.Contains(string(enc), secret) {
		t.Error("the client secret is not sealed in value_enc")
	}
	if got, err := a.GetSecret(ctx, azureSecretKey); err != nil || got != secret {
		t.Errorf("the sealed secret does not open to what was sent: %v", err)
	}
	var settingsJSON string
	mustDo(t, a.DB.QueryRow(ctx, `select value::text from settings where key = $1`, signingSettingKey).Scan(&settingsJSON))
	if strings.Contains(settingsJSON, secret) {
		t.Error("the client secret is in the signing settings JSON")
	}
	var leaked int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where summary like '%'||$1||'%'`, secret).Scan(&leaked))
	var audited int
	mustDo(t, a.DB.QueryRow(ctx, `select count(*) from audit_log where entity_type = 'settings' and entity_id = $1
		and summary like '%Artifact Signing account itkj-test%' and summary like '%client secret replaced%' and ts > now() - interval '1 minute'`,
		signingSettingKey).Scan(&audited))
	if leaked != 0 || audited == 0 {
		t.Errorf("audit: %d entries with the secret, %d describing the change", leaked, audited)
	}

	// A timestamp is required in this mode; sending the account again without a secret keeps the stored one.
	if _, err := put(`{"timestamp": false}`); statusOf(err) != 400 {
		t.Errorf("turning timestamps off: %v", err)
	}
	out, err = put(`{"azure": {` + account + `, "client_secret": ""}}`)
	mustDo(t, err)
	if out["azure"].(map[string]any)["has_client_secret"] != true {
		t.Error("an empty secret erased the stored one")
	}
	// While builds are signed this way, the account cannot be left incomplete.
	if _, err := put(`{"azure": {"profile": ""}}`); statusOf(err) != 400 {
		t.Errorf("blanking the certificate profile in azure mode: %v", err)
	}

	// The certificate seen last names the publisher, matched by subject and marked as signing new builds.
	id, err := signing.Generate("ITKJ Azure Test "+stamp, "ITKJ Azure Test", 1, time.Now())
	mustDo(t, err)
	m.rememberAzureCertificate(ctx, id.Certificate)
	w := httptest.NewRecorder()
	mustDo(t, m.getSigning(w, adminRequest(http.MethodGet, "/api/v1/rmm/signing", "")))
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &out))
	found := false
	for _, p := range out["publishers"].([]any) {
		p := p.(map[string]any)
		if p["subject_sha256"] == signing.SubjectFingerprint(id.Certificate) {
			found = true
			if p["match"] != "subject" || p["current"] != true || p["certificate"] != nil || p["sha256"] != nil {
				t.Errorf("Artifact Signing publisher: %v", p)
			}
		} else if p["current"] == true {
			t.Errorf("another publisher is marked as signing new builds: %v", p)
		}
	}
	if !found {
		t.Errorf("the Artifact Signing subject is not a publisher: %v", out["publishers"])
	}
	if c, _ := out["azure"].(map[string]any)["certificate"].(map[string]any); c == nil || c["subject"] != signing.SubjectString(id.Certificate) {
		t.Errorf("view certificate: %v", out["azure"])
	}
	si, err := m.signingInstance(ctx)
	mustDo(t, err)
	body, _ := json.Marshal(signingBody(si, true))
	if !strings.Contains(string(body), signing.SubjectFingerprint(id.Certificate)) {
		t.Error("agents are not told about the Artifact Signing publisher")
	}

	// Others see the certificate, not the account.
	r := httptest.NewRequest(http.MethodGet, "/api/v1/rmm/signing", nil)
	r = r.WithContext(auth.WithUser(r.Context(), &auth.User{ID: 2, Name: "Tech", Perms: map[string]bool{}, AllClients: true}))
	w = httptest.NewRecorder()
	mustDo(t, m.getSigning(w, r))
	var tech map[string]any
	mustDo(t, json.Unmarshal(w.Body.Bytes(), &tech))
	if az := tech["azure"].(map[string]any); az["account"] != nil || az["tenant_id"] != nil || az["certificate"] == nil {
		t.Errorf("a technician sees %v", az)
	}

	// Changing the account forgets the certificate of the old one.
	_, err = put(`{"azure": {"profile": "other-profile"}}`)
	mustDo(t, err)
	if c, _, err := m.lastAzureCertificate(ctx); err != nil || c != nil {
		t.Errorf("the old account's certificate is still kept: %v", err)
	}

	// The test action checks its input before anything is sent to Azure.
	w = httptest.NewRecorder()
	if err := m.testAzureSigning(w, adminRequest(http.MethodPost, "/api/v1/rmm/signing/azure/test", `{"tenant_id": "not a tenant"}`)); statusOf(err) != 400 {
		t.Errorf("test with a bad tenant: %v", err)
	}

	// signingIdentity never makes a local certificate in this mode.
	if _, _, err := m.signingIdentity(ctx, nil); statusOf(err) != 409 {
		t.Errorf("signingIdentity in azure mode: %v", err)
	}

	// Back to the built-in certificate.
	out, err = put(`{"mode": "self_signed"}`)
	if err != nil && !strings.Contains(err.Error(), "uploaded") {
		t.Fatal(err)
	}
	if err == nil && out["mode"] != "self_signed" {
		t.Errorf("mode %v", out["mode"])
	}
}
