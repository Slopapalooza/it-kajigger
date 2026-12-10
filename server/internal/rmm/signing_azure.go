package rmm

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/httpx"
	"kajigger/internal/signing"
)

// Azure Artifact Signing (formerly Trusted Signing): Microsoft keeps the key and issues a certificate in the
// name of an identity-validated organization; the server sends each Authenticode digest to the account's
// certificate profile and gets the signature back. The certificate rotates daily and is valid for about three
// days, so every signature carries a timestamp, and agents accept the publisher by its subject (it chains to a
// root Windows trusts) rather than pinning one day's certificate. See docs/remote-access.md, "Code signing".

const (
	azureSecretKey      = "signing.azure_client_secret" // sealed setting (value_enc)
	azureCertificateKey = "signing.azure_certificate"   // the certificate Artifact Signing signed with last
)

// azureSigningSettings is the Artifact Signing account in the "signing" setting.
type azureSigningSettings struct {
	Endpoint string `json:"endpoint"`  // the account's region, for example https://eus.codesigning.azure.net
	Account  string `json:"account"`   // Artifact Signing account name
	Profile  string `json:"profile"`   // certificate profile name
	TenantID string `json:"tenant_id"` // Microsoft Entra tenant of the app registration
	ClientID string `json:"client_id"` // the app registration (application ID)
}

func (z azureSigningSettings) complete() bool {
	return z.Endpoint != "" && z.Account != "" && z.Profile != "" && z.TenantID != "" && z.ClientID != ""
}

var (
	// Account and certificate profile names: 3 to 24 (profiles: 5 to 100) letters, digits, and hyphens, as the
	// Azure portal allows. The pattern here is deliberately a little wider; Azure gives the exact answer.
	azureNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{1,99}$`)
	// A tenant is a GUID or a verified domain name.
	azureTenantRe = regexp.MustCompile(`^([0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}|[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)$`)
	azureGUIDRe   = regexp.MustCompile(`^[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}$`)
)

// normalizeAzureEndpoint accepts the account's endpoint as the Azure portal shows it ("Account URI") and
// returns it as https://<region>.codesigning.azure.net. Only Artifact Signing hosts are accepted: the server
// sends an access token there, and must not be pointed at an address on the internal network.
func normalizeAzureEndpoint(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if !strings.Contains(raw, "://") {
		raw = "https://" + raw
	}
	u, err := url.Parse(raw)
	host := ""
	if err == nil {
		host = strings.ToLower(u.Hostname())
	}
	if err != nil || u.Scheme != "https" || u.User != nil || u.Port() != "" || (u.Path != "" && u.Path != "/") || u.RawQuery != "" ||
		!strings.HasSuffix(host, ".codesigning.azure.net") || strings.Count(host, ".") != 3 {
		return "", httpx.BadRequest("The endpoint must be the Account URI of your Artifact Signing account, for example https://eus.codesigning.azure.net.")
	}
	return "https://" + host, nil
}

// azureSettingsInput is what an administrator sends: any field may be left out.
type azureSettingsInput struct {
	Endpoint     *string `json:"endpoint"`
	Account      *string `json:"account"`
	Profile      *string `json:"profile"`
	TenantID     *string `json:"tenant_id"`
	ClientID     *string `json:"client_id"`
	ClientSecret *string `json:"client_secret"` // write only; "" keeps the stored secret
}

// apply merges the input into z and checks every field. It reports whether anything other than the secret changed.
func (in *azureSettingsInput) apply(z *azureSigningSettings) (bool, error) {
	before := *z
	set := func(dst *string, v *string) {
		if v != nil {
			*dst = strings.TrimSpace(*v)
		}
	}
	if in.Endpoint != nil {
		e, err := normalizeAzureEndpoint(*in.Endpoint)
		if err != nil {
			return false, err
		}
		z.Endpoint = e
	}
	set(&z.Account, in.Account)
	set(&z.Profile, in.Profile)
	set(&z.TenantID, in.TenantID)
	set(&z.ClientID, in.ClientID)
	switch {
	case z.Account != "" && !azureNameRe.MatchString(z.Account):
		return false, httpx.BadRequest("The account name is the name of your Artifact Signing account: letters, digits, and hyphens.")
	case z.Profile != "" && !azureNameRe.MatchString(z.Profile):
		return false, httpx.BadRequest("The certificate profile name is the name of a certificate profile in that account: letters, digits, and hyphens.")
	case z.TenantID != "" && !azureTenantRe.MatchString(z.TenantID):
		return false, httpx.BadRequest("The tenant ID is the directory (tenant) ID of your Microsoft Entra tenant, for example 72f988bf-86f1-41af-91ab-2d7cd011db47.")
	case z.ClientID != "" && !azureGUIDRe.MatchString(z.ClientID):
		return false, httpx.BadRequest("The client ID is the application (client) ID of the app registration, a GUID such as 1b730954-1685-4b74-9bfd-dac224a7b894.")
	case in.ClientSecret != nil && len(*in.ClientSecret) > 512:
		return false, httpx.BadRequest("The client secret is too long.")
	}
	return *z != before, nil
}

// hasAzureSecret reports whether a client secret is stored, without opening it.
func (m *module) hasAzureSecret(ctx context.Context) (bool, error) {
	var has bool
	err := m.a.DB.QueryRow(ctx, `select value_enc is not null and length(value_enc) > 0 from settings where key = $1`, azureSecretKey).Scan(&has)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	return has, err
}

// azureReadiness says why azure mode cannot sign yet, or "" when it can.
func azureReadiness(z azureSigningSettings, hasSecret bool) string {
	switch {
	case !z.complete():
		return "The Artifact Signing account is not set up. Enter the endpoint, account, certificate profile, tenant ID, and client ID below."
	case !hasSecret:
		return "The client secret of the app registration is missing. Enter it below."
	}
	return ""
}

// azureSigner returns a signer for the account with the given secret.
func azureSigner(z azureSigningSettings, secret string) (*signing.AzureSigner, error) {
	return signing.NewAzureSigner(signing.AzureConfig{Endpoint: z.Endpoint, Account: z.Account, Profile: z.Profile,
		TenantID: z.TenantID, ClientID: z.ClientID, ClientSecret: secret})
}

// savedAzureSigner returns a signer for the stored account, or a 409 that says what is missing.
func (m *module) savedAzureSigner(ctx context.Context, s signingSettings) (*signing.AzureSigner, error) {
	secret, err := m.a.GetSecret(ctx, azureSecretKey)
	if err != nil {
		return nil, err
	}
	if why := azureReadiness(s.Azure, secret != ""); why != "" {
		return nil, httpx.Conflict(why + " (Administration, Code signing)")
	}
	return azureSigner(s.Azure, secret)
}

// azureCertRecord is the certificate Artifact Signing signed with last, kept to show it and to name the
// publisher before a build carries its signature.
type azureCertRecord struct {
	Certificate []byte    `json:"certificate"` // DER (base64 in the JSON)
	SeenAt      time.Time `json:"seen_at"`
}

// rememberAzureCertificate keeps the certificate a signature was just made with, when it is new.
func (m *module) rememberAzureCertificate(ctx context.Context, c *x509.Certificate) {
	if c == nil {
		return
	}
	var prev azureCertRecord
	if _, err := m.a.GetSetting(ctx, azureCertificateKey, &prev); err == nil && string(prev.Certificate) == string(c.Raw) {
		return
	}
	if err := m.a.SetSetting(ctx, azureCertificateKey, azureCertRecord{Certificate: c.Raw, SeenAt: time.Now().UTC()}); err != nil {
		slog.Warn("keep the Artifact Signing certificate", "err", err)
		return
	}
	m.invalidateSigning()
}

// lastAzureCertificate is the certificate Artifact Signing signed with last, or nil.
func (m *module) lastAzureCertificate(ctx context.Context) (*x509.Certificate, time.Time, error) {
	var rec azureCertRecord
	found, err := m.a.GetSetting(ctx, azureCertificateKey, &rec)
	if err != nil || !found || len(rec.Certificate) == 0 {
		return nil, time.Time{}, err
	}
	c, err := x509.ParseCertificate(rec.Certificate)
	if err != nil {
		slog.Warn("the kept Artifact Signing certificate cannot be read", "err", err)
		return nil, time.Time{}, nil
	}
	return c, rec.SeenAt, nil
}

// azureView is the "azure" object of the settings view. The client secret is never part of it.
func azureView(z azureSigningSettings, hasSecret bool, cert *x509.Certificate, seenAt time.Time) map[string]any {
	var c any
	if cert != nil {
		info := signing.Describe(cert)
		c = map[string]any{"subject": info.Subject, "issuer": info.Issuer, "sha256": info.SHA256, "not_before": info.NotBefore,
			"not_after": info.NotAfter, "key": info.Key, "seen_at": seenAt}
	}
	return map[string]any{"endpoint": z.Endpoint, "account": z.Account, "profile": z.Profile, "tenant_id": z.TenantID,
		"client_id": z.ClientID, "has_client_secret": hasSecret, "certificate": c}
}

// POST /rmm/signing/azure/test (admin) {endpoint?, account?, profile?, tenant_id?, client_id?, client_secret?}:
// signs a throwaway digest with Artifact Signing and reports the certificate, or what Azure said. Fields that
// are left out (and an empty client secret) are taken from the saved settings, so the form can be tried
// before it is saved. Nothing is changed, except that the certificate is remembered when the saved settings
// were tested.
func (m *module) testAzureSigning(w http.ResponseWriter, r *http.Request) error {
	var in azureSettingsInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return err
	}
	z := s.Azure
	if _, err := in.apply(&z); err != nil {
		return err
	}
	secret := ""
	if in.ClientSecret != nil {
		secret = strings.TrimSpace(*in.ClientSecret)
	}
	usesSaved := z == s.Azure && secret == ""
	if secret == "" {
		if secret, err = m.a.GetSecret(ctx, azureSecretKey); err != nil {
			return err
		}
	}
	if why := azureReadiness(z, secret != ""); why != "" {
		return httpx.BadRequest(why)
	}
	signer, err := azureSigner(z, secret)
	if err != nil {
		return signingProblem(err)
	}
	digest := make([]byte, sha256.Size)
	_, _ = rand.Read(digest)
	start := time.Now()
	_, chain, err := signer.SignDigest(ctx, digest)
	took := time.Since(start).Round(100 * time.Millisecond)
	if err != nil {
		// Azure's refusals and problems with the settings are already sentences for the administrator; anything
		// else (no network, an unexpected answer) is logged and reported as not reaching the service.
		var p *signing.ProblemError
		var az *signing.AzureError
		problem := ""
		switch {
		case errors.As(err, &p):
			problem = p.Message
		case errors.As(err, &az):
			problem = az.Message
		case ctx.Err() != nil:
			return err
		default:
			slog.Warn("Artifact Signing test failed", "err", err)
			problem = "Artifact Signing could not be reached: " + err.Error()
		}
		m.a.Audit(r, "test", "settings", signingSettingKey, 0, "Tested Artifact Signing ("+z.Account+"/"+z.Profile+"): failed")
		httpx.OK(w, map[string]any{"ok": false, "problem": problem})
		return nil
	}
	leaf := chain[0]
	// The certificate is kept, and agents told, only when it is the one builds are signed with now.
	if usesSaved && s.Mode == "azure" {
		m.rememberAzureCertificate(ctx, leaf)
		m.signingChanged()
	}
	info := signing.Describe(leaf)
	m.a.Audit(r, "test", "settings", signingSettingKey, 0, "Tested Artifact Signing ("+z.Account+"/"+z.Profile+"): signed as "+info.Subject)
	issuers := make([]string, 0, len(chain)-1)
	for _, c := range chain[1:] {
		issuers = append(issuers, c.Subject.String())
	}
	httpx.OK(w, map[string]any{"ok": true, "subject": info.Subject, "issuer": info.Issuer, "not_before": info.NotBefore,
		"not_after": info.NotAfter, "sha256": info.SHA256, "chain": issuers, "seconds": took.Seconds()})
	return nil
}
