package rmm

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"kajigger/internal/signing"
)

func TestPolicyTrustsSigningCertificate(t *testing.T) {
	cfg := func(raw string) map[string]any {
		var m map[string]any
		if err := json.Unmarshal([]byte(raw), &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	for _, tc := range []struct {
		name string
		cfg  string
		def  bool
		want bool
	}{
		{"policy says yes", `{"agent": {"trust_signing_certificate": true}}`, false, true},
		{"policy says no", `{"agent": {"trust_signing_certificate": false}}`, true, false},
		{"policy silent, default on", `{"agent": {"heartbeat_seconds": 60}}`, true, true},
		{"policy silent, default off", `{"agent": {"heartbeat_seconds": 60}}`, false, false},
		{"no agent section", `{}`, true, true},
		{"null means not set", `{"agent": {"trust_signing_certificate": null}}`, true, true},
		{"a wrong type is ignored", `{"agent": {"trust_signing_certificate": "yes"}}`, false, false},
	} {
		if got := policyTrustsSigningCertificate(cfg(tc.cfg), tc.def); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// A child policy or a device override decides for its devices; the parent's value is the fallback.
func TestSigningTrustFollowsThePolicyChain(t *testing.T) {
	parent := map[string]any{"agent": map[string]any{"heartbeat_seconds": float64(60), "trust_signing_certificate": true}}
	child := map[string]any{"agent": map[string]any{"trust_signing_certificate": false}}
	merged := mergeConfig(parent, child)
	if policyTrustsSigningCertificate(merged, true) {
		t.Error("the child policy turned it off")
	}
	if agent := merged["agent"].(map[string]any); agent["heartbeat_seconds"] != float64(60) {
		t.Error("the rest of the agent section is inherited")
	}
	if !policyTrustsSigningCertificate(mergeConfig(parent, map[string]any{}), false) {
		t.Error("without a child value the parent's applies")
	}
}

func TestDefaultPoliciesTrustTheSigningCertificate(t *testing.T) {
	for name, raw := range map[string]string{"workstation": workstationPolicy, "server": serverPolicy} {
		var cfg map[string]any
		if err := json.Unmarshal([]byte(raw), &cfg); err != nil {
			t.Fatalf("%s policy: %v", name, err)
		}
		// The default is passed as false, so this only holds when the policy sets the key itself.
		if !policyTrustsSigningCertificate(cfg, false) {
			t.Errorf("the default %s policy must set agent.trust_signing_certificate to true", name)
		}
		if err := (&module{}).validatePolicyConfig(cfg); err != nil {
			t.Errorf("the default %s policy does not validate: %v", name, err)
		}
	}
	bad := map[string]any{"agent": map[string]any{"trust_signing_certificate": "yes"}}
	if err := (&module{}).validatePolicyConfig(bad); err == nil {
		t.Error("a trust_signing_certificate that is not true or false must be refused")
	}
}

// remote.package is marked signed only when the offered build carries a signature, so the policy version
// of devices offered an unsigned build does not change.
func TestRemotePackageSignedFlag(t *testing.T) {
	policy := remotePolicy{Enabled: true, Access: "prompt"}
	for _, signed := range []bool{false, true} {
		ri := &remoteInstance{Ready: true, Rendezvous: "rdv.example.com:21116", Relay: "rdv.example.com:21117", Key: "k",
			packages: map[string]remotePackage{"remote/windows/x86_64": {Version: "1.5.3", SHA256: "abc", Signed: signed}}}
		sec := map[string]any{}
		applyRemoteSection(map[string]any{}, sec, policy, ri, "windows", "x86_64")
		pkg, _ := sec["package"].(map[string]any)
		if pkg == nil {
			t.Fatal("no package in the remote section")
		}
		_, present := pkg["signed"]
		if present != signed || (signed && pkg["signed"] != true) {
			t.Errorf("signed build %v: package = %v", signed, pkg)
		}
	}
}

// What agents are sent for a publisher: the documented keys and nothing internal.
func TestSigningPublisherJSON(t *testing.T) {
	b, err := json.Marshal([]signingPublisher{
		{Match: "certificate", SHA256: "ab12", Subject: "CN=Example MSP Code Signing", SubjectSHA256: "cd34", Certificate: "QUJD", SelfIssued: true, current: true, builds: 3},
		{Match: "subject", Subject: "CN=Example Inc,O=Example Inc,C=US", SubjectSHA256: "ef56", builds: 1},
		// A build recorded before the subject fingerprint was kept, whose file is gone: the field is left out.
		{Match: "subject", Subject: "CN=Old Record", builds: 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `[{"match":"certificate","sha256":"ab12","subject":"CN=Example MSP Code Signing","subject_sha256":"cd34","certificate":"QUJD","self_issued":true},` +
		`{"match":"subject","subject":"CN=Example Inc,O=Example Inc,C=US","subject_sha256":"ef56","self_issued":false},` +
		`{"match":"subject","subject":"CN=Old Record","self_issued":false}]`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

// The publisher list: the server's certificate first, then the signer of every active build, each with the
// SHA-256 of its certificate's raw subject.
func TestBuildSigningPublishers(t *testing.T) {
	now := time.Now()
	mk := func(name string, current bool) *signingCert {
		id, err := signing.Generate(name, "Example MSP", 1, now)
		if err != nil {
			t.Fatal(err)
		}
		return &signingCert{Info: signing.Describe(id.Certificate), DER: id.Certificate.Raw, Current: current, Source: "generated",
			SubjectSHA256: signing.SubjectFingerprint(id.Certificate)}
	}
	current, retired := mk("Current Signer", true), mk("Retired Signer", false)
	known := map[string]*signingCert{current.Info.SHA256: current, retired.Info.SHA256: retired}
	// The fingerprint is the SHA-256 of the subject as encoded in the certificate, in lowercase hex.
	parsed, err := x509.ParseCertificate(current.DER)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(parsed.RawSubject)
	if current.SubjectSHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("subject fingerprint = %s, want the SHA-256 of the raw subject", current.SubjectSHA256)
	}

	builds := []signedBuild{
		{ID: 1, SHA256: current.Info.SHA256, Subject: current.Info.Subject, SubjectSHA256: current.SubjectSHA256},
		{ID: 2, SHA256: current.Info.SHA256, Subject: current.Info.Subject}, // an older record without the fingerprint
		{ID: 3, SHA256: retired.Info.SHA256, Subject: retired.Info.Subject, SubjectSHA256: retired.SubjectSHA256},
		{ID: 4, SHA256: "aa01", Subject: "CN=Outside Publisher,O=Outside Inc", SubjectSHA256: "0f0f"},
		{ID: 5, SHA256: "aa02", Subject: "CN=Outside Publisher,O=Outside Inc", SubjectSHA256: "0f0f"}, // renewed certificate, same subject
		{ID: 6, SHA256: "aa03", Subject: "CN=Outside Publisher,O=Outside Inc", SubjectSHA256: "1e1e"}, // same text, another encoding
		{ID: 7, SHA256: "aa04", Subject: "CN=Old Record"},                                             // file gone, fingerprint unknown
		{ID: 8, SHA256: "aa05", Subject: "CN=Old Record"},
		{ID: 9, SHA256: "aa06"}, // nothing to match on
	}
	got := buildSigningPublishers("self_signed", current, nil, known, builds)
	type row struct {
		match, subject, subjectSHA, certSHA string
		current                             bool
		builds                              int
	}
	want := []row{
		{"certificate", current.Info.Subject, current.SubjectSHA256, current.Info.SHA256, true, 2},
		{"certificate", retired.Info.Subject, retired.SubjectSHA256, retired.Info.SHA256, false, 1},
		{"subject", "CN=Outside Publisher,O=Outside Inc", "0f0f", "", false, 2},
		{"subject", "CN=Outside Publisher,O=Outside Inc", "1e1e", "", false, 1},
		{"subject", "CN=Old Record", "", "", false, 2},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d publishers, want %d: %+v", len(got), len(want), got)
	}
	for i, w := range want {
		g := got[i]
		if (row{g.Match, g.Subject, g.SubjectSHA256, g.SHA256, g.current, g.builds}) != w {
			t.Errorf("publisher %d = %+v, want %+v", i, g, w)
		}
		if (g.Match == "certificate") != (g.Certificate != "") {
			t.Errorf("publisher %d: the certificate is sent for certificate matches only", i)
		}
	}
	// Every certificate publisher carries its subject fingerprint, so an agent never needs the name.
	for _, p := range got {
		if p.Match == "certificate" && len(p.SubjectSHA256) != 64 {
			t.Errorf("certificate publisher %s has subject_sha256 %q", p.Subject, p.SubjectSHA256)
		}
	}

	// In presigned mode the server's certificate is a publisher only while a build carries its signature.
	if got := buildSigningPublishers("presigned", current, nil, known, nil); len(got) != 0 {
		t.Errorf("presigned without builds: %+v", got)
	}
	if got := buildSigningPublishers("presigned", current, nil, known, builds[:1]); len(got) != 1 || got[0].SHA256 != current.Info.SHA256 || got[0].builds != 1 || got[0].current {
		t.Errorf("presigned with a build the server signed: %+v", got)
	}
	// No certificate and no builds: an empty list, never null, in what agents are sent.
	if b, _ := json.Marshal(buildSigningPublishers("self_signed", nil, nil, nil, nil)); string(b) != "[]" {
		t.Errorf("empty list marshals as %s", b)
	}
}

// In Artifact Signing mode the server's publisher is the subject of its Artifact Signing certificate, matched
// by subject and never pinned to one day's certificate, so builds signed on different days are one publisher.
// The certificate the server held before keeps being accepted while a build carries its signature, and is
// pinned again when the server goes back to it.
func TestBuildSigningPublishersAzure(t *testing.T) {
	now := time.Now()
	day := func() *x509.Certificate {
		id, err := signing.Generate("Example MSP LLC", "Example MSP LLC", 1, now)
		if err != nil {
			t.Fatal(err)
		}
		return id.Certificate
	}
	monday, tuesday := day(), day()
	if signing.SubjectFingerprint(monday) != signing.SubjectFingerprint(tuesday) || signing.Fingerprint(monday) == signing.Fingerprint(tuesday) {
		t.Fatal("the two days' certificates must share the subject and differ otherwise")
	}
	own, err := signing.Generate("Example MSP Code Signing", "Example MSP", 1, now)
	if err != nil {
		t.Fatal(err)
	}
	selfSigned := &signingCert{Info: signing.Describe(own.Certificate), DER: own.Certificate.Raw, Current: true, Source: "generated",
		SubjectSHA256: signing.SubjectFingerprint(own.Certificate)}
	known := map[string]*signingCert{selfSigned.Info.SHA256: selfSigned}
	signed := func(id int64, c *x509.Certificate) signedBuild {
		return signedBuild{ID: id, SHA256: signing.Fingerprint(c), Subject: signing.SubjectString(c), SubjectSHA256: signing.SubjectFingerprint(c)}
	}
	builds := []signedBuild{signed(1, monday), signed(2, tuesday), signed(3, own.Certificate)}

	got := buildSigningPublishers("azure", selfSigned, tuesday, known, builds)
	if len(got) != 2 {
		t.Fatalf("got %d publishers: %+v", len(got), got)
	}
	az, old := got[0], got[1]
	if az.Match != "subject" || !az.current || az.builds != 2 || az.SubjectSHA256 != signing.SubjectFingerprint(tuesday) ||
		az.Subject != signing.SubjectString(tuesday) || az.Certificate != "" || az.SHA256 != "" || az.SelfIssued {
		t.Errorf("Artifact Signing publisher = %+v", az)
	}
	if old.Match != "certificate" || old.current || old.builds != 1 || old.SHA256 != selfSigned.Info.SHA256 {
		t.Errorf("the earlier certificate = %+v", old)
	}
	b, _ := json.Marshal(az)
	if want := `{"match":"subject","subject":"` + signing.SubjectString(tuesday) + `","subject_sha256":"` + signing.SubjectFingerprint(tuesday) + `","self_issued":false}`; string(b) != want {
		t.Errorf("agents are sent %s, want %s", b, want)
	}

	// Before the first signature the subject is not known yet: only the builds' publishers.
	got = buildSigningPublishers("azure", selfSigned, nil, known, builds)
	if len(got) != 2 || got[0].Match != "subject" || got[0].current || got[0].builds != 2 || got[1].SHA256 != selfSigned.Info.SHA256 {
		t.Errorf("without a certificate yet: %+v", got)
	}
	// The self-signed certificate is not listed in azure mode unless a build carries its signature.
	if got := buildSigningPublishers("azure", selfSigned, tuesday, known, nil); len(got) != 1 || got[0].Match != "subject" {
		t.Errorf("no builds: %+v", got)
	}
	// Back to the built-in certificate: it is pinned and signs new builds; the Artifact Signing builds stay accepted.
	got = buildSigningPublishers("self_signed", selfSigned, tuesday, known, builds)
	if len(got) != 2 || got[0].Match != "certificate" || !got[0].current || got[1].Match != "subject" || got[1].current || got[1].builds != 2 {
		t.Errorf("after switching back: %+v", got)
	}
}

func TestNormalizeAzureEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://eus.codesigning.azure.net":   "https://eus.codesigning.azure.net",
		"https://WUS2.codesigning.azure.net/": "https://wus2.codesigning.azure.net",
		"weu.codesigning.azure.net":           "https://weu.codesigning.azure.net",
		" https://neu.codesigning.azure.net ": "https://neu.codesigning.azure.net",
		"":                                    "",
	} {
		if got, err := normalizeAzureEndpoint(in); err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	// The access token goes to this address, so nothing but an Artifact Signing endpoint is accepted.
	for _, in := range []string{
		"http://eus.codesigning.azure.net",
		"https://codesigning.azure.net",
		"https://evil.example.com",
		"https://eus.codesigning.azure.net.example.com",
		"https://a.b.codesigning.azure.net",
		"https://eus.codesigning.azure.net:8443",
		"https://eus.codesigning.azure.net/codesigningaccounts/x",
		"https://user@eus.codesigning.azure.net",
		"https://eus.codesigning.azure.net?x=1",
		"https://10.0.0.1",
	} {
		if _, err := normalizeAzureEndpoint(in); err == nil {
			t.Errorf("%q was accepted", in)
		}
	}
}

func TestAzureSettingsInput(t *testing.T) {
	str := func(s string) *string { return &s }
	z := azureSigningSettings{}
	in := azureSettingsInput{Endpoint: str("eus.codesigning.azure.net"), Account: str(" example-account "), Profile: str("example-profile"),
		TenantID: str("72f988bf-86f1-41af-91ab-2d7cd011db47"), ClientID: str("1b730954-1685-4b74-9bfd-dac224a7b894"), ClientSecret: str("s3cret")}
	changed, err := in.apply(&z)
	if err != nil || !changed || !z.complete() || z.Account != "example-account" || z.Endpoint != "https://eus.codesigning.azure.net" {
		t.Fatalf("changed %v, err %v, settings %+v", changed, err, z)
	}
	// The secret is not part of the settings, and sending it alone changes nothing else.
	if b, _ := json.Marshal(z); strings.Contains(string(b), "s3cret") {
		t.Error("the secret is in the settings JSON")
	}
	if changed, err := (&azureSettingsInput{ClientSecret: str("other")}).apply(&z); err != nil || changed {
		t.Errorf("secret only: changed %v, %v", changed, err)
	}
	// A tenant may be given by its domain name.
	if _, err := (&azureSettingsInput{TenantID: str("contoso.onmicrosoft.com")}).apply(&z); err != nil {
		t.Errorf("domain tenant: %v", err)
	}
	for name, bad := range map[string]azureSettingsInput{
		"account":     {Account: str("bad name/../x")},
		"profile":     {Profile: str("p")},
		"tenant":      {TenantID: str("not a tenant")},
		"client":      {ClientID: str("my-app")},
		"endpoint":    {Endpoint: str("https://example.com")},
		"long secret": {ClientSecret: str(strings.Repeat("x", 600))},
	} {
		zz := z
		if _, err := bad.apply(&zz); err == nil {
			t.Errorf("bad %s was accepted", name)
		}
	}
	if azureReadiness(z, false) == "" || azureReadiness(azureSigningSettings{}, true) == "" || azureReadiness(z, true) != "" {
		t.Error("readiness needs every field and the secret")
	}
}

// Artifact Signing always timestamps, with Microsoft's service first unless the list was changed.
func TestAzureTimestampDefaults(t *testing.T) {
	s := signingSettings{Mode: "azure", Timestamp: false, TimestampURLs: append([]string{}, defaultTimestampURLs...)}
	if !s.timestamped() {
		t.Error("azure mode must timestamp even when timestamps were turned off before")
	}
	if got := s.timestampURLs(); len(got) == 0 || got[0] != "http://timestamp.acs.microsoft.com" {
		t.Errorf("azure default list %v", got)
	}
	s.TimestampURLs = []string{"http://tsa.example.com"}
	if got := s.timestampURLs(); len(got) != 1 || got[0] != "http://tsa.example.com" {
		t.Errorf("a changed list is kept: %v", got)
	}
	s = signingSettings{Mode: "self_signed", Timestamp: false, TimestampURLs: append([]string{}, defaultTimestampURLs...)}
	if s.timestamped() || s.timestampURLs()[0] != defaultTimestampURLs[0] {
		t.Error("other modes are unchanged")
	}
}
