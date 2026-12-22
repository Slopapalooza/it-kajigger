package rmm

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"kajigger/internal/auth"
	"kajigger/internal/httpx"
	"kajigger/internal/signing"
)

// Code signing. Each instance signs the Windows programs it distributes (the agent, its tray helper, the
// ITKJ Remote module, and the viewer) with its own identity, and tells agents which publishers to accept.
// The contract is "Code signing" in docs/api/rmm.md and section 10 of docs/agent-protocol.md; the choices
// and their limits are explained in docs/remote-access.md.
//
// The signing itself (certificates, Authenticode, timestamps, Azure Artifact Signing) is in internal/signing.
// This file keeps the identity (certificate in signing_certificates, private key sealed with the vault, or the
// Artifact Signing account in the settings with its client secret sealed), decides when a build is signed, and
// builds the publisher list agents receive.

const (
	signingSettingKey = "signing" // the settings row
	signingStateTTL   = 10 * time.Second
	signingLockID     = 727276 // advisory lock: one server at a time changes the identity
	signingUploadMax  = 1 << 20
)

// defaultTimestampURLs are public RFC 3161 services run by code-signing certificate authorities. None needs
// an account; they are tried in order, each with a short time limit.
var defaultTimestampURLs = []string{"http://timestamp.digicert.com", "http://timestamp.sectigo.com", "http://timestamp.acs.microsoft.com"}

// azureTimestampURLs replace the standard list in Artifact Signing mode: Microsoft's own service first, as
// Microsoft recommends for Artifact Signing, then the others, since a signature without a timestamp is refused.
var azureTimestampURLs = []string{"http://timestamp.acs.microsoft.com", "http://timestamp.digicert.com", "http://timestamp.sectigo.com"}

var signingModes = map[string]bool{"self_signed": true, "uploaded": true, "presigned": true, "azure": true}

// signingDescriptions is the program name put into each component's signature (Windows shows it in the
// elevation prompt).
var signingDescriptions = map[string]string{"agent": "ITKJ Endpoint Agent", "tray": "ITKJ Tray Helper", "remote": "ITKJ Remote", "viewer": "ITKJ Remote Viewer",
	"support": "ITKJ Remote Support",
	"jit_broker": "ITKJ JIT Broker", "jit_ui": "ITKJ Admin Access", "jit_credprov": "ITKJ Temporary Technician Access",
	"jit_elevprov": "ITKJ Admin Access Request"}

// signingSettings is the "signing" setting.
type signingSettings struct {
	Mode           string   `json:"mode"`             // self_signed | uploaded | presigned | azure
	Timestamp      bool     `json:"timestamp"`        // ask a timestamp service when signing (always, in azure mode)
	TimestampURLs  []string `json:"timestamp_urls"`   // RFC 3161 services, tried in order
	TrustOnDevices bool     `json:"trust_on_devices"` // default for the policy key agent.trust_signing_certificate
	// Azure is the Artifact Signing account used in azure mode. Its client secret is a sealed setting of its
	// own (azureSecretKey), never part of this JSON.
	Azure azureSigningSettings `json:"azure"`
}

// timestamped reports whether signatures get a timestamp: always with Artifact Signing, whose certificates
// last about three days.
func (s signingSettings) timestamped() bool { return s.Timestamp || s.Mode == "azure" }

// timestampURLs are the services to ask. In azure mode an unchanged standard list puts Microsoft's first.
func (s signingSettings) timestampURLs() []string {
	if s.Mode == "azure" && slices.Equal(s.TimestampURLs, defaultTimestampURLs) {
		return append([]string{}, azureTimestampURLs...)
	}
	return s.TimestampURLs
}

// signingCert is one row of signing_certificates without its private key.
type signingCert struct {
	ID        int64
	Info      signing.CertInfo
	Source    string // generated | uploaded
	DER       []byte
	Current   bool
	HasKey    bool
	CreatedAt time.Time
	// SubjectSHA256 is the hex SHA-256 of the certificate's raw subject ("" if the stored DER cannot be read).
	SubjectSHA256 string
}

// signingPublisher is one publisher agents are told to accept (docs/agent-protocol.md section 10).
type signingPublisher struct {
	Match   string `json:"match"` // certificate | subject
	SHA256  string `json:"sha256,omitempty"`
	Subject string `json:"subject"` // for people; agents compare subject_sha256
	// SubjectSHA256 is the lowercase hex SHA-256 of the signer certificate's subject as encoded in the
	// certificate (raw DER), so an agent never compares name strings. It is only absent for a build that
	// was recorded before the value was kept and whose file is no longer there to read it from.
	SubjectSHA256 string `json:"subject_sha256,omitempty"`
	Certificate   string `json:"certificate,omitempty"` // base64 DER, for certificate matches
	SelfIssued    bool   `json:"self_issued"`

	current bool // the certificate the server signs with
	builds  int  // active builds signed by this publisher
}

// signingInstance is the instance-wide signing state.
type signingInstance struct {
	Settings   signingSettings
	Current    *signingCert // nil until a certificate exists
	Publishers []signingPublisher
	// List is Publishers signed with the list key (signing_list.go); nil when it could not be signed, in which
	// case agents that hold a pinned list keep theirs.
	List           *signedPublisherList
	ListProblem    string
	Ready          bool
	NotReadyReason string
}

// signingState caches the instance state briefly: it is consulted for every agent that connects.
type signingState struct {
	mu   sync.Mutex
	inst *signingInstance
	at   time.Time
	// gen counts invalidations: a state computed before one (from builds and certificates read before a change)
	// is not cached.
	gen uint64
}

func (m *module) invalidateSigning() {
	m.signing.mu.Lock()
	m.signing.inst = nil
	m.signing.gen++
	m.signing.mu.Unlock()
}

// signingChanged makes connected agents learn a new identity, mode, or publisher list without reconnecting.
func (m *module) signingChanged() {
	m.invalidateSigning()
	m.refreshSigning()
}

func (m *module) loadSigningSettings(ctx context.Context) (signingSettings, error) {
	s := signingSettings{Mode: "self_signed", Timestamp: true, TrustOnDevices: true}
	if _, err := m.a.GetSetting(ctx, signingSettingKey, &s); err != nil {
		return s, err
	}
	if !signingModes[s.Mode] {
		s.Mode = "self_signed"
	}
	if len(s.TimestampURLs) == 0 {
		s.TimestampURLs = append([]string{}, defaultTimestampURLs...)
	}
	return s, nil
}

const signingCertCols = `id, sha256, sha1, subject, issuer, not_before, not_after, self_issued, key_algorithm, source,
	certificate, current, key_enc is not null, created_at`

func scanSigningCert(row pgx.Row) (*signingCert, error) {
	c := &signingCert{}
	err := row.Scan(&c.ID, &c.Info.SHA256, &c.Info.SHA1, &c.Info.Subject, &c.Info.Issuer, &c.Info.NotBefore, &c.Info.NotAfter,
		&c.Info.SelfIssued, &c.Info.Key, &c.Source, &c.DER, &c.Current, &c.HasKey, &c.CreatedAt)
	if err != nil {
		return nil, err
	}
	c.Info.NotBefore, c.Info.NotAfter = c.Info.NotBefore.UTC(), c.Info.NotAfter.UTC()
	if cert, err := x509.ParseCertificate(c.DER); err == nil {
		c.SubjectSHA256 = signing.SubjectFingerprint(cert)
	}
	return c, nil
}

// signedBuild is the signer of one active published build, from the build's signature record.
type signedBuild struct {
	ID            int64
	StorageKey    string
	SHA256        string // the signer certificate
	Subject       string
	SubjectSHA256 string // "" on records made before it was kept, until it is read back from the file
}

// buildSigningPublishers lists what agents are told to accept: the certificate the server signs with, then
// the signer of every active build. In presigned mode the server does not sign, so its own certificate is
// only a publisher while a published build still carries its signature. In azure mode the server signs with
// Artifact Signing, whose certificate changes daily: its publisher is the subject of azure (the certificate it
// signed with last, nil before the first signature), never one day's certificate, and the stored certificate
// is only a publisher while a build carries its signature, as in presigned mode.
func buildSigningPublishers(mode string, current *signingCert, azure *x509.Certificate, known map[string]*signingCert, builds []signedBuild) []signingPublisher {
	out := []signingPublisher{}
	// The stored current certificate signs new builds only in the modes that sign with it.
	signsWithStored := mode == "self_signed" || mode == "uploaded"
	certificatePublisher := func(c *signingCert) signingPublisher {
		return signingPublisher{Match: "certificate", SHA256: c.Info.SHA256, Subject: c.Info.Subject, SubjectSHA256: c.SubjectSHA256,
			Certificate: base64.StdEncoding.EncodeToString(c.DER), SelfIssued: c.Info.SelfIssued, current: c.Current && signsWithStored}
	}
	index := map[string]int{}
	add := func(key string, p signingPublisher, n int) {
		if i, ok := index[key]; ok {
			out[i].builds += n
			return
		}
		p.builds = n
		index[key] = len(out)
		out = append(out, p)
	}
	switch {
	case mode == "azure" && azure != nil:
		// Keyed like the builds below, so the builds signed with any day's certificate count toward it.
		subjectSHA := signing.SubjectFingerprint(azure)
		add("s:"+subjectSHA, signingPublisher{Match: "subject", Subject: signing.SubjectString(azure), SubjectSHA256: subjectSHA, current: true}, 0)
	case current != nil && signsWithStored:
		add("c:"+current.Info.SHA256, certificatePublisher(current), 0)
	}
	for _, b := range builds {
		switch c := known[b.SHA256]; {
		case c != nil:
			// A certificate this server holds is pinned exactly, whether the server signed the build or the
			// same certificate signed it before upload.
			add("c:"+b.SHA256, certificatePublisher(c), 1)
		case b.SubjectSHA256 != "":
			// Anything else was signed elsewhere or with Artifact Signing: it is accepted by publisher (the
			// subject, compared by its fingerprint) and must chain to a root Windows already trusts.
			add("s:"+b.SubjectSHA256, signingPublisher{Match: "subject", Subject: b.Subject, SubjectSHA256: b.SubjectSHA256}, 1)
		case b.Subject != "":
			add("n:"+b.Subject, signingPublisher{Match: "subject", Subject: b.Subject}, 1)
		}
	}
	return out
}

// subjectFingerprintFromFile reads the subject fingerprint of a build's signer back from the stored file,
// for a record made before the value was kept. It answers "" when the file is gone, is no longer signed, or
// is signed by a different certificate than the record says.
func (m *module) subjectFingerprintFromFile(b signedBuild) string {
	f, err := os.Open(filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(b.StorageKey)))
	if err != nil {
		return ""
	}
	defer f.Close()
	info, err := signing.InspectSigner(f)
	if err != nil || !info.Signed || info.CertSHA256 != b.SHA256 {
		return ""
	}
	return info.SubjectSHA256
}

// signingInstance returns the instance state, at most signingStateTTL old.
func (m *module) signingInstance(ctx context.Context) (*signingInstance, error) {
	m.signing.mu.Lock()
	if inst := m.signing.inst; inst != nil && time.Since(m.signing.at) < signingStateTTL {
		m.signing.mu.Unlock()
		return inst, nil
	}
	m.signing.mu.Unlock()
	// A newer list signed while this one was being worked out (another request, or another server) means the
	// builds read here may be out of date: read them again rather than sign the older publishers as a newer list.
	for try := 0; ; try++ {
		si, err := m.computeSigningInstance(ctx)
		if errors.Is(err, errStaleList) && try < 3 {
			continue
		}
		return si, err
	}
}

func (m *module) computeSigningInstance(ctx context.Context) (*signingInstance, error) {
	m.signing.mu.Lock()
	gen := m.signing.gen
	m.signing.mu.Unlock()
	var since time.Time
	if err := m.a.DB.QueryRow(ctx, `select now()`).Scan(&since); err != nil {
		return nil, err
	}

	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return nil, err
	}
	si := &signingInstance{Settings: s, Publishers: []signingPublisher{}}
	rows, err := m.a.DB.Query(ctx, `select `+signingCertCols+` from signing_certificates order by current desc, created_at desc`)
	if err != nil {
		return nil, err
	}
	known := map[string]*signingCert{}
	for rows.Next() {
		c, err := scanSigningCert(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		known[c.Info.SHA256] = c
		if c.Current {
			si.Current = c
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}

	signers, err := m.a.DB.Query(ctx, `select id, storage_key, coalesce(signature->>'sha256', ''), coalesce(signature->>'subject', ''),
			coalesce(signature->>'subject_sha256', '')
		from agent_releases where active and signature->>'signed' = 'true' order by 4, 3, id`)
	if err != nil {
		return nil, err
	}
	var builds []signedBuild
	for signers.Next() {
		var b signedBuild
		if err := signers.Scan(&b.ID, &b.StorageKey, &b.SHA256, &b.Subject, &b.SubjectSHA256); err != nil {
			signers.Close()
			return nil, err
		}
		builds = append(builds, b)
	}
	signers.Close()
	if err := signers.Err(); err != nil {
		return nil, err
	}
	for i := range builds {
		b := &builds[i]
		if b.SubjectSHA256 != "" || known[b.SHA256] != nil {
			continue
		}
		// Recorded before the subject fingerprint was kept: read it from the file once and keep it with
		// the record. Without the file the publisher is listed by name only.
		if b.SubjectSHA256 = m.subjectFingerprintFromFile(*b); b.SubjectSHA256 != "" {
			if _, err := m.a.DB.Exec(ctx, `update agent_releases set signature = signature || jsonb_build_object('subject_sha256', $2::text)
				where id = $1 and signature->>'sha256' = $3 and signature->>'subject_sha256' is null`, b.ID, b.SubjectSHA256, b.SHA256); err != nil {
				slog.Warn("keep a build's subject fingerprint", "release", b.ID, "err", err)
			}
		}
	}
	var azureCert *x509.Certificate
	hasAzureSecret := false
	if s.Mode == "azure" {
		if azureCert, _, err = m.lastAzureCertificate(ctx); err != nil {
			return nil, err
		}
		if hasAzureSecret, err = m.hasAzureSecret(ctx); err != nil {
			return nil, err
		}
	}
	si.Publishers = buildSigningPublishers(s.Mode, si.Current, azureCert, known, builds)
	if si.List, err = m.signedList(ctx, si.Publishers, since); errors.Is(err, errStaleList) {
		return nil, err
	} else if err != nil {
		slog.Error("sign the publisher list", "err", err)
		si.List = nil
		si.ListProblem = "The publisher list could not be signed, so devices keep the list they have. Check the server log; if the list key cannot be opened anymore, replace it (devices then need the agent installed again)."
	}

	now := time.Now()
	cur := si.Current
	switch {
	case s.Mode == "presigned":
		si.Ready = true
	case s.Mode == "azure":
		si.NotReadyReason = azureReadiness(s.Azure, hasAzureSecret)
		si.Ready = si.NotReadyReason == ""
	case s.Mode == "uploaded" && (cur == nil || cur.Source != "uploaded" || !cur.HasKey):
		si.NotReadyReason = "No certificate has been uploaded. Upload a certificate and its private key, or choose another way to sign."
	case cur == nil:
		si.Ready = true // self_signed: the certificate is created when the first build is published
	case !cur.HasKey:
		si.NotReadyReason = "The private key of the signing certificate is missing. Create a new certificate or upload one."
	case now.After(cur.Info.NotAfter):
		si.NotReadyReason = "The signing certificate expired on " + cur.Info.NotAfter.Format("January 2, 2006") + ". Create a new certificate or upload one."
	case now.Before(cur.Info.NotBefore):
		si.NotReadyReason = "The signing certificate is not valid until " + cur.Info.NotBefore.Format("January 2, 2006") + "."
	default:
		si.Ready = true
	}

	m.signing.mu.Lock()
	if m.signing.gen == gen {
		m.signing.inst, m.signing.at = si, time.Now()
	}
	m.signing.mu.Unlock()
	return si, nil
}

// ---------------------------------------------------------------- the identity

var errSigningIdentityExists = errors.New("a signing certificate already exists")

// storeSigningIdentity makes id the current identity: the previous certificate is retired (its private key
// is erased; the certificate stays while builds signed with it are published) and the new key is sealed.
// With onlyIfNone it does nothing and returns errSigningIdentityExists when a current certificate exists,
// which is how two servers sharing a database agree on one built-in certificate.
func (m *module) storeSigningIdentity(ctx context.Context, id *signing.Identity, source string, userID *int64, onlyIfNone bool) error {
	keyPEM, err := id.KeyPEM()
	if err != nil {
		return err
	}
	sealed, err := m.a.Vault.Seal(keyPEM)
	if err != nil {
		return err
	}
	chain := make([][]byte, 0, len(id.Chain))
	for _, c := range id.Chain {
		chain = append(chain, c.Raw)
	}
	info := signing.Describe(id.Certificate)
	return pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, int64(signingLockID)); err != nil {
			return err
		}
		if onlyIfNone {
			var exists bool
			if err := tx.QueryRow(ctx, `select exists(select 1 from signing_certificates where current)`).Scan(&exists); err != nil {
				return err
			}
			if exists {
				return errSigningIdentityExists
			}
		}
		if _, err := tx.Exec(ctx, `update signing_certificates set current = false, key_enc = null, retired_at = now() where current`); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `insert into signing_certificates(sha256, sha1, subject, issuer, not_before, not_after, self_issued, key_algorithm,
				source, certificate, chain, key_enc, current, created_by)
			values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,true,nullif($13::bigint, 0))
			on conflict (sha256) do update set source = excluded.source, chain = excluded.chain, key_enc = excluded.key_enc,
				current = true, retired_at = null, created_at = now(), created_by = excluded.created_by`,
			info.SHA256, info.SHA1, info.Subject, info.Issuer, info.NotBefore, info.NotAfter, info.SelfIssued, info.Key,
			source, id.Certificate.Raw, chain, sealed, userID) // user 0 is the server itself, which has no row in users
		return err
	})
}

// newSelfSigned creates a self-signed identity and makes it current. Empty names default to the company
// name from the settings.
func (m *module) newSelfSigned(ctx context.Context, commonName, organization string, years int, userID *int64, onlyIfNone bool) (*signing.Identity, error) {
	commonName, organization = strings.TrimSpace(commonName), strings.TrimSpace(organization)
	if commonName == "" || organization == "" {
		var company struct {
			Name string `json:"name"`
		}
		_, _ = m.a.GetSetting(ctx, "company", &company)
		name := strings.TrimSpace(company.Name)
		name = strings.TrimSpace(truncate(name, 48)) // whole characters: a company name in another script stays valid
		if organization == "" {
			organization = name
		}
		if commonName == "" {
			commonName = strings.TrimSpace(nonEmpty(name, "IT-Kajigger") + " Code Signing")
		}
	}
	if years == 0 {
		years = 5
	}
	id, err := signing.Generate(commonName, organization, years, time.Now())
	if err != nil {
		return nil, signingProblem(err)
	}
	if err := m.storeSigningIdentity(ctx, id, "generated", userID, onlyIfNone); err != nil {
		return nil, err
	}
	m.invalidateSigning()
	slog.Info("created a self-signed code-signing certificate", "subject", signing.SubjectString(id.Certificate), "sha256", signing.Fingerprint(id.Certificate))
	return id, nil
}

// signingProblem turns a problem with a certificate or a file into a 400 with its sentence, and a refusal
// from Artifact Signing or a missing timestamp that was required into a 409 with its sentence; anything else
// stays an internal error.
func signingProblem(err error) error {
	var p *signing.ProblemError
	var az *signing.AzureError
	var ts *signing.TimestampError
	switch {
	case errors.As(err, &p):
		return httpx.BadRequest(p.Message)
	case errors.As(err, &az):
		return httpx.Conflict(az.Error())
	case errors.As(err, &ts):
		return httpx.Conflict(ts.Message + " Publish the build again in a few minutes, or add another timestamp service under Administration, Code signing.")
	}
	return err
}

// signingIdentity returns the identity the server signs with, creating the built-in self-signed certificate
// on first use. created reports that it was just made.
func (m *module) signingIdentity(ctx context.Context, userID *int64) (id *signing.Identity, created bool, err error) {
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return nil, false, err
	}
	switch s.Mode {
	case "presigned":
		return nil, false, httpx.Conflict("This server is set to accept only builds you sign yourself, so it does not sign. Change that under Administration, Code signing.")
	case "azure":
		return nil, false, httpx.Conflict("This server signs with Azure Artifact Signing, which keeps the key; there is no local certificate to sign with.")
	}
	load := func() (*signing.Identity, string, error) {
		var der, sealed []byte
		var chain [][]byte
		var source string
		err := m.a.DB.QueryRow(ctx, `select certificate, chain, key_enc, source from signing_certificates where current`).Scan(&der, &chain, &sealed, &source)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		if len(sealed) == 0 {
			return nil, source, httpx.Conflict("The private key of the signing certificate is missing. Create a new certificate or upload one under Administration, Code signing.")
		}
		keyPEM, err := m.a.Vault.Open(sealed)
		if err != nil {
			return nil, source, err
		}
		id, err := signing.Restore(der, chain, keyPEM)
		return id, source, err
	}
	id, source, err := load()
	if err != nil {
		return nil, false, err
	}
	if s.Mode == "uploaded" && (id == nil || source != "uploaded") {
		return nil, false, httpx.Conflict("No certificate has been uploaded yet. Upload a certificate and its private key under Administration, Code signing, or choose the built-in certificate.")
	}
	if id == nil {
		id, err = m.newSelfSigned(ctx, "", "", 0, userID, true)
		switch {
		case errors.Is(err, errSigningIdentityExists): // another server made it a moment ago
			if id, _, err = load(); err != nil {
				return nil, false, err
			}
			if id == nil {
				return nil, false, errors.New("the signing certificate could not be loaded")
			}
		case err != nil:
			return nil, false, err
		default:
			created = true
		}
	}
	if err := id.Check(time.Now()); err != nil {
		var p *signing.ProblemError
		if errors.As(err, &p) {
			return nil, false, httpx.Conflict(p.Message + " Create a new certificate or upload one under Administration, Code signing.")
		}
		return nil, false, err
	}
	return id, created, nil
}

// pruneSigningCertificates forgets earlier certificates that no published build is signed with anymore.
func (m *module) pruneSigningCertificates(ctx context.Context) {
	// A day's grace keeps a certificate that a signing still in progress loaded just before it was replaced: that
	// build records the certificate only when it finishes, and must still find it among the publishers.
	if _, err := m.a.DB.Exec(ctx, `delete from signing_certificates c where not c.current
		and coalesce(c.retired_at, c.created_at) < now() - interval '1 day'
		and not exists (select 1 from agent_releases r where r.signature->>'sha256' = c.sha256)`); err != nil {
		slog.Warn("prune signing certificates", "err", err)
	}
}

// ---------------------------------------------------------------- signing builds

// unsignedSignature is what a build that carries no signature records.
func unsignedSignature() map[string]any { return map[string]any{"signed": false} }

// uploadedSignature describes a signature that was already on the file when it arrived.
func uploadedSignature(info *signing.Info) map[string]any {
	sig := map[string]any{"signed": true, "source": "upload", "subject": info.Subject, "sha256": info.CertSHA256,
		"subject_sha256": info.SubjectSHA256, "timestamped": info.Timestamped, "signed_at": nil}
	if info.Timestamped {
		sig["signed_at"] = info.SigningTime
	}
	return sig
}

// inspectBuild reads the signature state of a stored or uploaded file.
func inspectBuild(path string) (*signing.Info, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := signing.Inspect(f)
	if err != nil {
		return nil, signingProblem(err)
	}
	return info, nil
}

// signBuild signs the file at src into dst with the current identity and returns the signature record and,
// when something is worth telling the administrator (no timestamp service answered, the certificate was
// just created), a note in complete sentences. replace is only true for a build this server signed before;
// resign then lists the programs inside it that this server signed (from its signature record).
func (m *module) signBuild(r *http.Request, src, dst, component string, replace bool, resign []string) (map[string]any, string, error) {
	ctx := r.Context()
	var userID *int64
	if u := auth.From(ctx); u != nil {
		userID = &u.ID
	}
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return nil, "", err
	}
	opts := signing.SignOptions{Description: signingDescriptions[component], ReplaceExisting: replace}
	if s.timestamped() {
		opts.TimestampURLs = s.timestampURLs()
	}
	var signer signing.Signer
	var notes []string
	if s.Mode == "azure" {
		az, err := m.savedAzureSigner(ctx, s)
		if err != nil {
			return nil, "", err
		}
		// The certificate is valid for about three days: without a timestamp the signature would stop verifying
		// then, so a build is refused rather than signed without one.
		signer, opts.RequireTimestamp = az, true
	} else {
		id, created, err := m.signingIdentity(ctx, userID)
		if err != nil {
			return nil, "", err
		}
		if created {
			info := signing.Describe(id.Certificate)
			m.a.Audit(r, "create", "signing_certificate", info.SHA256, 0, "Created the built-in code-signing certificate "+info.Subject+" on first use")
			notes = append(notes, "A self-signed code-signing certificate ("+info.Subject+") was created for this server.")
		}
		signer = id
	}
	// ITKJ Remote's setup files carry the program folder as a payload (client patch 0024): the programs
	// in it are signed first, so what ends up installed is signed too, and then the setup file itself.
	var programs *signing.PayloadResult
	// ITKJ Remote Support also gets this server's support address sealed into its payload (remote_support_seal.go).
	var sealed map[string][]byte
	var sealedURL string
	if component == "support" {
		if sealed, sealedURL, err = m.supportSeal(ctx); err != nil {
			return nil, "", err
		}
	}
	if component == "remote" || component == "viewer" || component == "support" {
		inner := dst + ".programs"
		defer os.Remove(inner)
		programs, err = signing.SignAppendedSealed(ctx, src, inner, signer, opts, resign, sealed)
		switch {
		case errors.Is(err, signing.ErrNoPayload) && component == "support":
			return nil, "", httpx.BadRequest("This file is not an ITKJ Remote Support setup file: it carries no program folder for the server to write its address into.")
		case errors.Is(err, signing.ErrNoPayload):
			programs = nil // a build without the patch: only the setup file is signed
		case err != nil:
			return nil, "", signingProblem(err)
		default:
			src, opts.ReplaceExisting = inner, false // the payload step took the old outer signature off
			if n := len(programs.Skipped); n > 0 {
				what := fmt.Sprintf("%d programs", n)
				if n == 1 {
					what = "1 program"
				}
				notes = append(notes, what+" inside the setup file could not be signed and stay unsigned: "+strings.Join(programs.Skipped, ", ")+".")
			}
			if programs.TimestampProblem != "" {
				notes = append(notes, "Programs inside the setup file: "+programs.TimestampProblem+" The setup file itself was signed without a timestamp too.")
				opts.TimestampURLs = nil // the services just failed; the setup file is signed without asking them again
			}
		}
	}
	res, err := signing.SignPE(ctx, src, dst, signer, opts)
	switch {
	case errors.Is(err, signing.ErrNotPE):
		return nil, "", httpx.BadRequest("This file is not a Windows program (.exe or .dll), so it cannot be signed.")
	case errors.Is(err, signing.ErrAlreadySigned):
		return nil, "", httpx.Conflict("This build arrived already signed and is kept as it is.")
	case err != nil:
		if p := signingProblem(err); p != err {
			return nil, "", p
		}
		return nil, "", fmt.Errorf("sign build: %w", err)
	}
	if res.TimestampProblem != "" {
		slog.Warn("build signed without a timestamp", "component", component, "problem", res.TimestampProblem)
		notes = append(notes, res.TimestampProblem)
	}
	// The record names the certificate the signature was actually made with: with Artifact Signing that is
	// only known now, and it changes from day to day.
	info := signing.Describe(res.Certificate)
	if s.Mode == "azure" {
		m.rememberAzureCertificate(ctx, res.Certificate)
	}
	sig := map[string]any{"signed": true, "source": "server", "subject": info.Subject, "sha256": info.SHA256,
		"subject_sha256": signing.SubjectFingerprint(res.Certificate), "timestamped": res.Timestamped, "signed_at": time.Now().UTC()}
	if programs != nil {
		// The programs this server signed inside the setup file (signed again by "Sign again"), and the
		// ones that arrived signed by their own publisher.
		sig["programs"] = nonNil(programs.Signed)
		sig["programs_kept"] = nonNil(programs.Kept)
	}
	if sealedURL != "" {
		sig["sealed"] = map[string]any{"support_url": sealedURL}
	}
	return sig, strings.Join(notes, " "), nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// signedPrograms is the list of programs a server-made signature record says were signed inside the file.
func signedPrograms(raw []byte) []string {
	var rec struct {
		Programs []string `json:"programs"`
	}
	_ = json.Unmarshal(raw, &rec)
	return rec.Programs
}

func fileSHA256(path string) (string, int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return hex.EncodeToString(h.Sum(nil)), n, nil
}

// POST /rmm/agent-releases/{id}/sign (admin): signs, or signs again, one published build.
func (m *module) signRelease(w http.ResponseWriter, r *http.Request) error {
	id, err := httpx.ID(r, "id")
	if err != nil {
		return err
	}
	ctx := r.Context()
	var osName, component, version, key, recordedSum string
	var rawSig []byte
	err = m.a.DB.QueryRow(ctx, `select os, component, version, storage_key, sha256, signature from agent_releases where id = $1`, id).
		Scan(&osName, &component, &version, &key, &recordedSum, &rawSig)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("agent release")
	}
	if err != nil {
		return err
	}
	if osName != "windows" {
		return httpx.BadRequest("Only Windows builds are signed.")
	}
	var recorded struct {
		Signed bool   `json:"signed"`
		Source string `json:"source"`
	}
	_ = json.Unmarshal(rawSig, &recorded)
	if recorded.Signed && recorded.Source == "upload" {
		return httpx.Conflict("This build arrived already signed and is kept as it is.")
	}
	path := filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(key))
	// Sign only the bytes that were published: a stored file someone changed afterwards must not get a fresh
	// signature that agents would then trust.
	if sum, _, err := fileSHA256(path); errors.Is(err, os.ErrNotExist) {
		return httpx.NotFound("agent build file")
	} else if err != nil {
		return err
	} else if !strings.EqualFold(sum, recordedSum) {
		return httpx.Conflict("The stored build file does not match the checksum recorded when it was published, so it is not signed. Upload the build again.")
	}
	info, err := inspectBuild(path)
	if errors.Is(err, os.ErrNotExist) {
		return httpx.NotFound("agent build file")
	}
	if err != nil {
		return err
	}
	if !info.PE {
		return httpx.BadRequest("This file is not a Windows program (.exe or .dll), so it cannot be signed.")
	}
	if info.Signed && !(recorded.Signed && recorded.Source == "server") {
		// Published before signatures were recorded, and already signed then: note it and leave the file alone.
		if info.DigestOK {
			sig := uploadedSignature(info)
			if _, err := m.a.DB.Exec(ctx, `update agent_releases set signature = $2::text::jsonb where id = $1`, id, jsonText(sig)); err != nil {
				return err
			}
			// Its signer joins the publishers agents accept, so this is recorded although the answer is a refusal.
			m.a.Audit(r, "update", "agent_release", id, 0, fmt.Sprintf("Recorded the signature the build already carried (%v)", sig["subject"]))
			m.signingChanged()
		}
		return httpx.Conflict("This build arrived already signed and is kept as it is.")
	}
	// A temp file of this request's own: two "Sign again" requests for one build (a double click) must not write
	// into the same file, or the served file would stop matching its recorded checksum.
	tf, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".signing-*")
	if err != nil {
		return err
	}
	tmp := tf.Name()
	tf.Close()
	defer os.Remove(tmp)
	sig, note, err := m.signBuild(r, path, tmp, component, info.Signed, signedPrograms(rawSig))
	if err != nil {
		return err
	}
	sum, size, err := fileSHA256(tmp)
	if err != nil {
		return err
	}
	// The signed file gets a name of its own, and the row is switched to it in one statement. Until then
	// the old file and its checksum are served together, so an agent never downloads the new file against
	// the old checksum (or the other way around). The old file goes once nothing points to it.
	newKey := strings.TrimSuffix(filepath.Base(key), ".bin") + fmt.Sprintf(".s%d.bin", time.Now().UnixNano())
	newPath := filepath.Join(m.a.Cfg.DataDir, "agents", newKey)
	if err := os.Rename(tmp, newPath); err != nil {
		return err
	}
	tag, err := m.a.DB.Exec(ctx, `update agent_releases set storage_key = $2, sha256 = $3, size = $4, signature = $5::text::jsonb
		where id = $1 and storage_key = $6`, id, newKey, sum, size, jsonText(sig), key)
	if err != nil || tag.RowsAffected() == 0 {
		os.Remove(newPath)
		if err == nil {
			err = httpx.Conflict("The build was replaced while it was being signed. Try again.")
		}
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Warn("remove the build file a signed copy replaced", "file", path, "err", err)
	}
	m.a.Audit(r, "sign", "agent_release", id, 0, fmt.Sprintf("Signed %s %s as %v", component, version, sig["subject"]))
	m.pruneSigningCertificates(ctx)
	if component == "remote" || component == "viewer" {
		m.remoteSettingsChanged() // the package's checksum is part of the policy agents are sent
	}
	if component == "support" {
		m.invalidateRemote() // the support page offers the newly sealed file
	}
	if isJitComponent(component) {
		m.jitBuildsChanged() // so are the JIT module's checksums
	}
	m.signingChanged()
	row, err := m.a.QueryMap(ctx, `select `+releaseCols+` from agent_releases where id = $1`, id)
	if err != nil {
		return err
	}
	if note != "" {
		row["signing_note"] = note
	}
	httpx.OK(w, row)
	return nil
}

func jsonText(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// ---------------------------------------------------------------- settings API

func (m *module) signingView(ctx context.Context) (map[string]any, error) {
	m.invalidateSigning() // the settings page shows the current state, not a cached one
	si, err := m.signingInstance(ctx)
	if err != nil {
		return nil, err
	}
	var cert any
	if c := si.Current; c != nil {
		cert = map[string]any{"subject": c.Info.Subject, "issuer": c.Info.Issuer, "sha256": c.Info.SHA256, "sha1": c.Info.SHA1,
			"not_before": c.Info.NotBefore, "not_after": c.Info.NotAfter, "self_issued": c.Info.SelfIssued, "key": c.Info.Key,
			"source": c.Source, "created_at": c.CreatedAt}
	}
	publishers := make([]map[string]any, 0, len(si.Publishers))
	for _, p := range si.Publishers {
		row := map[string]any{"match": p.Match, "subject": p.Subject, "self_issued": p.SelfIssued, "current": p.current, "builds": p.builds}
		if p.SubjectSHA256 != "" {
			row["subject_sha256"] = p.SubjectSHA256
		}
		if p.Match == "certificate" {
			row["sha256"], row["certificate"] = p.SHA256, p.Certificate
		}
		publishers = append(publishers, row)
	}
	var reason any
	if !si.Ready {
		reason = si.NotReadyReason
	}
	s := si.Settings
	hasSecret, err := m.hasAzureSecret(ctx)
	if err != nil {
		return nil, err
	}
	azureCert, seenAt, err := m.lastAzureCertificate(ctx)
	if err != nil {
		return nil, err
	}
	return map[string]any{"mode": s.Mode, "certificate": cert, "timestamp": s.timestamped(), "timestamp_urls": s.timestampURLs(),
		"trust_on_devices": s.TrustOnDevices, "publishers": publishers, "ready": si.Ready, "not_ready_reason": reason,
		"list": signingListView(si), "azure": azureView(s.Azure, hasSecret, azureCert, seenAt)}, nil
}

// signingListView describes the signed publisher list for the settings page.
func signingListView(si *signingInstance) map[string]any {
	if si.List == nil {
		return map[string]any{"signed": false, "problem": si.ListProblem}
	}
	return map[string]any{"signed": true, "seq": si.List.Seq, "key_sha256": signingListKeyFingerprint(si.List.Key)}
}

// POST /rmm/signing/list-key/replace (admin): makes a new list key. Only for a key that cannot be used anymore:
// every device that pinned the old key refuses lists signed with the new one until the agent is installed
// over itself with an enrollment token.
func (m *module) replaceSigningListKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	if !in.Confirm {
		return httpx.BadRequest("Replacing the publisher list key makes every installed agent refuse new publisher lists until it is installed again. Send confirm: true to go ahead.")
	}
	ctx := r.Context()
	err := pgx.BeginFunc(ctx, m.a.DB, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `select pg_advisory_xact_lock($1)`, int64(signingListLockID)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `update signing_list_keys set current = false where current`)
		return err
	})
	if err != nil {
		return err
	}
	m.a.Audit(r, "update", "settings", signingSettingKey, 0, "Replaced the publisher list key; installed agents keep their publishers until the agent is installed again")
	m.signingChanged()
	return m.writeSigningView(w, r)
}

func (m *module) writeSigningView(w http.ResponseWriter, r *http.Request) error {
	v, err := m.signingView(r.Context())
	if err != nil {
		return err
	}
	// Timestamp service addresses are an administrator's setting (and may carry an access token), and so is
	// the Artifact Signing account; others see only the certificate it signs with.
	if u := auth.From(r.Context()); u == nil || !u.IsAdmin() {
		delete(v, "timestamp_urls")
		if az, ok := v["azure"].(map[string]any); ok {
			v["azure"] = map[string]any{"certificate": az["certificate"]}
		}
	}
	httpx.OK(w, v)
	return nil
}

// GET /rmm/signing
func (m *module) getSigning(w http.ResponseWriter, r *http.Request) error {
	return m.writeSigningView(w, r)
}

// PUT /rmm/signing (admin): only the fields that are sent change.
func (m *module) putSigning(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Mode           *string             `json:"mode"`
		Timestamp      *bool               `json:"timestamp"`
		TimestampURLs  *[]string           `json:"timestamp_urls"`
		TrustOnDevices *bool               `json:"trust_on_devices"`
		Azure          *azureSettingsInput `json:"azure"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return err
	}
	var changed []string
	// The Artifact Signing account first, so it can be entered and switched to in one request.
	newSecret, accountChanged := "", false
	if in.Azure != nil {
		if accountChanged, err = in.Azure.apply(&s.Azure); err != nil {
			return err
		}
		if accountChanged {
			changed = append(changed, "Artifact Signing account "+s.Azure.Account+", certificate profile "+s.Azure.Profile)
		}
		if in.Azure.ClientSecret != nil {
			newSecret = strings.TrimSpace(*in.Azure.ClientSecret)
		}
	}
	if in.Mode != nil && *in.Mode != s.Mode {
		if !signingModes[*in.Mode] {
			return httpx.BadRequest("mode must be self_signed, uploaded, presigned, or azure")
		}
		var source *string
		if err := m.a.DB.QueryRow(ctx, `select source from signing_certificates where current`).Scan(&source); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		switch {
		case *in.Mode == "uploaded" && (source == nil || *source != "uploaded"):
			return httpx.BadRequest("Upload the certificate and its private key first; that also switches to this mode.")
		case *in.Mode == "self_signed" && source != nil && *source != "generated":
			return httpx.BadRequest("The current certificate was uploaded. Create a new self-signed certificate to switch back to the built-in one.")
		case *in.Mode == "azure":
			hasSecret := newSecret != ""
			if !hasSecret {
				if hasSecret, err = m.hasAzureSecret(ctx); err != nil {
					return err
				}
			}
			if why := azureReadiness(s.Azure, hasSecret); why != "" {
				return httpx.BadRequest(why)
			}
		}
		s.Mode = *in.Mode
		changed = append(changed, "mode "+s.Mode)
	}
	if s.Mode == "azure" && in.Azure != nil {
		// Signing with Artifact Signing: a change to the account must leave it complete, or every later build
		// would be refused.
		hasSecret := newSecret != ""
		if !hasSecret {
			if hasSecret, err = m.hasAzureSecret(ctx); err != nil {
				return err
			}
		}
		if why := azureReadiness(s.Azure, hasSecret); why != "" {
			return httpx.BadRequest(why)
		}
	}
	if in.Timestamp != nil && !*in.Timestamp && s.Mode == "azure" {
		return httpx.BadRequest("Artifact Signing certificates are valid for about three days, so every signature needs a timestamp. It cannot be turned off in this mode.")
	}
	if in.Timestamp != nil && *in.Timestamp != s.Timestamp {
		s.Timestamp = *in.Timestamp
		changed = append(changed, map[bool]string{true: "timestamps on", false: "timestamps off"}[s.Timestamp])
	}
	if in.TimestampURLs != nil {
		urls := []string{}
		for _, u := range *in.TimestampURLs {
			if u = strings.TrimSpace(u); u == "" {
				continue
			}
			if len(u) > 300 || signing.CheckTimestampURL(u) != nil {
				return httpx.BadRequest("Each timestamp service must be an http or https address, for example http://timestamp.digicert.com.")
			}
			urls = append(urls, u)
		}
		if len(urls) > 8 {
			return httpx.BadRequest("At most 8 timestamp services can be listed.")
		}
		if len(urls) == 0 {
			urls = append(urls, defaultTimestampURLs...) // an empty list restores the defaults
		}
		if strings.Join(urls, "\n") != strings.Join(s.TimestampURLs, "\n") {
			s.TimestampURLs = urls
			changed = append(changed, "timestamp services")
		}
	}
	if in.TrustOnDevices != nil && *in.TrustOnDevices != s.TrustOnDevices {
		s.TrustOnDevices = *in.TrustOnDevices
		changed = append(changed, map[bool]string{true: "certificate added to devices by default", false: "certificate not added to devices by default"}[s.TrustOnDevices])
	}
	if newSecret != "" {
		// Write only: the secret is sealed and never returned, logged, or put in the audit summary.
		if err := m.a.SetSecret(ctx, azureSecretKey, newSecret); err != nil {
			return err
		}
		changed = append(changed, "Artifact Signing client secret replaced")
	}
	if len(changed) > 0 {
		if err := m.a.SetSetting(ctx, signingSettingKey, s); err != nil {
			return err
		}
		if accountChanged {
			// The certificate seen last belongs to the account or profile that was replaced.
			if _, err := m.a.DB.Exec(ctx, `delete from settings where key = $1`, azureCertificateKey); err != nil {
				return err
			}
		}
		m.a.Audit(r, "update", "settings", signingSettingKey, 0, "Code signing settings changed: "+strings.Join(changed, ", "))
		m.signingChanged()
	}
	return m.writeSigningView(w, r)
}

// setSigningMode records the mode that goes with a newly created or uploaded certificate.
func (m *module) setSigningMode(ctx context.Context, mode string) error {
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return err
	}
	if s.Mode == mode {
		return nil
	}
	s.Mode = mode
	return m.a.SetSetting(ctx, signingSettingKey, s)
}

// POST /rmm/signing/generate (admin) {common_name?, organization?, years?}
func (m *module) generateSigning(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		CommonName   string `json:"common_name"`
		Organization string `json:"organization"`
		Years        *int   `json:"years"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	years := 5
	if in.Years != nil {
		if years = *in.Years; years < 1 || years > 10 {
			return httpx.BadRequest("years must be between 1 and 10")
		}
	}
	ctx := r.Context()
	uid := auth.From(ctx).ID
	id, err := m.newSelfSigned(ctx, in.CommonName, in.Organization, years, &uid, false)
	if err != nil {
		return err
	}
	if err := m.setSigningMode(ctx, "self_signed"); err != nil {
		return err
	}
	info := signing.Describe(id.Certificate)
	m.a.Audit(r, "create", "signing_certificate", info.SHA256, 0, "Created the self-signed code-signing certificate "+info.Subject+", valid until "+info.NotAfter.Format("2006-01-02"))
	m.pruneSigningCertificates(ctx)
	m.signingChanged()
	return m.writeSigningView(w, r)
}

// POST /rmm/signing/upload (admin, multipart: file, password?)
func (m *module) uploadSigning(w http.ResponseWriter, r *http.Request) error {
	r.Body = http.MaxBytesReader(w, r.Body, signingUploadMax+64<<10)
	if err := r.ParseMultipartForm(signingUploadMax); err != nil {
		return httpx.BadRequest("invalid upload (certificate files are limited to 1 MiB)")
	}
	defer r.MultipartForm.RemoveAll()
	f, _, err := r.FormFile("file")
	if err != nil {
		return httpx.BadRequest("file is required")
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, signingUploadMax+1))
	if err != nil {
		return err
	}
	if len(data) > signingUploadMax {
		return httpx.BadRequest("certificate files are limited to 1 MiB")
	}
	// The password is used once here and never stored, logged, or echoed.
	id, err := signing.Load(data, r.FormValue("password"))
	if err != nil {
		return signingProblem(err)
	}
	if err := id.Check(time.Now()); err != nil {
		return signingProblem(err)
	}
	ctx := r.Context()
	uid := auth.From(ctx).ID
	if err := m.storeSigningIdentity(ctx, id, "uploaded", &uid, false); err != nil {
		return err
	}
	if err := m.setSigningMode(ctx, "uploaded"); err != nil {
		return err
	}
	info := signing.Describe(id.Certificate)
	m.a.Audit(r, "upload", "signing_certificate", info.SHA256, 0, "Uploaded the code-signing certificate "+info.Subject+" (issued by "+info.Issuer+"), valid until "+info.NotAfter.Format("2006-01-02"))
	m.pruneSigningCertificates(ctx)
	m.signingChanged()
	return m.writeSigningView(w, r)
}

// GET /rmm/signing/certificate: the current certificate (public part only) as a .cer file.
func (m *module) downloadSigningCertificate(w http.ResponseWriter, r *http.Request) error {
	var der []byte
	err := m.a.DB.QueryRow(r.Context(), `select certificate from signing_certificates where current`).Scan(&der)
	if errors.Is(err, pgx.ErrNoRows) {
		return httpx.NotFound("signing certificate")
	}
	if err != nil {
		return err
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="itkj-code-signing.cer"`)
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(der)
	return nil
}

// ---------------------------------------------------------------- what agents are told

// signingFor builds the "signing" object for one agent: the instance's publishers, and whether this device
// adds self-issued certificates to its trusted stores. That comes from the device's effective policy
// (agent.trust_signing_certificate), falling back to the instance setting; a device that is not approved
// yet is never asked to change its certificate stores. False when any of it could not be read: the agent then keeps what
// it has.
func (m *module) signingFor(ctx context.Context, c *agentConn) (map[string]any, uint64, bool) {
	si, err := m.signingInstance(ctx)
	if err != nil {
		slog.Warn("code signing state unavailable", "err", err)
		return nil, 0, false
	}
	trust := false
	if c.approved {
		ep, err := m.cachedPolicy(ctx, c.deviceID)
		if err != nil {
			slog.Warn("resolve policy for code signing", "device", c.deviceID, "err", err)
			return nil, 0, false
		}
		trust = policyTrustsSigningCertificate(ep.Raw, si.Settings.TrustOnDevices)
	}
	body := signingBody(si, trust)
	b, _ := json.Marshal(body)
	h := fnv.New64a()
	h.Write(b)
	return body, h.Sum64() | 1, true // never 0, which means "nothing sent yet"
}

// signingBody is the "signing" object (section 10). publishers is the same list as the signed statement in
// list carries, for agents that do not check the signature yet.
func signingBody(si *signingInstance, installTrust bool) map[string]any {
	body := map[string]any{"install_trust": installTrust, "publishers": si.Publishers}
	if si.List != nil {
		body["list"] = si.List
	}
	return body
}

// signingForEnrollment is the "signing" object in the enrollment answer, so a new agent pins the list before
// it first connects. The device is not asked to change its certificate stores here; the welcome does that
// once the device's policy is known.
func (m *module) signingForEnrollment(ctx context.Context) map[string]any {
	si, err := m.signingInstance(ctx)
	if err != nil {
		slog.Warn("code signing state unavailable", "err", err)
		return nil
	}
	return signingBody(si, false)
}

// policyTrustsSigningCertificate reads agent.trust_signing_certificate from a merged policy config.
func policyTrustsSigningCertificate(cfg map[string]any, def bool) bool {
	agent, _ := cfg["agent"].(map[string]any)
	if v, ok := agent["trust_signing_certificate"].(bool); ok {
		return v
	}
	return def
}

// pushSigning sends the "signing" message when what this agent should know differs from what it was last
// sent on this connection. When that could not be read, the next heartbeat tries again.
func (m *module) pushSigning(ctx context.Context, c *agentConn) {
	body, ver, ok := m.signingFor(ctx, c)
	if !ok {
		c.signingVer.Store(0)
		return
	}
	if c.signingVer.Load() == ver {
		return
	}
	msg := map[string]any{"type": "signing"}
	for k, v := range body {
		msg[k] = v
	}
	if c.push(msg) {
		c.signingVer.Store(ver)
	}
}

// refreshSigning re-evaluates what every connected agent should know about signing.
func (m *module) refreshSigning() {
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		for _, c := range m.hub.all() {
			m.pushSigning(ctx, c)
		}
	}()
}
