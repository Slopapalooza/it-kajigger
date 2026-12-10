package signing

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
	"github.com/sassoftware/relic/v8/lib/x509tools"
)

// A Signer makes the RSA signature (PKCS #1 v1.5) over a SHA-256 digest and names the certificate it was made
// with. An *Identity signs with its own key; an *AzureSigner asks Azure Artifact Signing.
//
// This is not a crypto.Signer on purpose. A crypto.Signer must give its public key before it signs, and
// relic's PKCS #7 builder needs the whole certificate before it asks for the signature. Artifact Signing
// rotates its certificate daily and says which certificate it used only in the answer to a signing request,
// so the certificate here comes back together with the signature.
type Signer interface {
	// SignDigest signs digest (a SHA-256 hash) and returns the signature and the certificate chain it verifies
	// against: the signing certificate first, then the certificates that issued it.
	SignDigest(ctx context.Context, digest []byte) (signature []byte, chain []*x509.Certificate, err error)
}

// SignDigest signs with the identity's private key.
func (id *Identity) SignDigest(_ context.Context, digest []byte) ([]byte, []*x509.Certificate, error) {
	if id == nil || id.Certificate == nil || id.Key == nil {
		return nil, nil, errors.New("signing: no identity")
	}
	sig, err := rsa.SignPKCS1v15(rand.Reader, id.Key, crypto.SHA256, digest)
	if err != nil {
		return nil, nil, err
	}
	return sig, append([]*x509.Certificate{id.Certificate}, id.Chain...), nil
}

// signAuthenticode builds the Authenticode signature (a PKCS #7 SignedData over the SpcIndirectDataContent)
// for a digested PE image, asks the timestamper (if any) to countersign it, and returns the encoded signature
// with the certificate that made it.
//
// This does what relic's PEDigest.Sign does, with one difference: the certificate is filled in after the
// signature is made. That is sound because nothing the signature covers names the certificate. Authenticode
// signs the authenticated attributes (content type, message digest, statement type, and program name); the
// certificate set and the signer's issuer and serial number sit outside them. So one signing request is enough
// even when the certificate changes from one request to the next, and there is no window between learning the
// certificate and using it in which Artifact Signing could rotate it. A probe signature to learn the
// certificate first would cost a second signature per file and could still race a rotation.
//
// relic's own self-check (pkcs9.TimestampAndMarshal verifies the finished SignedData) then proves that the
// signature matches the certificate it came with, so a signer that returned the wrong certificate fails here
// instead of producing a file that would not verify.
//
// timestamped is false when a timestamper was given and errNoTimestamp came back; the signature is then
// finished without a timestamp and the caller decides whether that is acceptable.
func signAuthenticode(ctx context.Context, pd *authenticode.PEDigest, s Signer, params authenticode.OpusParams, ts pkcs9.Timestamper) (blob []byte, chain []*x509.Certificate, timestamped bool, err error) {
	if pd.Hash != crypto.SHA256 {
		return nil, nil, false, errors.New("signing: only SHA-256 digests are signed")
	}
	indirect, err := pd.GetIndirect()
	if err != nil {
		return nil, nil, false, err
	}
	content, err := pkcs7.NewContentInfo(authenticode.OidSpcIndirectDataContent, indirect)
	if err != nil {
		return nil, nil, false, err
	}
	inner, err := content.Bytes()
	if err != nil {
		return nil, nil, false, err
	}
	contentDigest := sha256.Sum256(inner)

	// The same authenticated attributes, in the same order, as relic's authenticode.signIndirect.
	var attrs pkcs7.AttributeList
	if err := attrs.Add(authenticode.OidSpcStatementType, authenticode.SpcSpStatementType{Type: authenticode.OidSpcIndividualPurpose}); err != nil {
		return nil, nil, false, err
	}
	var opus authenticode.SpcSpOpusInfo
	if params.Description != "" {
		opus.ProgramName = authenticode.NewSpcString(params.Description)
	}
	if params.URL != "" {
		opus.MoreInfo.URL = params.URL
	}
	if err := attrs.Add(authenticode.OidSpcSpOpusInfo, opus); err != nil {
		return nil, nil, false, err
	}
	if err := attrs.Add(pkcs7.OidAttributeContentType, content.ContentType); err != nil {
		return nil, nil, false, err
	}
	if err := attrs.Add(pkcs7.OidAttributeMessageDigest, contentDigest[:]); err != nil {
		return nil, nil, false, err
	}
	attrBytes, err := attrs.Bytes()
	if err != nil {
		return nil, nil, false, err
	}
	toSign := sha256.Sum256(attrBytes)

	sig, chain, err := s.SignDigest(ctx, toSign[:])
	if err != nil {
		return nil, nil, false, err
	}
	if len(chain) == 0 || chain[0] == nil {
		return nil, nil, false, errors.New("signing: the signer returned no certificate")
	}
	leaf := chain[0]
	if _, ok := leaf.PublicKey.(*rsa.PublicKey); !ok {
		return nil, nil, false, problem("The signing certificate does not have an RSA key. Windows code signing needs an RSA key.")
	}
	digestAlg, sigAlg, err := x509tools.PkixAlgorithms(leaf.PublicKey, crypto.SHA256)
	if err != nil {
		return nil, nil, false, fmt.Errorf("signing: %w", err)
	}
	certs := make(pkcs7.RawCertificates, len(chain))
	for i, c := range chain {
		certs[i] = asn1.RawValue{FullBytes: c.Raw}
	}
	psd := &pkcs7.ContentInfoSignedData{
		ContentType: pkcs7.OidSignedData,
		Content: pkcs7.SignedData{
			Version:                    1,
			DigestAlgorithmIdentifiers: []pkix.AlgorithmIdentifier{digestAlg},
			ContentInfo:                content,
			Certificates:               certs,
			SignerInfos: []pkcs7.SignerInfo{{
				Version:                   1,
				IssuerAndSerialNumber:     pkcs7.IssuerAndSerial{IssuerName: asn1.RawValue{FullBytes: leaf.RawIssuer}, SerialNumber: leaf.SerialNumber},
				DigestAlgorithm:           digestAlg,
				DigestEncryptionAlgorithm: sigAlg,
				AuthenticatedAttributes:   attrs,
				EncryptedDigest:           sig,
			}},
		},
	}
	timestamped = ts != nil
	out, err := pkcs9.TimestampAndMarshal(ctx, psd, ts, true)
	if ts != nil && errors.Is(err, errNoTimestamp) && ctx.Err() == nil {
		// The timestamper failed before it changed anything: finish the same signature without a timestamp
		// rather than sign again.
		timestamped = false
		out, err = pkcs9.TimestampAndMarshal(ctx, psd, nil, true)
	}
	if err != nil {
		return nil, nil, false, err
	}
	return out.Raw, chain, timestamped, nil
}
