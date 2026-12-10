package tlscert

import (
	"bytes"
	"crypto"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"strings"
	"time"

	pkcs12 "software.sslmate.com/src/go-pkcs12"
)

// uploadInput is an uploaded certificate: PEM text (certificate chain, then the key in its own field or in the
// same text) or a PFX/P12 file with its password.
type uploadInput struct {
	Certificate string `json:"certificate"`
	PrivateKey  string `json:"private_key"`
	PFX         string `json:"pfx"` // base64
	Password    string `json:"password"`
	// AllowUntrusted accepts a certificate that does not lead to a trusted root (a private CA whose root is on
	// every device). Refused while HSTS is on.
	AllowUntrusted bool `json:"allow_untrusted"`
}

// parseUpload returns the chain (leaf first) and key as PEM, checked to belong together and to be valid now.
func parseUpload(in uploadInput) (chainPEM, keyPEM string, ac *activeCert, err error) {
	if strings.TrimSpace(in.PFX) != "" {
		data, derr := base64.StdEncoding.DecodeString(strings.TrimSpace(in.PFX))
		if derr != nil {
			return "", "", nil, errors.New("the file could not be read")
		}
		key, leaf, chain, perr := pkcs12.DecodeChain(data, in.Password)
		switch {
		case errors.Is(perr, pkcs12.ErrIncorrectPassword):
			if in.Password == "" {
				return "", "", nil, errors.New("this file is protected by a password: enter the password")
			}
			return "", "", nil, errors.New("the password is not correct for this file")
		case perr != nil:
			return "", "", nil, errors.New("the file could not be read as a PFX/P12 file: it must hold the certificate and its private key")
		}
		signer, ok := key.(crypto.Signer)
		if !ok {
			return "", "", nil, errors.New("the file's private key type is not supported")
		}
		certs := append([]*x509.Certificate{leaf}, chain...)
		chainPEM = encodeChain(orderChain(certs))
		keyPEM, err = keyToPEM(signer)
		if err != nil {
			return "", "", nil, err
		}
	} else {
		text := in.Certificate + "\n" + in.PrivateKey
		var certBlocks []*x509.Certificate
		rest := []byte(text)
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			switch {
			case block.Type == "CERTIFICATE":
				c, perr := x509.ParseCertificate(block.Bytes)
				if perr != nil {
					return "", "", nil, errors.New("one of the certificates could not be read")
				}
				certBlocks = append(certBlocks, c)
			case strings.HasSuffix(block.Type, "PRIVATE KEY"):
				if strings.Contains(block.Type, "ENCRYPTED") || block.Headers["Proc-Type"] != "" {
					return "", "", nil, errors.New("the private key is encrypted: paste it without a password, or upload a PFX file")
				}
				if keyPEM != "" {
					return "", "", nil, errors.New("paste one private key only")
				}
				keyPEM = string(pem.EncodeToMemory(block))
			}
		}
		if len(certBlocks) == 0 {
			return "", "", nil, errors.New("paste the certificate (the text that starts with -----BEGIN CERTIFICATE-----)")
		}
		if keyPEM == "" {
			return "", "", nil, errors.New("paste the private key (the text that starts with -----BEGIN PRIVATE KEY-----)")
		}
		signer, kerr := keyFromPEM(keyPEM)
		if kerr != nil {
			return "", "", nil, errors.New("the private key could not be read")
		}
		if keyPEM, err = keyToPEM(signer); err != nil {
			return "", "", nil, err
		}
		chainPEM = encodeChain(orderChain(certBlocks))
	}
	ac, err = parsePair([]byte(chainPEM), []byte(keyPEM))
	if err != nil {
		return "", "", nil, errors.New("the private key does not belong to the certificate")
	}
	now := time.Now()
	if now.After(ac.Leaf.NotAfter) {
		return "", "", nil, errors.New("this certificate has expired")
	}
	if now.Before(ac.Leaf.NotBefore) {
		return "", "", nil, errors.New("this certificate is not valid yet")
	}
	if ac.Leaf.IsCA {
		return "", "", nil, errors.New("this is a CA certificate, not a server certificate")
	}
	if len(ac.Leaf.ExtKeyUsage) > 0 {
		ok := false
		for _, u := range ac.Leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				ok = true
			}
		}
		if !ok {
			return "", "", nil, errors.New("this certificate is not for servers (it lacks the server authentication usage)")
		}
	}
	return chainPEM, keyPEM, ac, nil
}

// orderChain puts the server certificate first and each issuer after the certificate it signed; tools export
// chains in either order. Certificates that do not fit are dropped.
func orderChain(certs []*x509.Certificate) []*x509.Certificate {
	if len(certs) < 2 {
		return certs
	}
	// The leaf is the certificate that issued none of the others.
	var leaf *x509.Certificate
	for _, c := range certs {
		issuer := false
		for _, o := range certs {
			if o != c && bytes.Equal(o.RawIssuer, c.RawSubject) && !bytes.Equal(o.Raw, c.Raw) {
				issuer = true
			}
		}
		if !issuer && !c.IsCA {
			leaf = c
			break
		}
	}
	if leaf == nil {
		leaf = certs[0]
	}
	out := []*x509.Certificate{leaf}
	used := map[*x509.Certificate]bool{leaf: true}
	for cur := leaf; ; {
		var next *x509.Certificate
		for _, c := range certs {
			if !used[c] && bytes.Equal(cur.RawIssuer, c.RawSubject) {
				next = c
				break
			}
		}
		if next == nil || bytes.Equal(next.RawIssuer, next.RawSubject) { // stop before a self-signed root
			return out
		}
		out = append(out, next)
		used[next] = true
		cur = next
	}
}

func encodeChain(certs []*x509.Certificate) string {
	var b strings.Builder
	for _, c := range certs {
		_ = pem.Encode(&b, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return b.String()
}

// trustProblem says why browsers and agents would refuse the chain (leaf first), or "" when it leads to a root
// certificate this server trusts. A missing intermediate certificate and a private CA are the usual reasons.
func trustProblem(certs []*x509.Certificate) string {
	if len(certs) == 0 {
		return "it holds no certificate"
	}
	intermediates := x509.NewCertPool()
	for _, c := range certs[1:] {
		intermediates.AddCert(c)
	}
	_, err := certs[0].Verify(x509.VerifyOptions{Intermediates: intermediates, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	if err == nil {
		return ""
	}
	var unknown x509.UnknownAuthorityError
	if errors.As(err, &unknown) {
		return "does not lead to a root certificate this server trusts: the intermediate certificates may be missing, or a private CA issued it"
	}
	return "cannot be checked: " + err.Error()
}
