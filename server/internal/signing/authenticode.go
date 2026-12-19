package signing

import (
	"bytes"
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"syscall"
	"time"

	"github.com/sassoftware/relic/v8/lib/authenticode"
	"github.com/sassoftware/relic/v8/lib/binpatch"
	"github.com/sassoftware/relic/v8/lib/pkcs7"
	"github.com/sassoftware/relic/v8/lib/pkcs9"
	"github.com/sassoftware/relic/v8/signers/sigerrors"
)

// Signing is done with github.com/sassoftware/relic/v8 (Apache-2.0): authenticode.DigestPE computes the
// Authenticode image digest, signAuthenticode (signer.go) builds the PKCS#7 SignedData from relic's types
// (SpcIndirectDataContent, SHA-256, the certificate chain, an optional RFC 3161 timestamp), and
// PEDigest.MakePatch puts it in the file's certificate table. The patch is applied here (the library's own Apply writes through a temporary file in
// a way this package does not need), the PE checksum is then corrected with authenticode.FixPEChecksum, and
// the timestamp client is this package's own, because relic's (lib/pkcs9/tsclient) is tied to its
// configuration file format and its metrics.

// DefaultTimestampTimeout is how long one timestamp service gets to answer.
const DefaultTimestampTimeout = 8 * time.Second

// ErrNotPE is returned when the file is not a Windows program (PE image).
var ErrNotPE = errors.New("not a PE file")

// ErrAlreadySigned is returned by SignPE for a file that already carries a signature when the caller did not
// ask to replace it.
var ErrAlreadySigned = errors.New("the file is already signed")

// SignOptions controls one signature.
type SignOptions struct {
	// TimestampURLs are RFC 3161 timestamp services, tried in order. Empty means no timestamp.
	TimestampURLs []string
	// RequireTimestamp refuses to sign when no timestamp service answers (ErrTimestampRequired) instead of
	// signing without one. Short-lived certificates, such as Artifact Signing's, need it: their signatures
	// stop verifying days after signing unless a timestamp shows they were made while the certificate was valid.
	RequireTimestamp bool
	// TimestampTimeout is the time one service gets; zero means DefaultTimestampTimeout.
	TimestampTimeout time.Duration
	// HTTPClient is used for timestamp requests; nil means a default client.
	HTTPClient *http.Client
	// Description and URL go into the signature's program name and "more info" fields (optional).
	Description string
	URL         string
	// ReplaceExisting allows signing a file that already carries a signature, replacing it. Only set this
	// for a signature this server made itself: a file that arrived signed must be left exactly as it is.
	ReplaceExisting bool
}

// ErrTimestampRequired is returned (wrapped in a *TimestampError) when SignOptions.RequireTimestamp is set
// and no timestamp service answered, or none is configured.
var ErrTimestampRequired = errors.New("a timestamp is required and no timestamp service answered")

// A TimestampError says why a signature that needed a timestamp was not made, in a complete sentence.
type TimestampError struct{ Message string }

func (e *TimestampError) Error() string { return e.Message }
func (e *TimestampError) Unwrap() error { return ErrTimestampRequired }

// SignResult says what a signature ended up with.
type SignResult struct {
	Timestamped  bool
	TimestampURL string // the service that answered
	// TimestampProblem is set when a timestamp was asked for and no service answered: the file is signed
	// without one, and this says why in a complete sentence.
	TimestampProblem string
	// Certificate signed the file; Chain is it followed by its issuers, as the signature carries them.
	Certificate *x509.Certificate
	Chain       []*x509.Certificate
}

// SignPE writes src to dst with an Authenticode signature (SHA-256) made by s. src is not changed; dst is
// created or replaced, and removed again when signing fails. When timestamp services are given and none
// answers, the file is still signed and the result says so, unless opts.RequireTimestamp is set.
func SignPE(ctx context.Context, src, dst string, s Signer, opts SignOptions) (*SignResult, error) {
	if s == nil {
		return nil, errors.New("signing: no identity")
	}
	if id, ok := s.(*Identity); ok && (id == nil || id.Certificate == nil || id.Key == nil) {
		return nil, errors.New("signing: no identity")
	}
	if opts.RequireTimestamp && len(opts.TimestampURLs) == 0 {
		return nil, &TimestampError{Message: "A timestamp is required, but no timestamp service is set."}
	}
	in, err := os.Open(src)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	layout, err := readLayout(in)
	if err != nil {
		return nil, err
	}
	if layout.certSize != 0 && !opts.ReplaceExisting {
		return nil, ErrAlreadySigned
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	digest, err := authenticode.DigestPE(in, crypto.SHA256, false)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNotPE, err)
	}
	params := authenticode.OpusParams{Description: opts.Description, URL: opts.URL}
	var ts *timestamper
	var stamper pkcs9.Timestamper // a nil *timestamper in the interface would not read as "no timestamper"
	if len(opts.TimestampURLs) > 0 {
		ts = &timestamper{urls: opts.TimestampURLs, timeout: opts.TimestampTimeout, client: opts.HTTPClient}
		stamper = ts
	}
	blob, chain, timestamped, err := signAuthenticode(ctx, digest, s, params, stamper)
	if err != nil {
		return nil, err
	}
	res := &SignResult{Certificate: chain[0], Chain: chain}
	switch {
	case timestamped:
		res.Timestamped, res.TimestampURL = true, ts.used
	case ts != nil && opts.RequireTimestamp:
		return nil, &TimestampError{Message: "No timestamp service answered, so the file was not signed (a timestamp is required): " + strings.Join(ts.problems, "; ") + "."}
	case ts != nil:
		res.TimestampProblem = "No timestamp service answered, so the file was signed without a timestamp: " + strings.Join(ts.problems, "; ") + "."
	}
	patch, err := digest.MakePatch(blob)
	if err != nil {
		return nil, err
	}
	if err := writePatched(in, dst, patch); err != nil {
		_ = os.Remove(dst)
		return nil, err
	}
	return res, nil
}

// writePatched copies src to dst with the patch applied and corrects the PE checksum.
func writePatched(src *os.File, dst string, patch *binpatch.PatchSet) (err error) {
	out, err := os.OpenFile(dst, os.O_RDWR|os.O_CREATE|os.O_TRUNC, 0o640)
	if err != nil {
		return err
	}
	defer func() {
		if cerr := out.Close(); err == nil {
			err = cerr
		}
	}()
	order := make([]int, len(patch.Patches))
	for i := range order {
		order[i] = i
	}
	sort.Slice(order, func(a, b int) bool { return patch.Patches[order[a]].Offset < patch.Patches[order[b]].Offset })
	var pos int64
	for _, i := range order {
		p := patch.Patches[i]
		if p.Offset < pos {
			return errors.New("signing: overlapping patches")
		}
		if _, err := io.Copy(out, io.NewSectionReader(src, pos, p.Offset-pos)); err != nil {
			return err
		}
		if _, err := out.Write(patch.Blobs[i]); err != nil {
			return err
		}
		pos = p.Offset + int64(p.OldSize)
	}
	st, err := src.Stat()
	if err != nil {
		return err
	}
	if pos < st.Size() {
		if _, err := io.Copy(out, io.NewSectionReader(src, pos, st.Size()-pos)); err != nil {
			return err
		}
	}
	return authenticode.FixPEChecksum(out)
}

// Info is what Inspect found in a file.
type Info struct {
	// PE is false when the file is not a Windows program; nothing else is set then.
	PE     bool
	Signed bool
	// The signer of the (first) signature.
	Certificate *x509.Certificate
	Subject     string
	Issuer      string
	CertSHA256  string // hex SHA-256 of the signer's certificate
	// SubjectSHA256 is the hex SHA-256 of the signer's subject as it is encoded in the certificate, so a
	// publisher can be compared without comparing name strings.
	SubjectSHA256 string
	SelfIssued    bool
	// Timestamped is true when the signature carries a timestamp whose own signature checks out;
	// SigningTime is the time it attests.
	Timestamped bool
	SigningTime time.Time
	// DigestOK is true when the file's content matches the digest in every signature, which means the file
	// was not changed after it was signed. Problem says why when it is false.
	DigestOK bool
	Problem  string
}

// Inspect reads a file's Authenticode signature without changing anything. It checks that the signature
// itself is intact (the signer's key signed the digest it carries) and whether the file still matches that
// digest; it does not judge whether the certificate is trusted, which is the endpoint's decision. A file
// whose signature block cannot be parsed comes back as a *ProblemError.
func Inspect(r io.ReadSeeker) (*Info, error) { return inspect(r, true) }

// InspectSigner is Inspect without reading the whole file to compare it with the signature's digest: it
// tells who signed, not whether the file was changed afterward (DigestOK is left false).
func InspectSigner(r io.ReadSeeker) (*Info, error) { return inspect(r, false) }

func inspect(r io.ReadSeeker, checkDigest bool) (*Info, error) {
	layout, err := readLayout(r)
	if errors.Is(err, ErrNotPE) {
		return &Info{}, nil
	}
	if err != nil {
		return nil, err
	}
	info := &Info{PE: true}
	if layout.certSize == 0 {
		return info, nil
	}
	sigs, err := authenticode.VerifyPE(r, true)
	if errors.As(err, &sigerrors.NotSignedError{}) {
		return info, nil
	}
	if err != nil {
		return nil, problem("The file carries a signature that could not be read or does not verify (%v).", err)
	}
	if len(sigs) == 0 || sigs[0].Certificate == nil {
		return info, nil
	}
	first := sigs[0]
	info.Signed = true
	info.Certificate = first.Certificate
	d := Describe(first.Certificate)
	info.Subject, info.Issuer, info.CertSHA256, info.SelfIssued = d.Subject, d.Issuer, d.SHA256, d.SelfIssued
	info.SubjectSHA256 = SubjectFingerprint(first.Certificate)
	if cs := first.CounterSignature; cs != nil {
		info.Timestamped, info.SigningTime = true, cs.SigningTime.UTC()
	}
	if !checkDigest {
		return info, nil
	}
	info.DigestOK = true
	for _, sig := range sigs {
		if _, err := r.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		digest, err := authenticode.DigestPE(r, sig.ImageHashFunc, false)
		if err != nil {
			info.DigestOK, info.Problem = false, "The file's layout does not match its signature ("+err.Error()+")."
			break
		}
		if !hmac.Equal(digest.Imprint, sig.Indirect.MessageDigest.Digest) {
			info.DigestOK, info.Problem = false, "The file was changed after it was signed: its content does not match the digest in the signature."
			break
		}
	}
	return info, nil
}

// peLayout is where a PE image keeps its certificate table. entryAt is the file offset of the table's data
// directory entry (eight bytes: offset and size).
type peLayout struct{ certStart, certSize, entryAt int64 }

// readLayout finds the certificate table of a PE image, or returns ErrNotPE.
func readLayout(r io.ReadSeeker) (*peLayout, error) {
	if _, err := r.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	dos := make([]byte, 64)
	if _, err := io.ReadFull(r, dos); err != nil || dos[0] != 'M' || dos[1] != 'Z' {
		return nil, ErrNotPE
	}
	peStart := int64(binary.LittleEndian.Uint32(dos[0x3c:]))
	if _, err := r.Seek(peStart, io.SeekStart); err != nil {
		return nil, ErrNotPE
	}
	head := make([]byte, 24) // "PE\0\0" and the COFF file header
	if _, err := io.ReadFull(r, head); err != nil || !bytes.Equal(head[:4], []byte{'P', 'E', 0, 0}) {
		return nil, ErrNotPE
	}
	opt := make([]byte, binary.LittleEndian.Uint16(head[20:]))
	if _, err := io.ReadFull(r, opt); err != nil || len(opt) < 2 {
		return nil, ErrNotPE
	}
	var dirs int // offset of the data directories in the optional header
	switch binary.LittleEndian.Uint16(opt) {
	case 0x10b: // PE32
		dirs = 96
	case 0x20b: // PE32+
		dirs = 112
	default:
		return nil, ErrNotPE
	}
	// Entry 4 of the data directories is the certificate table; the count sits just before the entries.
	if len(opt) < dirs+5*8 || binary.LittleEndian.Uint32(opt[dirs-4:]) < 5 {
		return nil, ErrNotPE
	}
	entry := opt[dirs+4*8:]
	return &peLayout{certStart: int64(binary.LittleEndian.Uint32(entry)), certSize: int64(binary.LittleEndian.Uint32(entry[4:])),
		entryAt: peStart + 24 + int64(dirs+4*8)}, nil
}

// errNoTimestamp marks a signing failure that only means no timestamp service answered.
var errNoTimestamp = errors.New("no timestamp service answered")

// timestamper asks RFC 3161 services in order, giving each a short time, and remembers what went wrong.
type timestamper struct {
	urls     []string
	timeout  time.Duration
	client   *http.Client
	used     string
	problems []string
}

func (t *timestamper) Timestamp(ctx context.Context, req *pkcs9.Request) (*pkcs7.ContentInfoSignedData, error) {
	// An RFC 3161 timestamp covers the hash of the signature value.
	h := req.Hash.New()
	h.Write(req.EncryptedDigest)
	imprint := h.Sum(nil)
	timeout := t.timeout
	if timeout <= 0 {
		timeout = DefaultTimestampTimeout
	}
	client := t.client
	if client == nil {
		client = &http.Client{Transport: timestampTransport, CheckRedirect: sameHostRedirect}
	}
	for _, u := range t.urls {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		token, err := t.ask(ctx, client, timeout, u, req.Hash, imprint)
		if err == nil {
			t.used = u
			return token, nil
		}
		t.problems = append(t.problems, hostOf(u)+": "+strings.TrimRight(err.Error(), ". "))
	}
	return nil, errNoTimestamp
}

func (t *timestamper) ask(ctx context.Context, client *http.Client, timeout time.Duration, u string, hash crypto.Hash, imprint []byte) (*pkcs7.ContentInfoSignedData, error) {
	if err := CheckTimestampURL(u); err != nil {
		return nil, err
	}
	msg, httpReq, err := pkcs9.NewRequest(u, hash, imprint)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	resp, err := client.Do(httpReq.WithContext(cctx))
	if err != nil {
		if cctx.Err() != nil && ctx.Err() == nil {
			return nil, fmt.Errorf("no answer within %s", timeout)
		}
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // without the URL, which the caller already names
		}
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return msg.ParseResponse(body)
}

// CheckTimestampURL accepts http and https URLs with a host.
func CheckTimestampURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return errors.New("not an http or https URL")
	}
	return nil
}

// timestampTransport carries timestamp requests made with the default client. It refuses to connect to loopback,
// link-local (where cloud hosts answer metadata requests), unspecified, and multicast addresses, checked on the address
// actually dialed after the host name is looked up, so a timestamp URL cannot reach the server's own services or the
// cloud host's metadata service (review A2-23, as notification channels). Private addresses stay allowed: a timestamp
// service may run on the MSP's own network.
var timestampTransport http.RoundTripper = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second, Control: refuseInternalAddress}).DialContext
	return t
}()

// refuseInternalAddress is a net.Dialer Control function that refuses loopback, link-local, unspecified, and
// multicast addresses.
func refuseInternalAddress(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast() {
		return fmt.Errorf("%s is a loopback, link-local, or other internal address; timestamp requests may not go there", host)
	}
	return nil
}

func hostOf(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return "timestamp service"
}

// sameHostRedirect follows a timestamp service's redirect only to the same host (http to https, a new path), at most
// three times. The addresses are an administrator's setting, but a redirect must not take the server's requests
// somewhere else, such as an address on the internal network.
func sameHostRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 3 || !strings.EqualFold(req.URL.Hostname(), via[0].URL.Hostname()) {
		return http.ErrUseLastResponse
	}
	return nil
}
