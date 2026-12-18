package offsite

import (
	"bytes"
	"context"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"kajigger/internal/release"
)

// An S3-compatible bucket. Requests are signed with Signature Version 4; uploads larger than one part go up in
// parts, each read into memory, hashed, and retried on its own.

const (
	minPartSize = 16 << 20
	maxParts    = 9000 // S3 allows 10,000; the rest is room for a size hint that was low
	partTries   = 3
)

type s3Target struct {
	client    *http.Client
	base      *url.URL // scheme and host of the endpoint
	region    string
	bucket    string
	prefix    string // the folder, ending in "/" (or "")
	pathStyle bool
	accessKey string
	secretKey string
	now       func() time.Time
	partSize  int64 // 0: chosen from the size hint
	retryWait time.Duration
}

func newS3(cfg release.Offsite, sec Secret) (*s3Target, error) {
	base, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || (base.Scheme != "https" && base.Scheme != "http") || base.Host == "" || base.Path != "" || base.RawQuery != "" {
		return nil, errors.New("the endpoint must be an address like https://storage.example.com")
	}
	if p := bucketProblem(cfg.Bucket); p != "" {
		return nil, errors.New(p)
	}
	if sec.AccessKey == "" || sec.SecretKey == "" {
		return nil, errors.New("the access key and secret key are needed")
	}
	region := cfg.Region
	if region == "" {
		region = "us-east-1"
	}
	return &s3Target{
		client: &http.Client{Transport: &http.Transport{Proxy: http.ProxyFromEnvironment, DialContext: dialer().DialContext,
			ResponseHeaderTimeout: 2 * time.Minute, TLSHandshakeTimeout: 30 * time.Second}},
		base:      base,
		region:    region,
		bucket:    cfg.Bucket,
		prefix:    folderPrefix(cfg.Folder),
		pathStyle: cfg.PathStyle,
		accessKey: sec.AccessKey,
		secretKey: sec.SecretKey,
		now:       time.Now,
		retryWait: 2 * time.Second,
	}, nil
}

// folderPrefix turns a folder into a key prefix: no leading slash, one trailing slash.
func folderPrefix(folder string) string {
	f := strings.Trim(strings.TrimSpace(folder), "/")
	if f == "" {
		return ""
	}
	return f + "/"
}

// objectURL addresses key in the bucket ("" for the bucket itself), with query q.
func (s *s3Target) objectURL(key string, q url.Values) *url.URL {
	u := *s.base
	path := "/" + key
	if s.pathStyle {
		path = "/" + s.bucket + "/" + key
		if key == "" {
			path = "/" + s.bucket
		}
	} else {
		u.Host = s.bucket + "." + s.base.Host
	}
	u.Path = path
	u.RawPath = uriEncode(path, true)
	u.RawQuery = canonicalQuery(q)
	return &u
}

// s3Error is the body of a refused request.
type s3Error struct {
	XMLName xml.Name `xml:"Error"`
	Code    string   `xml:"Code"`
	Message string   `xml:"Message"`
	// Region is the region the storage expects, which some send with AuthorizationHeaderMalformed.
	Region string `xml:"Region"`
}

func (s *s3Target) do(ctx context.Context, method, key string, q url.Values, body []byte, header http.Header) (*http.Response, error) {
	u := s.objectURL(key, q)
	req, err := http.NewRequestWithContext(ctx, method, u.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.URL = u // keep the canonical encoding the signature covers
	req.ContentLength = int64(len(body))
	if body == nil {
		req.Body = http.NoBody
	}
	for k, vs := range header {
		req.Header[k] = vs
	}
	hash := emptySHA256
	if len(body) > 0 {
		hash = sha256Hex(body)
	}
	signV4(req, hash, s.region, "s3", s.accessKey, s.secretKey, s.now())
	resp, err := s.client.Do(req)
	if err != nil {
		// The request's URL names the object (or the test file): the address and the cause say enough.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("cannot reach %s: %w", s.base.Host, err)
	}
	if resp.StatusCode >= 300 {
		defer resp.Body.Close()
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		return nil, s.refused(resp.StatusCode, raw)
	}
	return resp, nil
}

func (s *s3Target) refused(status int, raw []byte) error {
	var e s3Error
	if xml.Unmarshal(raw, &e) == nil && e.Code != "" {
		switch e.Code {
		case "NoSuchBucket":
			return fmt.Errorf("there is no bucket %q at %s", s.bucket, s.base.Host)
		case "InvalidAccessKeyId":
			return errors.New("the storage does not know this access key")
		case "SignatureDoesNotMatch":
			return errors.New("the secret key does not match the access key (or the region is wrong)")
		case "AccessDenied":
			// Some storage answers this for wrong keys too, so say both, with its own words.
			msg := fmt.Sprintf("access denied: the access key or secret key is wrong, or the key may not use the bucket %q", s.bucket)
			if e.Message != "" && !strings.EqualFold(strings.TrimSuffix(e.Message, "."), "Access Denied") {
				msg += " (the storage said: " + e.Message + ")"
			}
			return errors.New(msg)
		case "AuthorizationHeaderMalformed":
			// The usual cause: the request is signed for another region than the storage's.
			if e.Region != "" {
				return fmt.Errorf("the storage uses the region %q, not %q: enter %q as the region", e.Region, s.region, e.Region)
			}
			if l := strings.ToLower(e.Message); strings.Contains(l, "region") || strings.Contains(l, "scope") {
				return fmt.Errorf("the storage does not use the region %q: enter the region its settings name", s.region)
			}
		}
		msg := e.Message
		if msg == "" {
			msg = e.Code
		}
		return fmt.Errorf("the storage refused the request: %s (%s, HTTP %d)", msg, e.Code, status)
	}
	return fmt.Errorf("the storage refused the request (HTTP %d)", status)
}

func drain(resp *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
}

func (s *s3Target) partSizeFor(sizeHint int64) int64 {
	if s.partSize > 0 {
		return s.partSize
	}
	p := int64(minPartSize)
	if need := (sizeHint + maxParts - 1) / maxParts; need > p {
		p = (need + 1<<20 - 1) / (1 << 20) * (1 << 20)
	}
	return p
}

func (s *s3Target) Put(ctx context.Context, name string, sizeHint int64, r io.Reader) error {
	key := s.prefix + name
	part := s.partSizeFor(sizeHint)
	buf := make([]byte, part)
	n, err := io.ReadFull(r, buf)
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		resp, err := s.do(ctx, http.MethodPut, key, nil, buf[:n], nil)
		if err != nil {
			return err
		}
		drain(resp)
		return nil
	}
	if err != nil {
		return err
	}
	// Larger than one part: a multipart upload, aborted when anything fails so no parts are left to pay for.
	resp, err := s.do(ctx, http.MethodPost, key, url.Values{"uploads": {""}}, nil, nil)
	if err != nil {
		return err
	}
	var start struct {
		UploadID string `xml:"UploadId"`
	}
	err = xml.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&start)
	drain(resp)
	if err != nil || start.UploadID == "" {
		return errors.New("the storage did not start a multipart upload")
	}
	err = s.putParts(ctx, key, start.UploadID, buf, n, r)
	if err != nil {
		actx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		if resp, aerr := s.do(actx, http.MethodDelete, key, url.Values{"uploadId": {start.UploadID}}, nil, nil); aerr == nil {
			drain(resp)
		}
	}
	return err
}

type completedPart struct {
	PartNumber int    `xml:"PartNumber"`
	ETag       string `xml:"ETag"`
}

func (s *s3Target) putParts(ctx context.Context, key, uploadID string, buf []byte, n int, r io.Reader) error {
	var parts []completedPart
	for number := 1; ; number++ {
		if number > 10000 {
			return errors.New("the archive is too large for a multipart upload")
		}
		etag, err := s.putPart(ctx, key, uploadID, number, buf[:n])
		if err != nil {
			return fmt.Errorf("part %d: %w", number, err)
		}
		parts = append(parts, completedPart{number, etag})
		n, err = io.ReadFull(r, buf)
		if n == 0 && (errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)) {
			break
		}
		if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
			return err
		}
	}
	body, _ := xml.Marshal(struct {
		XMLName xml.Name        `xml:"CompleteMultipartUpload"`
		Parts   []completedPart `xml:"Part"`
	}{Parts: parts})
	resp, err := s.do(ctx, http.MethodPost, key, url.Values{"uploadId": {uploadID}}, body, http.Header{"Content-Type": {"application/xml"}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// A completion can fail after a 200: the error is then in the body.
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	var e s3Error
	if xml.Unmarshal(raw, &e) == nil && e.Code != "" {
		return s.refused(resp.StatusCode, raw)
	}
	return nil
}

func (s *s3Target) putPart(ctx context.Context, key, uploadID string, number int, data []byte) (string, error) {
	q := url.Values{"partNumber": {strconv.Itoa(number)}, "uploadId": {uploadID}}
	var err error
	for try := 1; try <= partTries; try++ {
		var resp *http.Response
		if resp, err = s.do(ctx, http.MethodPut, key, q, data, nil); err == nil {
			etag := resp.Header.Get("ETag")
			drain(resp)
			if etag == "" {
				return "", errors.New("the storage returned no ETag")
			}
			return etag, nil
		}
		if ctx.Err() != nil || try == partTries {
			break
		}
		select {
		case <-ctx.Done():
		case <-time.After(s.retryWait * time.Duration(try)):
		}
	}
	return "", err
}

type listResult struct {
	IsTruncated           bool   `xml:"IsTruncated"`
	NextContinuationToken string `xml:"NextContinuationToken"`
	Contents              []struct {
		Key          string    `xml:"Key"`
		Size         int64     `xml:"Size"`
		LastModified time.Time `xml:"LastModified"`
	} `xml:"Contents"`
}

func (s *s3Target) List(ctx context.Context) ([]Archive, error) {
	return s.list(ctx, isArchiveName)
}

func (s *s3Target) list(ctx context.Context, keep func(string) bool) ([]Archive, error) {
	var out []Archive
	token := ""
	for page := 0; page < 1000; page++ {
		q := url.Values{"list-type": {"2"}, "prefix": {s.prefix}}
		if token != "" {
			q.Set("continuation-token", token)
		}
		resp, err := s.do(ctx, http.MethodGet, "", q, nil, nil)
		if err != nil {
			return nil, err
		}
		var res listResult
		err = xml.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&res)
		drain(resp)
		if err != nil {
			return nil, fmt.Errorf("unreadable bucket listing: %w", err)
		}
		for _, c := range res.Contents {
			name := strings.TrimPrefix(c.Key, s.prefix)
			if strings.Contains(name, "/") || !keep(name) {
				continue
			}
			out = append(out, Archive{Name: name, Size: c.Size, Modified: c.LastModified})
		}
		if !res.IsTruncated || res.NextContinuationToken == "" {
			return out, nil
		}
		token = res.NextContinuationToken
	}
	return nil, errors.New("the bucket listing does not end")
}

func (s *s3Target) Get(ctx context.Context, name string) (io.ReadCloser, error) {
	resp, err := s.do(ctx, http.MethodGet, s.prefix+name, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return resp.Body, nil
}

func (s *s3Target) Delete(ctx context.Context, name string) error {
	resp, err := s.do(ctx, http.MethodDelete, s.prefix+name, nil, nil, nil)
	if err != nil {
		return err
	}
	drain(resp)
	return nil
}

func (s *s3Target) Close() error {
	s.client.CloseIdleConnections()
	return nil
}
