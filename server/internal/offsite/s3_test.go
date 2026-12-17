package offsite

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"kajigger/internal/release"
)

// The "get-vanilla" case of the published Signature Version 4 test suite.
func TestSignatureMatchesTheReferenceVector(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	signV4(req, emptySHA256, "us-east-1", "service", "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
		time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, " +
		"Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Errorf("got  %s\nwant %s", got, want)
	}
}

func TestCanonicalQueryEncodesLikeTheSignature(t *testing.T) {
	got := canonicalQuery(url.Values{"prefix": {"it kajigger/a+b"}, "list-type": {"2"}, "uploads": {""}})
	if want := "list-type=2&prefix=it%20kajigger%2Fa%2Bb&uploads="; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// fakeS3 is an S3-compatible bucket in memory. It checks every request's signature the way storage does: from the
// request as it arrived.
type fakeS3 struct {
	t       *testing.T
	bucket  string
	mu      sync.Mutex
	objects map[string][]byte
	uploads map[string]map[int][]byte
	aborted int
	failPut func(part int) bool // fail an upload part (500)
	page    int                 // listing page size
}

func newFakeS3(t *testing.T) (*fakeS3, *httptest.Server) {
	f := &fakeS3{t: t, bucket: "itkj", objects: map[string][]byte{}, uploads: map[string]map[int][]byte{}, page: 2}
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeS3) fail(w http.ResponseWriter, status int, code, msg string) {
	w.WriteHeader(status)
	fmt.Fprintf(w, "<Error><Code>%s</Code><Message>%s</Message></Error>", code, msg)
}

func (f *fakeS3) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	// The signature, recomputed from what arrived.
	check, _ := http.NewRequest(r.Method, "http://"+r.Host+r.URL.RequestURI(), nil)
	check.URL.RawQuery = r.URL.RawQuery
	for _, h := range []string{"Content-Type"} {
		if v := r.Header.Get(h); v != "" {
			check.Header.Set(h, v)
		}
	}
	at, err := time.Parse(amzDate, r.Header.Get("X-Amz-Date"))
	if err != nil {
		f.fail(w, 403, "AccessDenied", "no date")
		return
	}
	hash := r.Header.Get("X-Amz-Content-Sha256")
	if hash != sha256Hex(body) && !(len(body) == 0 && hash == emptySHA256) {
		f.fail(w, 400, "XAmzContentSHA256Mismatch", "payload hash")
		return
	}
	signV4(check, hash, "us-east-1", "s3", "AK", "SK", at)
	if check.Header.Get("Authorization") != r.Header.Get("Authorization") {
		f.fail(w, 403, "SignatureDoesNotMatch", "signature")
		return
	}
	// Path style (/bucket/key) or virtual host (bucket.host/key).
	path := r.URL.Path
	var key string
	if host, _, _ := net.SplitHostPort(r.Host); strings.HasPrefix(host, f.bucket+".") {
		key = strings.TrimPrefix(path, "/")
	} else {
		rest, ok := strings.CutPrefix(path, "/"+f.bucket)
		if !ok {
			f.fail(w, 404, "NoSuchBucket", "no bucket")
			return
		}
		key = strings.TrimPrefix(rest, "/")
	}
	q := r.URL.Query()
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && q.Has("uploads"):
		id := fmt.Sprintf("u%d", len(f.uploads)+1)
		f.uploads[id] = map[int][]byte{}
		fmt.Fprintf(w, "<InitiateMultipartUploadResult><UploadId>%s</UploadId></InitiateMultipartUploadResult>", id)
	case r.Method == http.MethodPut && q.Has("partNumber"):
		n, _ := strconv.Atoi(q.Get("partNumber"))
		if f.failPut != nil && f.failPut(n) {
			f.fail(w, 500, "InternalError", "try again")
			return
		}
		f.uploads[q.Get("uploadId")][n] = body
		w.Header().Set("ETag", fmt.Sprintf(`"etag-%d"`, n))
	case r.Method == http.MethodPost && q.Has("uploadId"):
		var done struct {
			Parts []completedPart `xml:"Part"`
		}
		_ = xml.Unmarshal(body, &done)
		parts := f.uploads[q.Get("uploadId")]
		var all []byte
		for i, p := range done.Parts {
			if p.PartNumber != i+1 || p.ETag != fmt.Sprintf(`"etag-%d"`, i+1) {
				// Storage reports this after a 200.
				fmt.Fprint(w, "<Error><Code>InvalidPart</Code><Message>bad part list</Message></Error>")
				return
			}
			all = append(all, parts[p.PartNumber]...)
		}
		f.objects[key] = all
		delete(f.uploads, q.Get("uploadId"))
		fmt.Fprint(w, "<CompleteMultipartUploadResult></CompleteMultipartUploadResult>")
	case r.Method == http.MethodDelete && q.Has("uploadId"):
		delete(f.uploads, q.Get("uploadId"))
		f.aborted++
		w.WriteHeader(204)
	case r.Method == http.MethodPut:
		f.objects[key] = body
	case r.Method == http.MethodGet && q.Get("list-type") == "2":
		var keys []string
		for k := range f.objects {
			if strings.HasPrefix(k, q.Get("prefix")) {
				keys = append(keys, k)
			}
		}
		sort.Strings(keys)
		start, _ := strconv.Atoi(q.Get("continuation-token"))
		end := min(start+f.page, len(keys))
		fmt.Fprint(w, "<ListBucketResult>")
		for _, k := range keys[start:end] {
			fmt.Fprintf(w, "<Contents><Key>%s</Key><Size>%d</Size><LastModified>2026-12-17T02:05:00.000Z</LastModified></Contents>", k, len(f.objects[k]))
		}
		if end < len(keys) {
			fmt.Fprintf(w, "<IsTruncated>true</IsTruncated><NextContinuationToken>%d</NextContinuationToken>", end)
		}
		fmt.Fprint(w, "</ListBucketResult>")
	case r.Method == http.MethodGet:
		b, ok := f.objects[key]
		if !ok {
			f.fail(w, 404, "NoSuchKey", "no such key")
			return
		}
		_, _ = w.Write(b)
	case r.Method == http.MethodDelete:
		delete(f.objects, key)
		w.WriteHeader(204)
	default:
		f.fail(w, 400, "NotImplemented", r.Method)
	}
}

func s3For(t *testing.T, srv *httptest.Server, pathStyle bool) *s3Target {
	t.Helper()
	s, err := newS3(release.Offsite{Kind: release.OffsiteS3, Endpoint: srv.URL, Bucket: "itkj", Folder: "/servers/one/", PathStyle: pathStyle},
		Secret{AccessKey: "AK", SecretKey: "SK"})
	if err != nil {
		t.Fatal(err)
	}
	// Every host name (bucket.127.0.0.1 too) goes to the test server.
	addr := srv.Listener.Addr().String()
	s.client = &http.Client{Transport: &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}}}
	s.retryWait = time.Millisecond
	return s
}

const backupA = "20261215-020000-0.1.20-scheduled"

func TestS3PutsListsGetsAndDeletes(t *testing.T) {
	for _, pathStyle := range []bool{true, false} {
		f, srv := newFakeS3(t)
		s := s3For(t, srv, pathStyle)
		ctx := context.Background()
		names := []string{ArchiveName(backupA), ArchiveName("20261216-020000-0.1.20-scheduled"), ArchiveName("20261217-020000-0.1.20-scheduled")}
		for i, n := range names {
			if err := s.Put(ctx, n, 10, strings.NewReader(strings.Repeat("x", i+1))); err != nil {
				t.Fatalf("path style %v: put: %v", pathStyle, err)
			}
		}
		f.objects["servers/one/notes.txt"] = []byte("not ours")
		f.objects["servers/one/deeper/"+names[0]] = []byte("not in the folder")
		list, err := s.List(ctx)
		if err != nil || len(list) != 3 || list[0].Name != names[0] || list[2].Size != 3 || list[0].Backup() != backupA {
			t.Fatalf("path style %v: list %+v %v", pathStyle, list, err)
		}
		r, err := s.Get(ctx, names[1])
		if err != nil {
			t.Fatal(err)
		}
		got, _ := io.ReadAll(r)
		r.Close()
		if string(got) != "xx" {
			t.Errorf("get %q", got)
		}
		if err := s.Delete(ctx, names[0]); err != nil {
			t.Fatal(err)
		}
		if _, ok := f.objects["servers/one/"+names[0]]; ok {
			t.Error("not deleted")
		}
	}
}

func TestS3UploadsLargeArchivesInParts(t *testing.T) {
	f, srv := newFakeS3(t)
	s := s3For(t, srv, true)
	s.partSize = 1000
	data := make([]byte, 4500)
	_, _ = rand.Read(data)
	tries := map[int]int{}
	f.failPut = func(n int) bool { tries[n]++; return n == 2 && tries[n] == 1 } // part 2 fails once
	if err := s.Put(context.Background(), ArchiveName(backupA), int64(len(data)), bytes.NewReader(data)); err != nil {
		t.Fatal(err)
	}
	if got := f.objects["servers/one/"+ArchiveName(backupA)]; !bytes.Equal(got, data) {
		t.Errorf("uploaded %d bytes, want %d", len(got), len(data))
	}
	if tries[2] != 2 || tries[5] != 1 {
		t.Errorf("tries %v", tries)
	}
	// A part that keeps failing aborts the upload: no object, no parts left.
	f.failPut = func(n int) bool { return n == 3 }
	if err := s.Put(context.Background(), ArchiveName("20261216-020000-0.1.20-scheduled"), 4500, bytes.NewReader(data)); err == nil {
		t.Fatal("an upload with a failing part succeeded")
	}
	if f.aborted != 1 || len(f.uploads) != 0 {
		t.Errorf("aborted %d, open uploads %d", f.aborted, len(f.uploads))
	}
}

func TestS3ExplainsRefusals(t *testing.T) {
	_, srv := newFakeS3(t)
	s := s3For(t, srv, true)
	s.secretKey = "wrong"
	if _, err := s.List(context.Background()); err == nil || !strings.Contains(err.Error(), "secret key does not match") {
		t.Errorf("wrong secret: %v", err)
	}
	s = s3For(t, srv, true)
	s.bucket = "other"
	if _, err := s.List(context.Background()); err == nil || !strings.Contains(err.Error(), `no bucket "other"`) {
		t.Errorf("wrong bucket: %v", err)
	}
}

// The refusals as other S3-compatible storage words them (seen in the lab): a region it does not use, with and
// without the region it expects, and access denied for keys it does not know.
func TestS3ExplainsOtherStoragesRefusals(t *testing.T) {
	s := &s3Target{bucket: "itkj-lab", region: "us-east-1", base: &url.URL{Host: "garage:3900"}}
	cases := []struct{ body, want string }{
		{`<Error><Code>AuthorizationHeaderMalformed</Code><Message>Authorization header malformed, unexpected scope: 20261217/us-east-1/s3/aws4_request</Message></Error>`,
			`does not use the region "us-east-1": enter the region its settings name`},
		{`<Error><Code>AuthorizationHeaderMalformed</Code><Message>the region 'us-east-1' is wrong; expecting 'eu-central-1'</Message><Region>eu-central-1</Region></Error>`,
			`uses the region "eu-central-1", not "us-east-1"`},
		{`<Error><Code>AccessDenied</Code><Message>Forbidden: No such key: GK00</Message></Error>`,
			`the access key or secret key is wrong, or the key may not use the bucket "itkj-lab" (the storage said: Forbidden: No such key: GK00)`},
		{`<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>`,
			`may not use the bucket "itkj-lab"`},
		{`<Error><Code>AuthorizationHeaderMalformed</Code><Message>missing SignedHeaders</Message></Error>`,
			`the storage refused the request: missing SignedHeaders (AuthorizationHeaderMalformed, HTTP 400)`},
	}
	for _, c := range cases {
		if err := s.refused(400, []byte(c.body)); !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s:\n got %v\nwant %s", c.body, err, c.want)
		}
	}
	if err := s.refused(403, []byte(`<Error><Code>AccessDenied</Code><Message>Access Denied.</Message></Error>`)); strings.Contains(err.Error(), "storage said") {
		t.Errorf("a bare Access Denied is not repeated: %v", err)
	}
}

func TestS3SaysWhichAddressItCannotReach(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	s, err := newS3(release.Offsite{Kind: release.OffsiteS3, Endpoint: "http://" + addr, Bucket: "b", PathStyle: true}, Secret{AccessKey: "a", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.List(context.Background())
	if err == nil || !strings.HasPrefix(err.Error(), "cannot reach "+addr+": ") || strings.Contains(err.Error(), "http://") {
		t.Errorf("unreachable: %v", err)
	}
}

func TestTestWritesReadsAndDeletesAProbe(t *testing.T) {
	f, srv := newFakeS3(t)
	f.objects["servers/one/"+ArchiveName(backupA)] = []byte("an archive")
	// Test opens its own client; the fake listens on 127.0.0.1, so path style reaches it directly.
	p, err := Test(context.Background(), release.Offsite{Kind: release.OffsiteS3, Endpoint: srv.URL, Bucket: "itkj", Folder: "servers/one", PathStyle: true},
		Secret{AccessKey: "AK", SecretKey: "SK"})
	if err != nil || p.Archives != 1 || p.Warning != "" {
		t.Fatalf("probe %+v %v", p, err)
	}
	if len(f.objects) != 1 {
		t.Errorf("the probe file was left: %v", len(f.objects))
	}
	if _, err := Test(context.Background(), release.Offsite{Kind: release.OffsiteS3, Endpoint: "ftp://x", Bucket: "b"}, Secret{AccessKey: "a", SecretKey: "b"}); err == nil {
		t.Error("an ftp endpoint was accepted")
	}
}

func TestPartSizeGrowsForHugeArchives(t *testing.T) {
	s := &s3Target{}
	if got := s.partSizeFor(1 << 30); got != minPartSize {
		t.Errorf("1 GiB: %d", got)
	}
	if got := s.partSizeFor(500 << 30); got*maxParts < 500<<30 || got%(1<<20) != 0 {
		t.Errorf("500 GiB: part size %d", got)
	}
}
