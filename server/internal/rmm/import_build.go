package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime/multipart"
	"net/http"
	"os"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// BuildImport is an agent or tray build the server brings in by itself (the agent builds attached to a server
// release, after a successful server update; docs/self-update.md).
type BuildImport struct {
	Component, Version, OS, Arch string
	FileName                     string
	Path                         string // the downloaded file, already checked against the release's hash
}

// ImportBuild stores a build exactly like an administrator's upload under Agent updates: the same checks, the same
// signing with this server's code-signing certificate, the same audit entry (in by's name). It never starts a
// rollout. It returns the upload's result (id, sha256, signature).
func ImportBuild(ctx context.Context, a *app.App, by *auth.User, b BuildImport) (map[string]any, error) {
	m := get(a)
	f, err := os.Open(b.Path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	// Stream the multipart body so a large build is not held in memory twice.
	pr, pw := io.Pipe()
	// When the upload stops reading early (too large, canceled), closing the reader ends the writer goroutine.
	defer pr.Close()
	mw := multipart.NewWriter(pw)
	go func() {
		err := func() error {
			for k, v := range map[string]string{"version": b.Version, "component": b.Component, "os": b.OS, "arch": b.Arch} {
				if err := mw.WriteField(k, v); err != nil {
					return err
				}
			}
			part, err := mw.CreateFormFile("file", b.FileName)
			if err != nil {
				return err
			}
			if _, err := io.Copy(part, f); err != nil {
				return err
			}
			return mw.Close()
		}()
		pw.CloseWithError(err)
	}()
	req, err := http.NewRequestWithContext(auth.WithUser(ctx, by), http.MethodPost, "/api/v1/rmm/agent-releases", pr)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.RemoteAddr = "127.0.0.1:0"
	rec := &captureWriter{header: http.Header{}, status: http.StatusOK}
	if err := m.uploadRelease(rec, req); err != nil {
		var he *httpx.Error
		if errors.As(err, &he) {
			return nil, errors.New(he.Message)
		}
		return nil, err
	}
	var out map[string]any
	if err := json.Unmarshal(rec.body.Bytes(), &out); err != nil {
		return nil, err
	}
	return out, nil
}

// captureWriter collects what a handler writes, for calling one from inside the server.
type captureWriter struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *captureWriter) Header() http.Header         { return c.header }
func (c *captureWriter) Write(p []byte) (int, error) { return c.body.Write(p) }
func (c *captureWriter) WriteHeader(status int)      { c.status = status }
