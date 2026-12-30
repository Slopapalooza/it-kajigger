//go:build integration

// The agent's calls over HTTP with the limits on bodies the server sets (httpx.GuardBodies), against a real database (a
// throwaway copy; TestMain is in fields_integration_test.go).
package rmm

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
)

// slowly passes a body on in pieces, over the given time.
func slowly(body []byte, over time.Duration) io.Reader {
	const pieces = 10
	pr, pw := io.Pipe()
	go func() {
		for i := range pieces {
			if _, err := pw.Write(body[i*len(body)/pieces : (i+1)*len(body)/pieces]); err != nil {
				return
			}
			time.Sleep(over / pieces)
		}
		_ = pw.Close()
	}()
	return pr
}

func TestAgentBodies(t *testing.T) {
	const over = 13 * time.Second // longer than a caller without a credential has
	f := newEnrollFixture(t)
	post := func(path, contentType, key string, body io.Reader) (int, map[string]any, time.Duration) {
		t.Helper()
		ctx, cancel := context.WithTimeout(f.ctx, 40*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, "POST", f.srv.URL+path, body)
		mustDo(t, err)
		req.Header.Set("Content-Type", contentType)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		start := time.Now()
		res, err := http.DefaultClient.Do(req)
		mustDo(t, err)
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out, time.Since(start)
	}

	// The most an agent can send: every field at its longest, and all the keys it keeps.
	long := func(n int) string { return strings.Repeat("ü", n) }
	key := "kjd_1_" + strings.Repeat("k", 250)
	dev := f.must("bodies", "BODIES", map[string]any{"token": "", "previous_key": key, "earlier_keys": []string{key, key, key}, "os_name": long(200),
		"os_version": long(200), "os_build": long(200), "manufacturer": long(200), "model": long(200), "serial": long(200), "domain": long(255)})
	if dev.Approval != "approved" {
		t.Fatalf("%+v", dev)
	}
	agent := f.online(dev.Key)

	var form bytes.Buffer
	mw := multipart.NewWriter(&form)
	_ = mw.WriteField("subject", "Slow line "+f.stamp)
	_ = mw.WriteField("description", "A help request from far away")
	part, err := mw.CreateFormFile("screenshot", "screen.png")
	mustDo(t, err)
	_, _ = part.Write([]byte("\x89PNG\r\n\x1a\n"))
	_, _ = part.Write(bytes.Repeat([]byte{7}, 3<<20))
	mustDo(t, mw.Close())
	t.Cleanup(func() {
		ctx := context.Background()
		_, _ = f.m.a.DB.Exec(ctx, `delete from files where client_id = $1`, f.clientID)
		_, _ = f.m.a.DB.Exec(ctx, `delete from tickets where client_id = $1`, f.clientID)
	})

	// The calls run beside each other, as they would in the field.
	t.Run("calls", func(t *testing.T) {
		t.Run("help request over a slow line", func(t *testing.T) {
			t.Parallel()
			status, out, took := post("/tickets", mw.FormDataContentType(), dev.Key, slowly(form.Bytes(), over))
			if status != 200 || out["number"] == nil || took < over*8/10 {
				t.Errorf("%d %v after %s", status, out, took)
			}
			var size int64
			mustDo(t, f.m.a.DB.QueryRow(f.ctx, `select coalesce(max(size), 0) from files where client_id = $1`, f.clientID).Scan(&size))
			if size != 3<<20+8 {
				t.Errorf("the screenshot has %d bytes", size)
			}
		})
		t.Run("the same without a key", func(t *testing.T) {
			t.Parallel()
			if status, out, took := post("/tickets", mw.FormDataContentType(), "", slowly(form.Bytes(), over)); status != 401 || took > over {
				t.Errorf("%d %v after %s, want 401", status, out, took)
			}
		})
		t.Run("enrollment that stops", func(t *testing.T) {
			t.Parallel()
			pr, pw := io.Pipe()
			defer pw.Close()
			go func() { _, _ = pw.Write([]byte(`{"hostname": "`)) }()
			if status, out, took := post("/enroll", "application/json", "", pr); status != 408 || took > over {
				t.Errorf("%d %v after %s, want 408", status, out, took)
			}
		})
		t.Run("enrollment that is too large", func(t *testing.T) {
			t.Parallel()
			if status, out, took := post("/enroll", "application/json", "", strings.NewReader(`{"hostname": "`+strings.Repeat("x", 64<<10)+`"}`)); status != 413 || took > over/2 {
				t.Errorf("%d %v after %s, want 413", status, out, took)
			}
		})
	})

	// The agent's connection was silent meanwhile, and still works.
	mustDo(t, agent.ws.Write(f.ctx, websocket.MessageText, []byte(`{"type":"ping"}`)))
	select {
	case _, open := <-agent.frames:
		for open && len(agent.frames) > 0 {
			_, open = <-agent.frames
		}
		if !open {
			t.Error("the agent's connection was closed")
		}
	case <-time.After(time.Second): // nothing to say, and open
	}
	if !f.m.hub.online(dev.DeviceID) {
		t.Error("the server lost the agent's connection")
	}
}
