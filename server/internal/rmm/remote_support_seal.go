package rmm

// ITKJ Remote Support learns the address of its server only from support.json in its own signed payload
// (docs/plans/remote-support-code.md, section 3.2): never from its file name, its command line, or the registry. The
// server writes that file before it signs the app (signBuild), so the signed setup file can only ever connect people to
// the company that signed it. The folder it unpacks is not covered: someone who unpacks it can change support.json or
// a library the program loads and hand the folder out, and the program still carries the company's signature (code
// review 2026-12-18, C-21; see docs/remote-access.md, "Remote support"). When the support address changes, every
// published build is signed again with the new one; until then the support page does not offer it.

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/app"
	"kajigger/internal/auth"
)

// supportSealPath is the sealed file's path in the payload, spelled as the packer spells paths.
const supportSealPath = `.\support.json`

const supportSignedHereText = "ITKJ Remote Support is signed by this server, which writes its support address into it first. Upload it " +
	"unsigned. A server that accepts only builds you sign yourself cannot offer remote support: choose another way to sign under " +
	"Administration › Code signing."

// supportSealDoc is the content of support.json.
type supportSealDoc struct {
	V      int    `json:"v"`
	Server string `json:"server"`
}

// supportSeal returns the files to seal into an ITKJ Remote Support build, and the address they name.
func (m *module) supportSeal(ctx context.Context) (map[string][]byte, string, error) {
	s, err := m.loadRemoteSettings(ctx)
	if err != nil {
		return nil, "", err
	}
	url := m.supportBaseURL(s)
	doc, err := json.Marshal(supportSealDoc{V: 1, Server: url})
	if err != nil {
		return nil, "", err
	}
	return map[string][]byte{supportSealPath: doc}, url, nil
}

// supportSealer runs one reseal at a time; a request while one runs makes it look again when it is done.
type supportSealer struct {
	mu             sync.Mutex
	running, again bool
}

// supportPackageCurrent says whether the published ITKJ Remote Support build carries the current support address.
// When it does not, it starts signing it again and says no.
func (m *module) supportPackageCurrent(ri *remoteInstance, p remotePackage) bool {
	if p.SealedURL == m.supportBaseURL(ri.Settings) {
		return true
	}
	m.resealSupport()
	return false
}

// resealSupport signs again, in the background, every published ITKJ Remote Support build sealed with an address
// other than the current support address.
func (m *module) resealSupport() {
	m.sealer.mu.Lock()
	if m.sealer.running {
		m.sealer.again = true
		m.sealer.mu.Unlock()
		return
	}
	m.sealer.running = true
	m.sealer.mu.Unlock()
	go func() {
		for {
			m.resealSupportOnce(context.Background())
			m.sealer.mu.Lock()
			if !m.sealer.again {
				m.sealer.running = false
				m.sealer.mu.Unlock()
				return
			}
			m.sealer.again = false
			m.sealer.mu.Unlock()
		}
	}()
}

func (m *module) resealSupportOnce(ctx context.Context) {
	s, err := m.loadRemoteSettings(ctx)
	if err != nil {
		slog.Warn("support: reseal", "err", err)
		return
	}
	want := m.supportBaseURL(s)
	type build struct {
		id      int64
		version string
	}
	rows, err := m.a.DB.Query(ctx, `select id, version from agent_releases where component = 'support' and os = 'windows' and active
		and coalesce(signature->>'source', '') = 'server' and coalesce(signature->'sealed'->>'support_url', '') <> $1
		order by created_at desc`, want)
	if err != nil {
		slog.Warn("support: reseal", "err", err)
		return
	}
	var builds []build
	for rows.Next() {
		var b build
		if rows.Scan(&b.id, &b.version) == nil {
			builds = append(builds, b)
		}
	}
	rows.Close()
	by := &auth.User{ID: 0, Name: "System", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	for _, b := range builds {
		// Not while an update backs up: the new file replaces the old one (see bundle.go).
		done, err := m.a.Maint.BeginAfter(ctx)
		if err != nil {
			return
		}
		m.resealSupportBuild(auth.WithUser(ctx, by), b.id, b.version, want)
		done()
	}
}

func (m *module) resealSupportBuild(ctx context.Context, id int64, version, want string) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Minute)
	defer cancel()
	// The same path as "Sign again" (signRelease), with all its checks, in the System's name.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "/api/v1/rmm/agent-releases/"+strconv.FormatInt(id, 10)+"/sign", nil)
	if err != nil {
		return
	}
	rc := chi.NewRouteContext()
	rc.URLParams.Add("id", strconv.FormatInt(id, 10))
	req = req.WithContext(context.WithValue(req.Context(), chi.RouteCtxKey, rc))
	req.RemoteAddr = "127.0.0.1:0"
	rec := &captureWriter{header: http.Header{}, status: http.StatusOK}
	if err := m.signRelease(rec, req); err != nil {
		slog.Warn("support: reseal", "version", version, "err", err)
		m.a.LogActivity(ctx, app.Activity{Kind: "remote.support", Severity: "error",
			Message: fmt.Sprintf("ITKJ Remote Support %s could not be signed again with the support address %s, so the support page does not offer it: %v", version, want, err)})
		return
	}
	m.a.LogActivity(ctx, app.Activity{Kind: "remote.support", Severity: "info",
		Message: fmt.Sprintf("ITKJ Remote Support %s was signed again with the support address %s.", version, want)})
}
