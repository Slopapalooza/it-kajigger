package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"strings"
	"time"

	"kajigger/internal/auth"
	"kajigger/internal/release"
	"kajigger/internal/rmm"
	"kajigger/internal/version"
)

// importAgentBuilds brings in the agent and tray builds attached to a release after the server update succeeded
// (the maintainer's decision: imported like a manual upload, never rolled out). Each build is downloaded, checked against
// the hash in the signed manifest, and stored through the same code as an upload. Failures are recorded on the
// run and in the audit log; they do not undo the server update.
//
// Only release 0.1.0 lists agent builds in its manifest. Later releases carry them in the server image, which registers
// them when it starts (rmm/bundle.go).
func (m *module) importAgentBuilds(ctx context.Context, rn *run) {
	mf, err := release.Verify([]byte(rn.Manifest), rn.Signature, version.PublicKey())
	if err != nil || len(mf.AgentBuilds) == 0 {
		return
	}
	token, err := m.a.GetSecret(ctx, tokenKey)
	if err != nil {
		slog.Error("agent build import", "err", err)
		return
	}
	by := &auth.User{ID: rn.RequestedBy, Name: rn.RequestedByName, Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	if by.Name == "" {
		by.Name = "System"
	}
	builds := append([]release.AgentBuild(nil), mf.AgentBuilds...)
	// The tray first, as deploy/publish-agent.ps1 does, so agents that update take both together.
	sort.SliceStable(builds, func(i, j int) bool { return builds[i].Component == "tray" && builds[j].Component != "tray" })
	var results []map[string]any
	var lines []string
	for _, b := range builds {
		res := map[string]any{"component": b.Component, "version": b.Version, "os": b.OS, "arch": b.Arch, "asset": b.Asset}
		// Counted, so that another update does not back up the data folder while this writes to it.
		done, err := m.a.Maint.BeginAfter(ctx)
		if err != nil {
			return
		}
		out, err := m.importOne(ctx, by, rn, b, token)
		done()
		switch {
		case err != nil:
			res["error"] = err.Error()
			lines = append(lines, fmt.Sprintf("%s %s failed: %v", b.Component, b.Version, err))
		case out == nil:
			res["skipped"] = "already on this server"
			lines = append(lines, b.Component+" "+b.Version+" was already on this server")
		default:
			res["release_id"] = out["id"]
			lines = append(lines, b.Component+" "+b.Version+" imported")
		}
		results = append(results, res)
	}
	raw, _ := json.Marshal(results)
	if _, err := m.a.DB.Exec(ctx, `update update_runs set agent_import = $2::text::jsonb where id::text = $1`, rn.ID, string(raw)); err != nil {
		slog.Error("record agent build import", "err", err)
	}
	m.a.AuditAs(ctx, rn.RequestedBy, rn.RequestedByName, "import", "agent_release", rn.ID,
		"Agent builds from release "+rn.To+" (not rolled out): "+strings.Join(lines, "; "))
}

func (m *module) importOne(ctx context.Context, by *auth.User, rn *run, b release.AgentBuild, token string) (map[string]any, error) {
	var exists bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from agent_releases where component = $1 and version = $2 and os = $3 and arch = $4)`,
		b.Component, b.Version, b.OS, b.Arch).Scan(&exists); err != nil {
		return nil, err
	}
	if exists {
		return nil, nil
	}
	a, ok := rn.Assets[b.Asset]
	if !ok {
		return nil, errors.New("the release has no file " + b.Asset)
	}
	tmp, err := os.CreateTemp(m.a.Cfg.DataDir, "release-agent-*")
	if err != nil {
		return nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	url, accept := a.BrowserURL, "application/octet-stream"
	if token != "" && a.URL != "" {
		url = a.URL
	}
	// The download client has no overall deadline (a large build on a slow link); this one ends a stalled
	// download: at least 10 minutes, more for big files (about 100 KB/s).
	dctx, cancel := context.WithTimeout(ctx, max(10*time.Minute, time.Duration(b.Size/(100<<10))*time.Second))
	defer cancel()
	resp, err := open(dctx, url, token, accept)
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, b.Size+1))
	resp.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("download: %w", err)
	}
	if n != b.Size || hex.EncodeToString(h.Sum(nil)) != b.SHA256 {
		return nil, errors.New("the downloaded file does not match the signed release (size or SHA-256 differs); it was not imported")
	}
	if err := tmp.Close(); err != nil {
		return nil, err
	}
	return rmm.ImportBuild(ctx, m.a, by, rmm.BuildImport{Component: b.Component, Version: b.Version, OS: b.OS, Arch: b.Arch,
		FileName: b.Asset, Path: tmp.Name()})
}
