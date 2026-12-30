package rmm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"kajigger/internal/app"
	"kajigger/internal/auth"
	"kajigger/internal/httpx"
)

// The Windows builds that come with this server version: the agent, the tray, the admin access module, the ITKJ
// Remote module and viewer, and ITKJ Remote Support. The release workflow puts them in deploy/bundle with
// bundle.json, and the image carries them in KAJIGGER_BUNDLE_DIR. At startup the server registers each one it has
// not registered before, through the same checks and code signing as an upload (ImportBuild), in the System's name.
//
// Registering never starts an agent rollout: a new agent build waits under Agent updates for a technician. The
// admin access module and the ITKJ Remote module are offered as their newest published build, the same as after an
// upload, so devices that have one of them turned on move to the new version.
//
// Registering waits while maintenance mode is on, and an update waits for the build being signed: the update's backup
// must not see the files come and go (app.Maintenance.Settle).

// bundleSettingKey lists the builds registered from a bundle ("component/version/os/arch"). A bundled build a
// technician deleted is not registered again.
const bundleSettingKey = "rmm.bundle_registered"

type bundleBuild struct {
	Component string `json:"component"`
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	File      string `json:"file"`
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
}

func (b bundleBuild) key() string { return b.Component + "/" + b.Version + "/" + b.OS + "/" + b.Arch }

// bundleOrder: the tray before the agent, so agents that update take both together (as an import always did); the
// admin access module's programs one after another, so it is complete once; ITKJ Remote last.
var bundleOrder = map[string]int{"tray": 0, "agent": 1, "jit_broker": 2, "jit_ui": 3, "jit_credprov": 4, "jit_elevprov": 5, "remote": 6, "viewer": 7,
	"support": 8}

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

// readBundle reads dir/bundle.json. No file means no bundle (a server built from source).
func readBundle(dir string) ([]bundleBuild, error) {
	raw, err := os.ReadFile(filepath.Join(dir, "bundle.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var doc struct {
		Builds []bundleBuild `json:"builds"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("bundle.json: %w", err)
	}
	for _, b := range doc.Builds {
		if !releaseComponents[b.Component] || !versionRe.MatchString(b.Version) || b.OS == "" || b.Arch == "" ||
			!sha256Re.MatchString(b.SHA256) || b.Size <= 0 || b.File == "" || b.File != filepath.Base(b.File) || strings.ContainsAny(b.File, `/\`) {
			return nil, fmt.Errorf("bundle.json lists an invalid build: %+v", b)
		}
	}
	sort.SliceStable(doc.Builds, func(i, j int) bool {
		return bundleOrder[doc.Builds[i].Component] < bundleOrder[doc.Builds[j].Component]
	})
	return doc.Builds, nil
}

// BundledBuilds returns the builds that come with this server, for the pages that show them; nil without a bundle.
func BundledBuilds(a *app.App) []map[string]any {
	builds, err := readBundle(a.Cfg.BundleDir)
	if a.Cfg.BundleDir == "" || err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(builds))
	for _, b := range builds {
		out = append(out, map[string]any{"component": b.Component, "version": b.Version, "os": b.OS, "arch": b.Arch})
	}
	return out
}

// registerBundle registers the bundled builds this server has not registered before.
func (m *module) registerBundle(ctx context.Context) {
	dir := m.a.Cfg.BundleDir
	if dir == "" {
		return
	}
	builds, err := readBundle(dir)
	if err != nil {
		slog.Error("bundled builds", "err", err)
		m.a.LogActivity(ctx, app.Activity{Kind: "server.bundle", Severity: "error", Message: "The Windows builds that come with this server could not be read: " + err.Error()})
		return
	}
	var done []string
	if _, err := m.a.GetSetting(ctx, bundleSettingKey, &done); err != nil {
		slog.Error("bundled builds", "err", err)
		return
	}
	seen := map[string]bool{}
	for _, k := range done {
		seen[k] = true
	}
	var todo []bundleBuild
	for _, b := range builds {
		if !seen[b.key()] {
			todo = append(todo, b)
		}
	}
	if len(todo) == 0 {
		return
	}
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		slog.Error("bundled builds", "err", err)
		return
	}
	if s.Mode == "presigned" {
		// Every bundled program is unsigned, and this mode refuses unsigned files.
		m.a.LogActivity(ctx, app.Activity{Kind: "server.bundle", Severity: "warning",
			Message: fmt.Sprintf("This server accepts only builds you sign yourself, so it did not register the %d Windows builds that come with it. Sign them (the GitHub release attaches them) and upload them under Administration › Agent updates and Remote access.", len(todo))})
		return
	}
	// Every build registered has all connected devices considered for an update, and after an update of the server they
	// connect in these same seconds. They wait until the last build is in, and are then considered once.
	m.bundling.Store(true)
	defer func() {
		m.bundling.Store(false)
		if ctx.Err() == nil {
			m.offerUpdatesToAll()
		}
	}()
	by := &auth.User{ID: 0, Name: "System", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	var lines []string
	failed := 0
	for _, b := range todo {
		label := b.Component + " " + b.Version
		finished, err := m.a.Maint.BeginAfter(ctx)
		if err != nil {
			return // the server is stopping; the next start continues
		}
		err = m.registerBundled(ctx, by, dir, b)
		finished()
		switch {
		case errors.Is(err, errAlreadyRegistered):
			lines = append(lines, label+" was already on this server")
		case err != nil:
			failed++
			slog.Error("register bundled build", "component", b.Component, "version", b.Version, "err", err)
			lines = append(lines, fmt.Sprintf("%s failed: %v", label, err))
			continue
		default:
			lines = append(lines, label+" registered")
		}
		// Saved after each build, so a restart partway through does not register one twice.
		done = append(done, b.key())
		if err := m.a.SetSetting(ctx, bundleSettingKey, done); err != nil {
			slog.Error("bundled builds", "err", err)
			return
		}
	}
	summary := "Windows builds that come with this server (no agent rollout started): " + strings.Join(lines, "; ")
	m.a.AuditAs(ctx, 0, "System", "import", "agent_release", "", summary)
	severity := "success"
	if failed > 0 {
		severity = "error"
		summary += ". The failed builds are tried again when the server restarts."
	}
	m.a.LogActivity(ctx, app.Activity{Kind: "server.bundle", Severity: severity, Message: summary})
	slog.Info("bundled builds", "registered", len(todo)-failed, "failed", failed)
}

var errAlreadyRegistered = errors.New("already registered")

func (m *module) registerBundled(ctx context.Context, by *auth.User, dir string, b bundleBuild) error {
	var exists bool
	if err := m.a.DB.QueryRow(ctx, `select exists(select 1 from agent_releases where component = $1 and version = $2 and os = $3 and arch = $4)`,
		b.Component, b.Version, b.OS, b.Arch).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return errAlreadyRegistered
	}
	path := filepath.Join(dir, b.File)
	sum, size, err := fileSHA256(path)
	if err != nil {
		return err
	}
	if sum != b.SHA256 || size != b.Size {
		return fmt.Errorf("%s does not match bundle.json", b.File)
	}
	_, err = ImportBuild(ctx, m.a, by, BuildImport{Component: b.Component, Version: b.Version, OS: b.OS, Arch: b.Arch,
		FileName: releaseFileName(b.Component, b.OS), Path: path})
	return err
}

// uploadsAllowed says whether administrators may upload builds of their own: on development and lab servers
// (KAJIGGER_ALLOW_BUILD_UPLOADS=1), and always when this server accepts only builds the operator signs, since the
// bundled builds are unsigned.
func (m *module) uploadsAllowed(ctx context.Context) (bool, error) {
	if m.a.Cfg.AllowBuildUploads {
		return true, nil
	}
	s, err := m.loadSigningSettings(ctx)
	if err != nil {
		return false, err
	}
	return s.Mode == "presigned", nil
}

// POST /rmm/agent-releases, when uploads are allowed. ImportBuild calls uploadRelease directly.
func (m *module) uploadReleaseIfAllowed(w http.ResponseWriter, r *http.Request) error {
	ok, err := m.uploadsAllowed(r.Context())
	if err != nil {
		return err
	}
	if !ok {
		return httpx.Forbidden("This server uses the agent, admin access, and ITKJ Remote builds that come with it, so uploads are off. A development or lab server turns them on with KAJIGGER_ALLOW_BUILD_UPLOADS=1.")
	}
	return m.uploadRelease(w, r)
}

// GET /rmm/build-bundle: the builds that come with this server, and whether uploads are allowed.
func (m *module) getBuildBundle(w http.ResponseWriter, r *http.Request) error {
	ok, err := m.uploadsAllowed(r.Context())
	if err != nil {
		return err
	}
	builds := BundledBuilds(m.a)
	if builds == nil {
		builds = []map[string]any{}
	}
	httpx.OK(w, map[string]any{"uploads_allowed": ok, "builds": builds})
	return nil
}
