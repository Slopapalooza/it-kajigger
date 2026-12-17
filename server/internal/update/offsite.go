package update

// Off-host copies and downloads (docs/self-update.md, "Off-host copies"): the settings, tested before they are
// saved; the credentials, sealed in the vault and handed to the updater sealed under a key derived from the master
// key; copy and download requests; and the one-time download of a prepared archive.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"

	"kajigger/internal/auth"
	"kajigger/internal/backuparchive"
	"kajigger/internal/httpx"
	"kajigger/internal/offsite"
	"kajigger/internal/release"
)

const (
	offsiteKey       = "backup.offsite"         // offsiteSettings
	offsiteSecretKey = "backup.offsite.secret"  // sealed offsite.Secret (access key and secret, or password)
	offsiteSSHKey    = "backup.offsite.ssh_key" // sealed private key made here for SFTP
)

// offsiteSettings is what an administrator set for off-host copies, without the credentials.
type offsiteSettings struct {
	Kind      string `json:"kind"`
	Endpoint  string `json:"endpoint,omitempty"`
	Region    string `json:"region,omitempty"`
	Bucket    string `json:"bucket,omitempty"`
	PathStyle bool   `json:"path_style,omitempty"`
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	User      string `json:"user,omitempty"`
	// Auth is how SFTP signs in: "key" (made here) or "password".
	Auth        string    `json:"auth,omitempty"`
	HostKey     string    `json:"host_key,omitempty"`
	Folder      string    `json:"folder,omitempty"`
	KeepDaily   int       `json:"keep_daily"`
	KeepWeekly  int       `json:"keep_weekly"`
	KeepMonthly int       `json:"keep_monthly"`
	SavedAt     time.Time `json:"saved_at"`
	SavedBy     string    `json:"saved_by"`
}

func (s offsiteSettings) release() release.Offsite {
	return release.Offsite{Kind: s.Kind, Endpoint: s.Endpoint, Region: s.Region, Bucket: s.Bucket, PathStyle: s.PathStyle, Host: s.Host,
		Port: s.Port, User: s.User, HostKey: s.HostKey, Folder: s.Folder, KeepDaily: s.KeepDaily, KeepWeekly: s.KeepWeekly,
		KeepMonthly: s.KeepMonthly}.Normalize()
}

func (m *module) loadOffsite(ctx context.Context) (offsiteSettings, error) {
	var s offsiteSettings
	_, err := m.a.GetSetting(ctx, offsiteKey, &s)
	return s, err
}

func (m *module) loadSecret(ctx context.Context, s offsiteSettings) (offsite.Secret, error) {
	var sec offsite.Secret
	raw, err := m.a.GetSecret(ctx, offsiteSecretKey)
	if err != nil {
		return sec, err
	}
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &sec); err != nil {
			return sec, err
		}
	}
	if s.Kind == release.OffsiteSFTP && s.Auth == "key" {
		sec.Password = ""
		if sec.PrivateKey, err = m.a.GetSecret(ctx, offsiteSSHKey); err != nil {
			return sec, err
		}
	}
	return sec, nil
}

// offsiteConfig is the target the updater copies to, with the credentials sealed for it (the same credentials
// always seal the same way, so the updater's copy is rewritten only when something changed).
func (m *module) offsiteConfig(ctx context.Context) (release.Offsite, error) {
	s, err := m.loadOffsite(ctx)
	if err != nil || s.Kind == "" {
		return release.Offsite{}, err
	}
	sec, err := m.loadSecret(ctx, s)
	if err != nil {
		return release.Offsite{}, err
	}
	cfg := s.release()
	if cfg.Credentials, err = sec.Seal(m.a.Cfg.MasterKey); err != nil {
		return release.Offsite{}, err
	}
	return cfg, nil
}

// offsiteView is what the page shows about off-host copies (never a secret).
func (m *module) offsiteView(ctx context.Context, st *release.BackupStatus) (map[string]any, error) {
	out := map[string]any{}
	if key, err := m.a.GetSecret(ctx, offsiteSSHKey); err != nil {
		return nil, err
	} else if key != "" {
		if pub, err := offsite.PublicKey(key); err == nil {
			out["public_key"] = pub
		}
	}
	s, err := m.loadOffsite(ctx)
	if err != nil {
		return nil, err
	}
	if s.Kind == "" {
		out["settings"] = nil
		return out, nil
	}
	sec, err := m.loadSecret(ctx, s)
	if err != nil {
		return nil, err
	}
	out["settings"] = s
	out["label"] = offsite.Label(s.release())
	out["has_secret"] = sec.SecretKey != "" || sec.Password != "" || sec.PrivateKey != ""
	if n := len(sec.AccessKey); n > 4 {
		out["access_key_hint"] = "…" + sec.AccessKey[n-4:]
	}
	if s.HostKey != "" {
		if fp, err := offsite.Fingerprint(s.HostKey); err == nil {
			out["host_key_fingerprint"] = fp
			out["host_key_type"] = offsite.KeyType(s.HostKey)
		}
	}
	// Whether the updater works with these settings yet (an older updater ignores them).
	out["updater_has_settings"] = st != nil && st.Offsite != nil && st.Offsite.Target == offsite.Label(s.release())
	return out, nil
}

// offsiteInput is the settings form.
type offsiteInput struct {
	Kind        string `json:"kind"`
	Endpoint    string `json:"endpoint"`
	Region      string `json:"region"`
	Bucket      string `json:"bucket"`
	PathStyle   bool   `json:"path_style"`
	Host        string `json:"host"`
	Port        int    `json:"port"`
	User        string `json:"user"`
	Auth        string `json:"auth"`
	Folder      string `json:"folder"`
	KeepDaily   int    `json:"keep_daily"`
	KeepWeekly  int    `json:"keep_weekly"`
	KeepMonthly int    `json:"keep_monthly"`
	// Credentials; left empty, the stored ones are kept.
	AccessKey string `json:"access_key"`
	SecretKey string `json:"secret_key"`
	Password  string `json:"password"`
	// AcceptHostKey is the fingerprint of an SFTP server's new host key, which the administrator confirmed.
	AcceptHostKey string `json:"accept_host_key"`
}

// offsiteFailure is a test that did not pass, with what the page needs to offer pinning a changed host key.
type offsiteFailure struct {
	Error          string `json:"error"`
	HostKeyChanged bool   `json:"host_key_changed,omitempty"`
	Fingerprint    string `json:"fingerprint,omitempty"` // the key the SFTP server shows now
	KeyType        string `json:"key_type,omitempty"`    // and its type
}

// buildOffsite turns the form into settings and credentials, keeping stored credentials the form left empty and
// the pinned host key of the same SFTP server.
func (m *module) buildOffsite(ctx context.Context, in offsiteInput) (offsiteSettings, offsite.Secret, error) {
	var sec offsite.Secret
	cur, err := m.loadOffsite(ctx)
	if err != nil {
		return offsiteSettings{}, sec, err
	}
	stored, err := m.loadSecret(ctx, cur)
	if err != nil {
		return offsiteSettings{}, sec, err
	}
	keep := func(n, def int) int {
		if n == 0 {
			return def
		}
		return n
	}
	d := release.DefaultOffsiteKeep
	s := offsiteSettings{Kind: strings.TrimSpace(in.Kind), Folder: strings.Trim(strings.TrimSpace(in.Folder), "/"),
		KeepDaily: keep(in.KeepDaily, d.Daily), KeepWeekly: keep(in.KeepWeekly, d.Weekly), KeepMonthly: keep(in.KeepMonthly, d.Monthly)}
	for _, c := range []struct {
		n, max int
		what   string
	}{{s.KeepDaily, release.MaxKeepDaily, "days"}, {s.KeepWeekly, release.MaxKeepWeekly, "weeks"}, {s.KeepMonthly, release.MaxKeepMonthly, "months"}} {
		if c.n < 1 || c.n > c.max {
			return s, sec, httpx.BadRequest(fmt.Sprintf("keep between 1 and %d %s", c.max, c.what))
		}
	}
	if len(s.Folder) > 200 {
		return s, sec, httpx.BadRequest("keep the folder to 200 characters")
	}
	switch s.Kind {
	case release.OffsiteS3:
		s.Endpoint = strings.TrimRight(strings.TrimSpace(in.Endpoint), "/")
		if s.Endpoint != "" && !strings.Contains(s.Endpoint, "://") {
			s.Endpoint = "https://" + s.Endpoint
		}
		s.Region, s.Bucket, s.PathStyle = strings.TrimSpace(in.Region), strings.TrimSpace(in.Bucket), in.PathStyle
		sec.AccessKey, sec.SecretKey = strings.TrimSpace(in.AccessKey), strings.TrimSpace(in.SecretKey)
		if sec.AccessKey == "" && sec.SecretKey == "" && cur.Kind == release.OffsiteS3 {
			sec.AccessKey, sec.SecretKey = stored.AccessKey, stored.SecretKey
		}
		if sec.AccessKey == "" || sec.SecretKey == "" {
			return s, sec, httpx.BadRequest("enter the access key and the secret key")
		}
	case release.OffsiteSFTP:
		s.Host, s.User, s.Port = strings.TrimSpace(in.Host), strings.TrimSpace(in.User), in.Port
		if s.Port == 0 {
			s.Port = 22
		}
		s.Auth = in.Auth
		switch s.Auth {
		case "key":
			if sec.PrivateKey, err = m.a.GetSecret(ctx, offsiteSSHKey); err != nil {
				return s, sec, err
			}
			if sec.PrivateKey == "" {
				return s, sec, httpx.BadRequest("make a key first, and add its public key to the SFTP account")
			}
		case "password":
			sec.Password = in.Password
			if sec.Password == "" && cur.Kind == release.OffsiteSFTP && cur.Auth == "password" {
				sec.Password = stored.Password
			}
			if sec.Password == "" {
				return s, sec, httpx.BadRequest("enter the SFTP password")
			}
		default:
			return s, sec, httpx.BadRequest("choose how to sign in to the SFTP server: a key made here, or a password")
		}
		if cur.Kind == release.OffsiteSFTP && strings.EqualFold(cur.Host, s.Host) && cur.Port == s.Port {
			s.HostKey = cur.HostKey
		}
	default:
		return s, sec, httpx.BadRequest("choose S3-compatible storage or SFTP")
	}
	if p := offsite.Check(s.release()); p != "" {
		return s, sec, httpx.BadRequest(p)
	}
	return s, sec, nil
}

// testOffsite tries the settings. For SFTP it pins the host key a new server shows; a changed key of the same
// server is pinned only when its fingerprint is in AcceptHostKey.
func (m *module) testOffsite(ctx context.Context, s *offsiteSettings, sec offsite.Secret, accept string) (offsite.Probe, *offsiteFailure) {
	p, err := offsite.Test(ctx, s.release(), sec)
	if errors.Is(err, offsite.ErrHostKeyChanged) {
		key, fp, kerr := offsite.HostKeyOf(ctx, s.release())
		if kerr != nil {
			return p, &offsiteFailure{Error: kerr.Error()}
		}
		if accept == "" || accept != fp {
			kt := offsite.KeyType(key)
			return p, &offsiteFailure{Error: "The SFTP server's host key changed since the settings were saved. If the server was replaced or " +
				"reinstalled on purpose, check that its " + kt + " key is " + fp + " and pin it; otherwise someone may be in the way.",
				HostKeyChanged: true, Fingerprint: fp, KeyType: kt}
		}
		s.HostKey = key
		p, err = offsite.Test(ctx, s.release(), sec)
	}
	if err != nil {
		return p, &offsiteFailure{Error: err.Error()}
	}
	if s.Kind == release.OffsiteSFTP && p.HostKey != "" {
		s.HostKey = p.HostKey
	}
	return p, nil
}

// POST /system/backups/offsite/test: try settings without saving them.
func (m *module) testOffsiteSettings(w http.ResponseWriter, r *http.Request) error {
	var in offsiteInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	s, sec, err := m.buildOffsite(r.Context(), in)
	if err != nil {
		return err
	}
	p, fail := m.testOffsite(r.Context(), &s, sec, in.AcceptHostKey)
	if fail != nil {
		httpx.OK(w, map[string]any{"ok": false, "failure": fail})
		return nil
	}
	httpx.OK(w, map[string]any{"ok": true, "probe": p, "label": offsite.Label(s.release())})
	return nil
}

// PUT /system/backups/offsite: test the settings, then save them.
func (m *module) putOffsite(w http.ResponseWriter, r *http.Request) error {
	var in offsiteInput
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	s, sec, err := m.buildOffsite(ctx, in)
	if err != nil {
		return err
	}
	p, fail := m.testOffsite(ctx, &s, sec, in.AcceptHostKey)
	if fail != nil {
		if fail.HostKeyChanged {
			return httpx.Conflict(fail.Error)
		}
		return httpx.BadRequest("The settings were not saved: " + fail.Error)
	}
	s.SavedAt, s.SavedBy = time.Now().UTC(), auth.From(ctx).Name
	// The private key stays in its own setting; only what the form gave is stored here.
	stored := offsite.Secret{AccessKey: sec.AccessKey, SecretKey: sec.SecretKey, Password: sec.Password}
	raw, err := json.Marshal(stored)
	if err != nil {
		return err
	}
	if err := m.a.SetSecret(ctx, offsiteSecretKey, string(raw)); err != nil {
		return err
	}
	if err := m.a.SetSetting(ctx, offsiteKey, s); err != nil {
		return err
	}
	cfg := s.release()
	summary := fmt.Sprintf("Off-host copies to %s (%s), keeping %d daily, %d weekly, %d monthly", offsite.Label(cfg),
		map[string]string{release.OffsiteS3: "S3-compatible storage", release.OffsiteSFTP: "SFTP"}[s.Kind], s.KeepDaily, s.KeepWeekly, s.KeepMonthly)
	if p.Fingerprint != "" {
		summary += "; " + p.KeyType + " host key " + p.Fingerprint + " pinned"
	}
	m.a.Audit(r, "update", "backup_settings", "", 0, summary)
	if err := m.syncBackupConfig(ctx); err != nil {
		slog.Warn("hand the backup settings to the updater", "err", err)
	}
	return m.getBackups(w, r)
}

// DELETE /system/backups/offsite: stop copying off-host. Copies already made stay where they are; the key made
// here is kept, so turning copies on again needs no new entry in the SFTP account.
func (m *module) deleteOffsite(w http.ResponseWriter, r *http.Request) error {
	ctx := r.Context()
	s, err := m.loadOffsite(ctx)
	if err != nil {
		return err
	}
	if s.Kind == "" {
		return m.getBackups(w, r)
	}
	if err := m.a.SetSetting(ctx, offsiteKey, offsiteSettings{}); err != nil {
		return err
	}
	if err := m.a.SetSecret(ctx, offsiteSecretKey, ""); err != nil {
		return err
	}
	m.a.Audit(r, "update", "backup_settings", "", 0, "Turned off-host copies off (the copies at "+offsite.Label(s.release())+" stay there)")
	if err := m.syncBackupConfig(ctx); err != nil {
		slog.Warn("hand the backup settings to the updater", "err", err)
	}
	return m.getBackups(w, r)
}

// POST /system/backups/offsite/key {replace}: make the SSH key the updater signs in to SFTP with, and return its
// public key for the SFTP account. An existing key is returned as it is unless replace is set.
func (m *module) offsiteKey(w http.ResponseWriter, r *http.Request) error {
	var in struct {
		Replace bool `json:"replace"`
	}
	if err := httpx.Decode(r, &in); err != nil {
		return err
	}
	ctx := r.Context()
	cur, err := m.a.GetSecret(ctx, offsiteSSHKey)
	if err != nil {
		return err
	}
	if cur != "" && !in.Replace {
		pub, err := offsite.PublicKey(cur)
		if err != nil {
			return err
		}
		httpx.OK(w, map[string]any{"public_key": pub})
		return nil
	}
	private, pub, err := offsite.GenerateKey()
	if err != nil {
		return err
	}
	if err := m.a.SetSecret(ctx, offsiteSSHKey, private); err != nil {
		return err
	}
	what := "Made an SSH key for off-host copies"
	if cur != "" {
		what = "Replaced the SSH key for off-host copies (the old one no longer signs in)"
	}
	m.a.Audit(r, "update", "backup_settings", "", 0, what)
	if err := m.syncBackupConfig(ctx); err != nil {
		slog.Warn("hand the backup settings to the updater", "err", err)
	}
	httpx.OK(w, map[string]any{"public_key": pub})
	return nil
}

// POST /system/backups/{name}/copy: copy a backup off-host now.
func (m *module) copyBackup(w http.ResponseWriter, r *http.Request) error {
	name := chi.URLParam(r, "name")
	ctx := r.Context()
	s, err := m.loadOffsite(ctx)
	if err != nil {
		return err
	}
	if s.Kind == "" {
		return httpx.Conflict("Off-host copies are not set up.")
	}
	hb, ok, problem := m.updaterState()
	if !ok {
		return httpx.Conflict(problem)
	}
	if findBackup(hb, name) == nil {
		return httpx.NotFound("backup")
	}
	id, err := m.askUpdater(r, release.ActionCopy, name, "")
	if err != nil {
		return err
	}
	m.a.Audit(r, "copy", "server_backup", name, 0, "Asked to copy the server backup "+name+" to "+offsite.Label(s.release()))
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

// POST /system/backups/{name}/download: have the updater prepare the backup's archive for download.
func (m *module) prepareDownload(w http.ResponseWriter, r *http.Request) error {
	name := chi.URLParam(r, "name")
	hb, ok, problem := m.updaterState()
	if !ok {
		return httpx.Conflict(problem)
	}
	if findBackup(hb, name) == nil {
		return httpx.NotFound("backup")
	}
	id, err := m.askUpdater(r, release.ActionDownload, name, "")
	if err != nil {
		return err
	}
	m.a.Audit(r, "download", "server_backup", name, 0, "Asked for a download of the server backup "+name)
	httpx.JSON(w, http.StatusAccepted, map[string]any{"id": id})
	return nil
}

var downloadFileRe = regexp.MustCompile(`^[0-9a-f]{24}` + regexp.QuoteMeta(backuparchive.Ext) + `$`)

// GET /system/backups/downloads/{file}: send a prepared archive, once. It is deleted when it has been sent whole.
func (m *module) fetchDownload(w http.ResponseWriter, r *http.Request) error {
	file := chi.URLParam(r, "file")
	if m.a.Cfg.UpdateDir == "" || !downloadFileRe.MatchString(file) {
		return httpx.NotFound("download")
	}
	var job *release.BackupJob
	if st := m.readBackupStatus(); st != nil {
		for i := range st.Jobs {
			if st.Jobs[i].File == file && st.Jobs[i].State == release.JobDone {
				job = &st.Jobs[i]
			}
		}
	}
	path := filepath.Join(m.a.Cfg.UpdateDir, release.DownloadDir, file)
	f, err := os.Open(path)
	if job == nil || err != nil {
		if f != nil {
			f.Close()
		}
		return &httpx.Error{Status: http.StatusNotFound, Code: "not_found",
			Message: "This download is gone: a download is deleted once it is fetched, or after an hour. Prepare it again."}
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", "application/octet-stream")
	h.Set("Content-Disposition", `attachment; filename="`+job.Name+backuparchive.Ext+`"`)
	h.Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	h.Set("Cache-Control", "no-store")
	n, err := io.Copy(w, f)
	if err != nil || n != info.Size() {
		slog.Warn("a backup download was cut off", "backup", job.Name, "sent", n, "err", err)
		return nil
	}
	f.Close()
	if err := os.Remove(path); err != nil {
		slog.Warn("delete a sent download", "err", err)
	}
	m.a.Audit(r, "downloaded", "server_backup", job.Name, 0, fmt.Sprintf("Downloaded the server backup %s (%s, encrypted with the master key)", job.Name, sizeText(n)))
	return nil
}

func sizeText(n int64) string {
	switch {
	case n >= 1<<30:
		return fmt.Sprintf("%.1f GB", float64(n)/(1<<30))
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	default:
		return fmt.Sprintf("%d KB", (n+1023)/1024)
	}
}
