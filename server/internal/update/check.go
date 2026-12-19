package update

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"kajigger/internal/release"
	"kajigger/internal/version"
)

// checkStatus is the stored result of the last release check (settings "update.status").
type checkStatus struct {
	CheckedAt *time.Time   `json:"checked_at"`
	Error     string       `json:"error,omitempty"`
	Latest    *releaseInfo `json:"latest,omitempty"`
}

// releaseInfo is the newest release that passed verification.
type releaseInfo struct {
	Version     string           `json:"version"`
	Name        string           `json:"name"`
	NotesURL    string           `json:"notes_url"`
	Notes       string           `json:"notes"` // the release description (Markdown), at most 64 KiB
	PublishedAt time.Time        `json:"published_at"`
	Prerelease  bool             `json:"prerelease"`
	MinFrom     string           `json:"min_from,omitempty"`
	Schema      string           `json:"schema,omitempty"`
	AgentBuilds int              `json:"agent_builds"`
	Manifest    string           `json:"manifest"`  // release.json exactly as signed
	Signature   string           `json:"signature"` // release.json.sig
	Assets      map[string]asset `json:"assets"`
}

// asset is one file attached to a GitHub release.
type asset struct {
	URL        string `json:"url"`         // API address (needs Accept: application/octet-stream)
	BrowserURL string `json:"browser_url"` // public download address
	Size       int64  `json:"size"`
}

// ghRelease is the part of GitHub's release object the check reads.
type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	HTMLURL     string    `json:"html_url"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		URL                string `json:"url"`
		BrowserDownloadURL string `json:"browser_download_url"`
		Size               int64  `json:"size"`
	} `json:"assets"`
}

var httpClient = &http.Client{Timeout: 60 * time.Second}

// downloadClient fetches release files (agent builds up to 200 MB). It has no overall deadline, which would
// fail a large file on a slow link, only one for the server to start answering; the caller's context bounds the rest.
var downloadClient = &http.Client{Transport: &http.Transport{
	Proxy: http.ProxyFromEnvironment, ResponseHeaderTimeout: 60 * time.Second, TLSHandshakeTimeout: 15 * time.Second,
	IdleConnTimeout: 90 * time.Second,
}}

// checkLoop checks once a day, a few minutes after startup and then about every 24 hours.
func (m *module) checkLoop(ctx context.Context) {
	t := time.NewTimer(3 * time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		t.Reset(time.Hour)
		if m.a.Maint.Active() {
			continue
		}
		cfg, err := m.loadConfig(ctx)
		if err != nil || !cfg.Enabled || !version.IsRelease(version.Version) || version.PublicKey() == "" {
			continue
		}
		var st checkStatus
		if _, err := m.a.GetSetting(ctx, statusKey, &st); err != nil {
			continue
		}
		// Daily, with up to an hour of spread so a fleet of servers does not call GitHub at the same minute. The alpha
		// channel checks every hour (this loop's tick): its builds can come several times a day.
		every := 23*time.Hour + time.Duration(rand.IntN(60))*time.Minute
		if cfg.Channel == "alpha" {
			every = 50 * time.Minute
		}
		if st.CheckedAt != nil && time.Since(*st.CheckedAt) < every {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
		res, err := m.check(cctx)
		cancel()
		if err != nil {
			slog.Warn("release check", "err", err)
		} else if res.Error != "" {
			slog.Warn("release check", "problem", res.Error)
		}
	}
}

// check asks GitHub for releases, verifies the newest eligible one, and stores the result. An error is returned
// only when the result could not be stored; problems with GitHub or the release go into checkStatus.Error.
func (m *module) check(ctx context.Context) (*checkStatus, error) {
	now := time.Now()
	st := &checkStatus{CheckedAt: &now}
	var prev checkStatus
	if _, err := m.a.GetSetting(ctx, statusKey, &prev); err != nil {
		return nil, err
	}
	latest, err := m.fetchLatest(ctx)
	if err != nil {
		st.Error = err.Error()
		st.Latest = prev.Latest // keep showing what was found before
	} else {
		st.Latest = latest
	}
	if err := m.a.SetSetting(ctx, statusKey, st); err != nil {
		return nil, err
	}
	return st, nil
}

func (m *module) fetchLatest(ctx context.Context) (*releaseInfo, error) {
	if version.PublicKey() == "" {
		return nil, errors.New("this build has no release signing key, so it cannot verify releases")
	}
	cfg, err := m.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	token, err := m.a.GetSecret(ctx, tokenKey)
	if err != nil {
		return nil, err
	}
	raw, err := get(ctx, apiBase()+"/repos/"+cfg.Repo+"/releases?per_page=100", token, "application/vnd.github+json", 4<<20)
	if err != nil {
		return nil, fmt.Errorf("GitHub: %w", err)
	}
	var list []ghRelease
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, errors.New("GitHub sent a release list this server cannot read")
	}
	var cands []ghRelease
	for _, r := range list {
		v := strings.TrimPrefix(r.TagName, "v")
		if !r.Draft && offered(cfg.Channel, v, r.Prerelease) {
			cands = append(cands, r)
		}
	}
	if len(cands) == 0 {
		return nil, nil
	}
	sort.Slice(cands, func(i, j int) bool {
		return version.Compare(strings.TrimPrefix(cands[i].TagName, "v"), strings.TrimPrefix(cands[j].TagName, "v")) > 0
	})
	r := cands[0]
	v := strings.TrimPrefix(r.TagName, "v")
	info := &releaseInfo{Version: v, Name: r.Name, NotesURL: r.HTMLURL, PublishedAt: r.PublishedAt,
		Prerelease: r.Prerelease || version.IsPrerelease(v), Assets: map[string]asset{}}
	if len(r.Body) > 64<<10 {
		info.Notes = r.Body[:64<<10] + "\n\n…"
	} else {
		info.Notes = r.Body
	}
	for _, a := range r.Assets {
		info.Assets[a.Name] = asset{URL: a.URL, BrowserURL: a.BrowserDownloadURL, Size: a.Size}
	}
	manAsset, ok1 := info.Assets["release.json"]
	sigAsset, ok2 := info.Assets["release.json.sig"]
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("release %s has no signed release.json, so it cannot be installed from here", v)
	}
	man, err := download(ctx, manAsset, token, 256<<10)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", v, err)
	}
	sig, err := download(ctx, sigAsset, token, 4<<10)
	if err != nil {
		return nil, fmt.Errorf("release %s: %w", v, err)
	}
	mf, err := release.Verify(man, string(sig), version.PublicKey())
	if err != nil {
		return nil, fmt.Errorf("release %s failed verification: %w", v, err)
	}
	if mf.Version != v {
		return nil, fmt.Errorf("release %s failed verification: its manifest is for version %s", v, mf.Version)
	}
	for _, b := range mf.AgentBuilds {
		if _, ok := info.Assets[b.Asset]; !ok {
			return nil, fmt.Errorf("release %s lists agent build %s, but the file is not attached", v, b.Asset)
		}
	}
	info.Manifest, info.Signature = string(man), strings.TrimSpace(string(sig))
	info.MinFrom, info.Schema, info.AgentBuilds = mf.MinFrom, mf.Schema, len(mf.AgentBuilds)
	if mf.NotesURL != "" && info.NotesURL == "" {
		info.NotesURL = mf.NotesURL
	}
	return info, nil
}

// download fetches a release asset: through the API with the token (private repositories), otherwise from the
// public download address.
func download(ctx context.Context, a asset, token string, limit int64) ([]byte, error) {
	if token != "" && a.URL != "" {
		return get(ctx, a.URL, token, "application/octet-stream", limit)
	}
	if a.BrowserURL == "" {
		return nil, errors.New("asset has no download address")
	}
	return get(ctx, a.BrowserURL, "", "application/octet-stream", limit)
}

// get performs one GET. The token goes only to the address asked for: Go drops the Authorization header when a
// redirect leaves that host (GitHub redirects asset downloads to its storage).
func get(ctx context.Context, url, token, accept string, limit int64) ([]byte, error) {
	resp, err := open(ctx, url, token, accept)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > limit {
		return nil, errors.New("the download is larger than expected")
	}
	return raw, nil
}

func open(ctx context.Context, url, token, accept string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "IT-Kajigger-server/"+version.Version)
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	if token != "" && tokenHost(req.URL) {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := httpClient
	if accept == "application/octet-stream" {
		client = downloadClient
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		switch resp.StatusCode {
		case http.StatusUnauthorized:
			return nil, errors.New("the GitHub token was refused (401)")
		case http.StatusNotFound:
			if token == "" {
				return nil, errors.New("not found (404); a private repository needs a GitHub token")
			}
			return nil, errors.New("not found (404); check the repository name and that the token can read it")
		case http.StatusForbidden, http.StatusTooManyRequests:
			return nil, fmt.Errorf("GitHub refused the request (%d), probably its rate limit; try again later", resp.StatusCode)
		}
		return nil, fmt.Errorf("unexpected answer %d", resp.StatusCode)
	}
	return resp, nil
}

// tokenHost reports whether the GitHub token may go to u: the GitHub API (or the configured stand-in) and
// github.com only. Asset addresses come from GitHub's answers and the database, and must never carry the token
// anywhere else.
func tokenHost(u *url.URL) bool {
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1")) {
		return false
	}
	host := strings.ToLower(u.Host)
	if api, err := url.Parse(apiBase()); err == nil && host == strings.ToLower(api.Host) {
		return true
	}
	return host == "github.com"
}

// offered reports whether a server on channel is offered release version v. A release GitHub marks as a pre-release
// without a pre-release version counts as beta.
func offered(channel, v string, prerelease bool) bool {
	rel := version.Channel(v)
	if rel == "" {
		return false
	}
	if rel == "stable" && prerelease {
		rel = "beta"
	}
	return version.OnChannel(channel, rel)
}
