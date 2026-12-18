package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/release"
)

// digestFunc returns the manifest digest a registry serves for image:tag.
type digestFunc func(image, tag string) (string, error)

// checkManifest is `release check`: before the maintainer signs a draft release, its manifest must name the version
// being released and the expected image repositories, and each digest must be the one the registry serves for that
// version's tag. This catches a manifest that does not describe the images the release job pushed. It cannot tell
// whether those images were built from the tagged commit; deploy/sign-release.sh checks the run and the tag for that.
func checkManifest(raw []byte, version, image string, digest digestFunc) (*release.Manifest, error) {
	if version == "" || image == "" {
		return nil, errors.New("give -version and -image")
	}
	var m release.Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	switch {
	case m.Version != version:
		return nil, fmt.Errorf("the manifest names version %s, not %s", m.Version, version)
	case m.Image != image:
		return nil, fmt.Errorf("the manifest names image %s, not %s", m.Image, image)
	case m.UpdaterImage != image+"-updater":
		return nil, fmt.Errorf("the manifest names updater image %s, not %s-updater", m.UpdaterImage, image)
	case len(m.AgentBuilds) > 0:
		return nil, errors.New("the manifest lists agent builds; releases carry them in the server image")
	}
	for _, c := range []struct{ image, digest string }{{m.Image, m.Digest}, {m.UpdaterImage, m.UpdaterDigest}} {
		got, err := digest(c.image, m.Version)
		if err != nil {
			return nil, fmt.Errorf("%s:%s: %w", c.image, m.Version, err)
		}
		if got != c.digest {
			return nil, fmt.Errorf("the registry serves %s for %s:%s, but the manifest says %s", got, c.image, m.Version, c.digest)
		}
	}
	return &m, nil
}

var (
	registryHTTP = &http.Client{Timeout: 30 * time.Second}
	digestRe     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// registryDigest asks ghcr.io which digest it serves for image:tag, with an anonymous pull token (release images are
// public).
func registryDigest(image, tag string) (string, error) {
	host, repo, ok := strings.Cut(image, "/")
	if !ok || host != "ghcr.io" {
		return "", errors.New("only ghcr.io images can be checked")
	}
	return registryDigestAt("https://"+host, host, repo, tag)
}

// registryDigestAt does the work of registryDigest against any registry base URL that hands out tokens at /token.
func registryDigestAt(base, service, repo, tag string) (string, error) {
	q := url.Values{"scope": {"repository:" + repo + ":pull"}, "service": {service}}
	resp, err := registryHTTP.Get(base + "/token?" + q.Encode())
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("pull token: HTTP %d", resp.StatusCode)
	}
	var tok struct {
		Token string `json:"token"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&tok); err != nil || tok.Token == "" {
		return "", errors.New("pull token: no token in the answer")
	}
	req, err := http.NewRequest(http.MethodHead, base+"/v2/"+repo+"/manifests/"+url.PathEscape(tag), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+tok.Token)
	// Every manifest type the release job can push: an index when build attestations are attached, else a manifest.
	req.Header.Set("Accept", strings.Join([]string{
		"application/vnd.oci.image.index.v1+json",
		"application/vnd.docker.distribution.manifest.list.v2+json",
		"application/vnd.oci.image.manifest.v1+json",
		"application/vnd.docker.distribution.manifest.v2+json",
	}, ", "))
	mresp, err := registryHTTP.Do(req)
	if err != nil {
		return "", err
	}
	mresp.Body.Close()
	if mresp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("manifest: HTTP %d", mresp.StatusCode)
	}
	d := mresp.Header.Get("Docker-Content-Digest")
	if !digestRe.MatchString(d) {
		return "", fmt.Errorf("manifest: no usable digest in the answer (%q)", d)
	}
	return d, nil
}
