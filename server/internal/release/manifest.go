// Package release is what the server and the updater share for server self-updates (docs/self-update.md): the
// signed release manifest and the files the two exchange in the shared update folder. It has no database code so
// the updater can use it without one.
package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"kajigger/internal/version"
)

// Manifest is release.json: what one release consists of, pinned by content hash. It is signed with the project's
// release key; nothing in it is trusted before the signature checks out.
type Manifest struct {
	Version    string    `json:"version"`
	ReleasedAt time.Time `json:"released_at"`
	NotesURL   string    `json:"notes_url,omitempty"`
	// Image is the server image repository without tag ("ghcr.io/slopapalooza/it-kajigger"); Digest its
	// manifest digest ("sha256:…"). The updater pulls Image@Digest, never a tag.
	Image  string `json:"image"`
	Digest string `json:"digest"`
	// UpdaterImage and UpdaterDigest are the matching updater image.
	UpdaterImage  string `json:"updater_image"`
	UpdaterDigest string `json:"updater_digest"`
	// MinFrom is the oldest version that may update straight to this one ("" = any).
	MinFrom string `json:"min_from,omitempty"`
	// Schema is the newest migration file in the release, for display.
	Schema string `json:"schema,omitempty"`
	// AgentBuilds are agent and tray builds attached to the release (0.1.0 only). After a successful update the
	// server imports them like a manual upload, without rolling them out. Later releases carry every Windows build in
	// the server image instead (rmm/bundle.go) and leave this empty.
	AgentBuilds []AgentBuild `json:"agent_builds,omitempty"`
}

// AgentBuild is one agent or tray program attached to a release.
type AgentBuild struct {
	Component string `json:"component"` // agent or tray
	Version   string `json:"version"`
	OS        string `json:"os"`
	Arch      string `json:"arch"`
	Asset     string `json:"asset"` // file name of the release asset
	SHA256    string `json:"sha256"`
	Size      int64  `json:"size"`
}

var (
	imageRe   = regexp.MustCompile(`^[a-z0-9]+([._-][a-z0-9]+)*(\.[a-z0-9-]+)*(:[0-9]{1,5})?(/[a-z0-9]+([._-][a-z0-9]+)*)+$`)
	digestRe  = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	assetRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	agentVers = regexp.MustCompile(`^\d+\.\d+\.\d+([.-][0-9A-Za-z.-]+)?$`)
)

// ImageRef is the reference the server image is pulled and run by: repository, tag for people, digest for Docker.
func (m *Manifest) ImageRef() string { return m.Image + ":" + m.Version + "@" + m.Digest }

// UpdaterRef is the updater image reference.
func (m *Manifest) UpdaterRef() string {
	return m.UpdaterImage + ":" + m.Version + "@" + m.UpdaterDigest
}

// Validate checks every field the updater passes to Docker or the server turns into a download.
func (m *Manifest) Validate() error {
	switch {
	case !version.IsRelease(m.Version):
		return fmt.Errorf("manifest: version %q is not a release version", m.Version)
	case !imageRe.MatchString(m.Image) || !digestRe.MatchString(m.Digest):
		return errors.New("manifest: image or digest is malformed")
	case !imageRe.MatchString(m.UpdaterImage) || !digestRe.MatchString(m.UpdaterDigest):
		return errors.New("manifest: updater image or digest is malformed")
	case m.MinFrom != "" && !version.IsRelease(m.MinFrom):
		return errors.New("manifest: min_from is not a release version")
	}
	for _, b := range m.AgentBuilds {
		if (b.Component != "agent" && b.Component != "tray") || !agentVers.MatchString(b.Version) ||
			!assetRe.MatchString(b.Asset) || !sha256Re.MatchString(b.SHA256) || b.Size <= 0 || b.Size > 200<<20 {
			return fmt.Errorf("manifest: agent build %q is malformed", b.Asset)
		}
		if b.OS != "windows" || (b.Arch != "x86_64" && b.Arch != "aarch64") {
			return fmt.Errorf("manifest: agent build %q has an unsupported os or arch", b.Asset)
		}
	}
	return nil
}

// Verify checks the signature of raw manifest bytes against a base64 Ed25519 public key and returns the parsed,
// validated manifest. sig is the base64 signature (release.json.sig).
func Verify(raw []byte, sig, publicKey string) (*Manifest, error) {
	if strings.TrimSpace(publicKey) == "" {
		return nil, errors.New("this build has no release signing key, so it cannot verify releases")
	}
	pub, err := base64.StdEncoding.DecodeString(strings.TrimSpace(publicKey))
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errors.New("the release signing key is malformed")
	}
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(sig))
	if err != nil || len(s) != ed25519.SignatureSize {
		return nil, errors.New("the release signature is malformed")
	}
	if !ed25519.Verify(ed25519.PublicKey(pub), raw, s) {
		return nil, errors.New("the release signature does not match: the release was not signed with this project's key, or it was changed")
	}
	var m Manifest
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if err := dec.Decode(&m); err != nil {
		return nil, fmt.Errorf("manifest: %w", err)
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	return &m, nil
}

// GenerateKey returns a new release key pair: the base64 public key and the base64 32-byte private seed.
func GenerateKey() (pub, seed string, err error) {
	p, k, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(p), base64.StdEncoding.EncodeToString(k.Seed()), nil
}

// Sign signs raw manifest bytes with a base64 private seed and returns the base64 signature.
func Sign(raw []byte, seed string) (string, error) {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seed))
	if err != nil || len(s) != ed25519.SeedSize {
		return "", errors.New("the private key must be a base64 32-byte Ed25519 seed (from `kajigger release keygen`)")
	}
	return base64.StdEncoding.EncodeToString(ed25519.Sign(ed25519.NewKeyFromSeed(s), raw)), nil
}

// PublicKeyOf returns the base64 public key for a base64 private seed.
func PublicKeyOf(seed string) (string, error) {
	s, err := base64.StdEncoding.DecodeString(strings.TrimSpace(seed))
	if err != nil || len(s) != ed25519.SeedSize {
		return "", errors.New("malformed private key")
	}
	return base64.StdEncoding.EncodeToString(ed25519.NewKeyFromSeed(s).Public().(ed25519.PublicKey)), nil
}
