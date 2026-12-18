// Package offsite copies backup archives to an off-host target (docs/self-update.md, "Off-host copies"):
// S3-compatible object storage or an SFTP server. The updater uses it to copy, list, and prune archives; the server
// uses it to test settings before saving them.
package offsite

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"kajigger/internal/backuparchive"
	"kajigger/internal/release"
)

// Secret holds a target's credentials. Only the server's vault and the updater (after OpenCredentials) see it.
type Secret struct {
	AccessKey  string `json:"access_key,omitempty"`
	SecretKey  string `json:"secret_key,omitempty"`
	Password   string `json:"password,omitempty"`
	PrivateKey string `json:"private_key,omitempty"` // OpenSSH private key, made by GenerateKey
}

// Seal seals the secret for the updater.
func (s Secret) Seal(master []byte) (string, error) {
	raw, err := json.Marshal(s)
	if err != nil {
		return "", err
	}
	return backuparchive.SealCredentials(master, raw)
}

// OpenSecret opens what Seal sealed.
func OpenSecret(master []byte, sealed string) (Secret, error) {
	var s Secret
	raw, err := backuparchive.OpenCredentials(master, sealed)
	if err != nil {
		return s, err
	}
	err = json.Unmarshal(raw, &s)
	return s, err
}

// Archive is one archive on a target.
type Archive struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// Backup is the name of the backup an archive holds.
func (a Archive) Backup() string { return strings.TrimSuffix(a.Name, backuparchive.Ext) }

// ArchiveName is the file name of the archive of a backup.
func ArchiveName(backup string) string { return backup + backuparchive.Ext }

func isArchiveName(name string) bool {
	b, ok := strings.CutSuffix(name, backuparchive.Ext)
	return ok && backuparchive.NameRe.MatchString(b)
}

// Target is an open connection to an off-host target. Names are archive file names (ArchiveName); List returns
// only archives, never other files in the folder.
type Target interface {
	// Put writes an archive; sizeHint is about how big it is (multipart uploads choose their part size from it).
	Put(ctx context.Context, name string, sizeHint int64, r io.Reader) error
	List(ctx context.Context) ([]Archive, error)
	Get(ctx context.Context, name string) (io.ReadCloser, error)
	Delete(ctx context.Context, name string) error
	Close() error
}

// bucketName is the characters S3 and the S3-compatible stores allow in a bucket name. Holding to them also keeps
// the name from changing a request's host or path: the default address style puts the bucket in front of the host.
var bucketName = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$`)

// bucketProblem says what is wrong with a bucket name, or "" when nothing is.
func bucketProblem(b string) string {
	if !bucketName.MatchString(b) {
		return "the bucket name may contain only letters, digits, dots, hyphens, and underscores, and must start and end with a letter or digit"
	}
	return ""
}

// dialer connects to a target. Administrators choose the address, and it may be on the server's own network, so
// private and loopback addresses are allowed. Link-local addresses (169.254.0.0/16 and fe80::/10) are refused: cloud
// hosts answer metadata requests there, and no storage lives there. The check runs on the address actually dialed,
// after the host name is looked up.
func dialer() *net.Dialer {
	return &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second, Control: refuseLinkLocal}
}

func refuseLinkLocal(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil && (ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
		return fmt.Errorf("%s is a link-local address, where no off-host storage lives", host)
	}
	return nil
}

// Check reports what is missing from settings before a connection is tried ("" when nothing).
func Check(cfg release.Offsite) string {
	switch cfg.Kind {
	case release.OffsiteS3:
		switch {
		case cfg.Endpoint == "":
			return "the endpoint is needed"
		case cfg.Bucket == "":
			return "the bucket is needed"
		case bucketProblem(cfg.Bucket) != "":
			return bucketProblem(cfg.Bucket)
		}
	case release.OffsiteSFTP:
		switch {
		case cfg.Host == "":
			return "the SFTP server's host name is needed"
		case cfg.User == "":
			return "the SFTP user is needed"
		case cfg.Port < 1 || cfg.Port > 65535:
			return "the port must be between 1 and 65535"
		}
	default:
		return "choose S3-compatible storage or SFTP"
	}
	if strings.Contains(cfg.Folder, "..") || strings.ContainsAny(cfg.Folder, "\\\x00\r\n") {
		return "the folder may not contain .., backslashes, or line breaks"
	}
	return ""
}

// Open connects to the target. An SFTP target must have a pinned host key.
func Open(ctx context.Context, cfg release.Offsite, sec Secret) (Target, error) {
	if p := Check(cfg); p != "" {
		return nil, errors.New(p)
	}
	if cfg.Kind == release.OffsiteS3 {
		return newS3(cfg, sec)
	}
	return dialSFTP(ctx, cfg, sec, nil)
}

// Label names the target for people: "bucket/folder at storage.example.com" or "user@host:folder".
func Label(cfg release.Offsite) string {
	switch cfg.Kind {
	case release.OffsiteS3:
		host := strings.TrimPrefix(strings.TrimPrefix(cfg.Endpoint, "https://"), "http://")
		return strings.TrimSuffix(cfg.Bucket+"/"+strings.Trim(cfg.Folder, "/"), "/") + " at " + strings.TrimSuffix(host, "/")
	case release.OffsiteSFTP:
		port := ""
		if cfg.Port != 0 && cfg.Port != 22 {
			port = fmt.Sprintf(" (port %d)", cfg.Port)
		}
		return cfg.User + "@" + cfg.Host + ":" + nonEmpty(strings.TrimSpace(cfg.Folder), ".") + port
	}
	return ""
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

// Probe is what a test of new settings found.
type Probe struct {
	// HostKey is the SFTP server's host key (authorized_keys format), to pin, and Fingerprint its SHA-256.
	HostKey     string `json:"host_key,omitempty"`
	Fingerprint string `json:"fingerprint,omitempty"`
	KeyType     string `json:"key_type,omitempty"` // ED25519, ECDSA, or RSA, to check the fingerprint against the right key
	Archives    int    `json:"archives"`           // archives already in the folder
	// Warning is set when the test file could be written but not deleted: copies work, retention will not.
	Warning string `json:"warning,omitempty"`
}

// Test tries settings: it connects (for SFTP, accepting the host key it is shown unless one is pinned, and
// returning it), writes a small file, reads it back, lists the folder, and deletes the file.
func Test(ctx context.Context, cfg release.Offsite, sec Secret) (Probe, error) {
	var p Probe
	if msg := Check(cfg); msg != "" {
		return p, errors.New(msg)
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	var t Target
	var err error
	var lister func(func(string) bool) ([]Archive, error)
	if cfg.Kind == release.OffsiteS3 {
		var s *s3Target
		if s, err = newS3(cfg, sec); err == nil {
			t, lister = s, func(keep func(string) bool) ([]Archive, error) { return s.list(ctx, keep) }
		}
	} else {
		var seen ssh.PublicKey
		var s *sftpTarget
		if s, err = dialSFTP(ctx, cfg, sec, &seen); err == nil {
			t, lister = s, s.list
			key := seen
			if cfg.HostKey != "" {
				key, _, _, _, _ = ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
			}
			if key != nil {
				p.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key)))
				p.Fingerprint = ssh.FingerprintSHA256(key)
				p.KeyType = keyTypeName(key.Type())
			}
		}
	}
	if err != nil {
		return p, err
	}
	defer t.Close()
	var b [8]byte
	_, _ = rand.Read(b[:])
	probe := ".it-kajigger-test-" + hex.EncodeToString(b[:])
	body := []byte("IT-Kajigger tests that it can write here. This file is deleted at once.\n")
	if err := t.Put(ctx, probe, int64(len(body)), bytes.NewReader(body)); err != nil {
		return p, fmt.Errorf("cannot write: %w", err)
	}
	if r, err := t.Get(ctx, probe); err != nil {
		return p, fmt.Errorf("cannot read back what was written: %w", err)
	} else {
		got, err := io.ReadAll(io.LimitReader(r, 4096))
		r.Close()
		if err != nil || !bytes.Equal(got, body) {
			return p, errors.New("what was read back differs from what was written")
		}
	}
	found, err := lister(func(n string) bool { return n == probe || isArchiveName(n) })
	if err != nil {
		return p, fmt.Errorf("cannot list the folder: %w", err)
	}
	listed := false
	for _, a := range found {
		if a.Name == probe {
			listed = true
		} else {
			p.Archives++
		}
	}
	if !listed {
		return p, errors.New("a file just written does not show in the folder's listing")
	}
	if err := t.Delete(ctx, probe); err != nil {
		p.Warning = "The test file " + probe + " could not be deleted (" + err.Error() + "). Copies will work, but old ones will not be deleted: retention needs permission to delete."
	}
	return p, nil
}

// KeyType names the type of a key in authorized_keys format as ssh-keygen -l does (ED25519, ECDSA, RSA): a server
// has a key of each type, so the fingerprint is checked against the key of this type.
func KeyType(authorized string) string {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		return ""
	}
	return keyTypeName(k.Type())
}

func keyTypeName(t string) string {
	switch {
	case t == ssh.KeyAlgoED25519:
		return "ED25519"
	case strings.HasPrefix(t, "ecdsa-sha2-"):
		return "ECDSA"
	case t == ssh.KeyAlgoRSA:
		return "RSA"
	}
	return t
}

// Fingerprint returns the SHA-256 fingerprint of a key in authorized_keys format.
func Fingerprint(authorized string) (string, error) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorized))
	if err != nil {
		return "", err
	}
	return ssh.FingerprintSHA256(k), nil
}

// GenerateKey makes an Ed25519 key pair for SFTP: the private key (OpenSSH format, for the vault) and the public
// key (authorized_keys format, for the SFTP account).
func GenerateKey() (private, public string, err error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return "", "", err
	}
	block, err := ssh.MarshalPrivateKey(priv, "it-kajigger backups")
	if err != nil {
		return "", "", err
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return "", "", err
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))) + " it-kajigger-backups", nil
}

// PublicKey returns the authorized_keys line of a private key made by GenerateKey.
func PublicKey(private string) (string, error) {
	signer, err := ssh.ParsePrivateKey([]byte(private))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey()))) + " it-kajigger-backups", nil
}
