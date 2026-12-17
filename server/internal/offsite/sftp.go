package offsite

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kajigger/internal/release"
)

// An SFTP server. The server's host key must be the one pinned when the settings were saved; an archive is written
// as name.partial and renamed when complete, so a copy cut short never looks like an archive.

type sftpTarget struct {
	conn   *ssh.Client
	client *sftp.Client
	folder string
	stop   func() bool
}

// ErrHostKeyChanged means the SFTP server showed a host key other than the pinned one.
var ErrHostKeyChanged = errors.New("the SFTP server's host key is not the one pinned when the off-host settings were saved " +
	"(if the server was replaced on purpose, save the settings again to pin its new key)")

// preferredHostKeyAlgorithms is the order host key types are asked for when none is pinned: OpenSSH's, so the key
// pinned is the one an administrator most likely knows (ED25519 on most servers). SHA-1 RSA signatures are left
// out, as OpenSSH does.
var preferredHostKeyAlgorithms = []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}

// hostKeyAlgorithms asks only for the pinned key's type, so a server that adds a key type later is not taken for a
// changed one.
func hostKeyAlgorithms(pinned ssh.PublicKey) []string {
	switch {
	case pinned == nil:
		return preferredHostKeyAlgorithms
	case pinned.Type() == ssh.KeyAlgoRSA:
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pinned.Type()}
}

// dialSFTP connects. With a pinned host key only that key is accepted; without one (testing new settings) any key
// is, and seen receives it.
func dialSFTP(ctx context.Context, cfg release.Offsite, sec Secret, seen *ssh.PublicKey) (*sftpTarget, error) {
	if cfg.Host == "" || cfg.User == "" {
		return nil, errors.New("the SFTP server's host name and user are needed")
	}
	var auth []ssh.AuthMethod
	switch {
	case sec.PrivateKey != "":
		signer, err := ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		if err != nil {
			return nil, fmt.Errorf("the SFTP key is unreadable: %w", err)
		}
		auth = append(auth, ssh.PublicKeys(signer))
	case sec.Password != "":
		pw := sec.Password
		auth = append(auth, ssh.Password(pw), ssh.KeyboardInteractive(func(_, _ string, qs []string, _ []bool) ([]string, error) {
			answers := make([]string, len(qs))
			for i := range answers {
				answers[i] = pw
			}
			return answers, nil
		}))
	default:
		return nil, errors.New("a password or a key is needed for the SFTP server")
	}
	var hostKey ssh.HostKeyCallback
	var pinned ssh.PublicKey
	if cfg.HostKey != "" {
		var err error
		pinned, _, _, _, err = ssh.ParseAuthorizedKey([]byte(cfg.HostKey))
		if err != nil {
			return nil, errors.New("the pinned SFTP host key is unreadable; save the off-host settings again")
		}
		hostKey = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			if key.Type() != pinned.Type() || string(key.Marshal()) != string(pinned.Marshal()) {
				return ErrHostKeyChanged
			}
			return nil
		}
	} else {
		if seen == nil {
			return nil, errors.New("the SFTP server's host key is not pinned; save the off-host settings again")
		}
		hostKey = func(_ string, _ net.Addr, key ssh.PublicKey) error {
			*seen = key
			return nil
		}
	}
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("cannot reach %s: %w", addr, err)
	}
	_ = raw.SetDeadline(time.Now().Add(time.Minute)) // for the handshake
	c, chans, reqs, err := ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: cfg.User, Auth: auth, HostKeyCallback: hostKey,
		HostKeyAlgorithms: hostKeyAlgorithms(pinned), Timeout: 30 * time.Second, ClientVersion: "SSH-2.0-IT-Kajigger"})
	if err != nil {
		raw.Close()
		// A server without a key of the pinned type has changed its key too.
		if errors.Is(err, ErrHostKeyChanged) || (pinned != nil && strings.Contains(err.Error(), "no common algorithm for host key")) {
			return nil, ErrHostKeyChanged
		}
		if strings.Contains(err.Error(), "unable to authenticate") {
			return nil, fmt.Errorf("%s refused the user %s with this %s", cfg.Host, cfg.User, map[bool]string{true: "key", false: "password"}[sec.PrivateKey != ""])
		}
		return nil, fmt.Errorf("SSH to %s: %w", addr, err)
	}
	_ = raw.SetDeadline(time.Time{})
	conn := ssh.NewClient(c, chans, reqs)
	client, err := sftp.NewClient(conn)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("%s does not offer SFTP to %s: %w", cfg.Host, cfg.User, err)
	}
	folder := strings.TrimRight(strings.TrimSpace(cfg.Folder), "/")
	if folder == "" {
		folder = "."
	}
	t := &sftpTarget{conn: conn, client: client, folder: folder}
	// The SFTP calls take no context: closing the connection ends whatever waits on it.
	t.stop = context.AfterFunc(ctx, func() { conn.Close() })
	if err := client.MkdirAll(folder); err != nil {
		t.Close()
		return nil, fmt.Errorf("cannot create the folder %s on %s: %w", folder, cfg.Host, err)
	}
	return t, nil
}

var errGotKey = errors.New("host key read")

// HostKeyOf reads an SFTP server's host key without signing in (the key exchange comes first, and the connection
// ends there), so neither a password nor a key signature reaches a server whose key changed. It returns the key
// (authorized_keys format) and its SHA-256 fingerprint.
func HostKeyOf(ctx context.Context, cfg release.Offsite) (key, fingerprint string, err error) {
	port := cfg.Port
	if port == 0 {
		port = 22
	}
	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(port))
	d := net.Dialer{Timeout: 30 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return "", "", fmt.Errorf("cannot reach %s: %w", addr, err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(time.Minute))
	var seen ssh.PublicKey
	_, _, _, err = ssh.NewClientConn(raw, addr, &ssh.ClientConfig{User: cfg.User, ClientVersion: "SSH-2.0-IT-Kajigger",
		HostKeyAlgorithms: preferredHostKeyAlgorithms,
		HostKeyCallback:   func(_ string, _ net.Addr, k ssh.PublicKey) error { seen = k; return errGotKey }})
	if seen == nil {
		return "", "", fmt.Errorf("SSH to %s: %w", addr, err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(seen))), ssh.FingerprintSHA256(seen), nil
}

func (t *sftpTarget) path(name string) string { return path.Join(t.folder, name) }

func (t *sftpTarget) Put(_ context.Context, name string, _ int64, r io.Reader) error {
	partial := t.path(name + ".partial")
	f, err := t.client.OpenFile(partial, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("create %s: %w", partial, err)
	}
	// Readable by the SFTP account alone, not by every account on that server (the archive is encrypted anyway).
	// Some servers do not let a client change modes; the copy goes on.
	_ = f.Chmod(0o600)
	_, err = f.ReadFrom(r)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = t.client.Remove(partial)
		return fmt.Errorf("write %s: %w", partial, err)
	}
	if err := t.client.PosixRename(partial, t.path(name)); err != nil {
		// Without the rename extension: a plain rename, which fails when the target exists.
		_ = t.client.Remove(t.path(name))
		if err := t.client.Rename(partial, t.path(name)); err != nil {
			_ = t.client.Remove(partial)
			return fmt.Errorf("rename %s: %w", partial, err)
		}
	}
	return nil
}

func (t *sftpTarget) List(_ context.Context) ([]Archive, error) {
	return t.list(isArchiveName)
}

func (t *sftpTarget) list(keep func(string) bool) ([]Archive, error) {
	entries, err := t.client.ReadDir(t.folder)
	if err != nil {
		return nil, fmt.Errorf("list %s: %w", t.folder, err)
	}
	var out []Archive
	for _, e := range entries {
		if e.Mode().IsRegular() && keep(e.Name()) {
			out = append(out, Archive{Name: e.Name(), Size: e.Size(), Modified: e.ModTime().UTC()})
		}
	}
	return out, nil
}

func (t *sftpTarget) Get(_ context.Context, name string) (io.ReadCloser, error) {
	return t.client.Open(t.path(name))
}

func (t *sftpTarget) Delete(_ context.Context, name string) error {
	return t.client.Remove(t.path(name))
}

func (t *sftpTarget) Close() error {
	t.stop()
	t.client.Close()
	return t.conn.Close()
}
