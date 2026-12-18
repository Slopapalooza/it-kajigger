package offsite

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"kajigger/internal/release"
)

// sftpServer is an SSH server with the SFTP subsystem, serving dir. It takes the password "secret" or the public
// key authorized.
type sftpServer struct {
	addr       string
	hostKey    ssh.PublicKey
	authorized ssh.PublicKey
}

// newSFTPServer starts the server with the given host keys, or a new ED25519 one; hostKey is the first.
func newSFTPServer(t *testing.T, dir string, hostKeys ...ssh.Signer) *sftpServer {
	t.Helper()
	if len(hostKeys) == 0 {
		_, priv, _ := ed25519.GenerateKey(rand.Reader)
		signer, _ := ssh.NewSignerFromKey(priv)
		hostKeys = []ssh.Signer{signer}
	}
	s := &sftpServer{hostKey: hostKeys[0].PublicKey()}
	cfg := &ssh.ServerConfig{
		PasswordCallback: func(c ssh.ConnMetadata, pw []byte) (*ssh.Permissions, error) {
			if c.User() == "backup" && string(pw) == "secret" {
				return nil, nil
			}
			return nil, errors.New("no")
		},
		PublicKeyCallback: func(c ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if s.authorized != nil && string(key.Marshal()) == string(s.authorized.Marshal()) {
				return nil, nil
			}
			return nil, errors.New("no")
		},
	}
	for _, k := range hostKeys {
		cfg.AddHostKey(k)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.addr = ln.Addr().String()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, cfg)
				if err != nil {
					c.Close()
					return
				}
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, creqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go func() {
						for req := range creqs {
							ok := req.Type == "subsystem" && len(req.Payload) > 4 && string(req.Payload[4:]) == "sftp"
							_ = req.Reply(ok, nil)
							if ok {
								srv, err := sftp.NewServer(ch, sftp.WithServerWorkingDirectory(dir))
								if err == nil {
									_ = srv.Serve()
								}
								ch.Close()
							}
						}
					}()
				}
			}()
		}
	}()
	return s
}

func (s *sftpServer) cfg() release.Offsite {
	host, port, _ := net.SplitHostPort(s.addr)
	p, _ := strconv.Atoi(port)
	return release.Offsite{Kind: release.OffsiteSFTP, Host: host, Port: p, User: "backup", Folder: "itkj/backups"}
}

func TestSFTPPinsTheHostKeyAndCopies(t *testing.T) {
	dir := t.TempDir()
	srv := newSFTPServer(t, dir)
	ctx := context.Background()
	cfg := srv.cfg()
	sec := Secret{Password: "secret"}

	// Without a pinned key, Open refuses; Test accepts the key it is shown and returns it to pin.
	if _, err := Open(ctx, cfg, sec); err == nil {
		t.Fatal("opened without a pinned host key")
	}
	p, err := Test(ctx, cfg, sec)
	if err != nil {
		t.Fatal(err)
	}
	if p.Fingerprint != ssh.FingerprintSHA256(srv.hostKey) || p.Warning != "" {
		t.Fatalf("probe %+v", p)
	}
	cfg.HostKey = p.HostKey

	tg, err := Open(ctx, cfg, sec)
	if err != nil {
		t.Fatal(err)
	}
	defer tg.Close()
	name := ArchiveName(backupA)
	if err := tg.Put(ctx, name, 5, strings.NewReader("hello")); err != nil {
		t.Fatal(err)
	}
	// A second copy of the same backup replaces the first.
	if err := tg.Put(ctx, name, 5, strings.NewReader("hello again")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "itkj", "backups", "readme.txt"), []byte("not ours"), 0o600); err != nil {
		t.Fatal(err)
	}
	list, err := tg.List(ctx)
	if err != nil || len(list) != 1 || list[0].Name != name || list[0].Size != 11 {
		t.Fatalf("list %+v %v", list, err)
	}
	// Only the SFTP account may read it (Windows has no such modes).
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(filepath.Join(dir, "itkj", "backups", name)); err != nil || fi.Mode().Perm() != 0o600 {
			t.Errorf("archive mode: %v %v", fi, err)
		}
	}
	r, err := tg.Get(ctx, name)
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(r)
	r.Close()
	if string(got) != "hello again" {
		t.Errorf("read %q", got)
	}
	if err := tg.Delete(ctx, name); err != nil {
		t.Fatal(err)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, "itkj", "backups")); len(left) != 1 {
		t.Errorf("left behind: %v", left)
	}

	// Another server at the same address (a different host key) is refused.
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	otherSigner, _ := ssh.NewSignerFromKey(other)
	cfg.HostKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(otherSigner.PublicKey())))
	if _, err := Open(ctx, cfg, sec); !errors.Is(err, ErrHostKeyChanged) {
		t.Errorf("a changed host key: %v", err)
	}
	// The key it does show can be read without signing in.
	if key, fp, err := HostKeyOf(ctx, cfg); err != nil || fp != ssh.FingerprintSHA256(srv.hostKey) || key != p.HostKey {
		t.Errorf("host key of: %q %q %v", key, fp, err)
	}
}

// A server has a key of each type. The ED25519 one is pinned, as OpenSSH prefers it (so it is the one an
// administrator checks); once pinned, only that type is asked for, so a key type added later changes nothing, and a
// server without a key of that type has changed its key.
func TestSFTPPinsTheED25519KeyAndAsksOnlyForItsType(t *testing.T) {
	ctx := context.Background()
	sec := Secret{Password: "secret"}
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ed, _ := ssh.NewSignerFromKey(edPriv)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ec, _ := ssh.NewSignerFromKey(ecPriv)
	authorized := func(k ssh.PublicKey) string { return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k))) }

	both := newSFTPServer(t, t.TempDir(), ec, ed)
	p, err := Test(ctx, both.cfg(), sec)
	if err != nil || p.Fingerprint != ssh.FingerprintSHA256(ed.PublicKey()) || p.KeyType != "ED25519" {
		t.Fatalf("pinned %+v %v", p, err)
	}
	if key, fp, err := HostKeyOf(ctx, both.cfg()); err != nil || fp != p.Fingerprint || KeyType(key) != "ED25519" {
		t.Errorf("host key of: %s %v", fp, err)
	}
	cfg := both.cfg()
	cfg.HostKey = authorized(ec.PublicKey())
	if tg, err := Open(ctx, cfg, sec); err != nil {
		t.Errorf("pinned to its ECDSA key: %v", err)
	} else {
		tg.Close()
	}
	only := newSFTPServer(t, t.TempDir(), ec)
	cfg = only.cfg()
	cfg.HostKey = authorized(ed.PublicKey())
	if _, err := Open(ctx, cfg, sec); !errors.Is(err, ErrHostKeyChanged) {
		t.Errorf("no key of the pinned type: %v", err)
	}
	if KeyType(authorized(ec.PublicKey())) != "ECDSA" || KeyType("nonsense") != "" {
		t.Error("key type names")
	}
}

func TestSFTPSignsInWithAKeyMadeHere(t *testing.T) {
	srv := newSFTPServer(t, t.TempDir())
	priv, pub, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if again, _ := PublicKey(priv); again != pub {
		t.Errorf("public key %q, again %q", pub, again)
	}
	cfg := srv.cfg()
	if _, err := Test(context.Background(), cfg, Secret{PrivateKey: priv}); err == nil || !strings.Contains(err.Error(), "refused the user backup with this key") {
		t.Errorf("an unknown key: %v", err)
	}
	srv.authorized, _, _, _, _ = ssh.ParseAuthorizedKey([]byte(pub))
	if _, err := Test(context.Background(), cfg, Secret{PrivateKey: priv}); err != nil {
		t.Errorf("the authorized key: %v", err)
	}
	if _, err := Test(context.Background(), cfg, Secret{Password: "wrong"}); err == nil || !strings.Contains(err.Error(), "with this password") {
		t.Errorf("a wrong password: %v", err)
	}
}

func TestSecretSealsForTheUpdater(t *testing.T) {
	master := make([]byte, 32)
	sealed, err := Secret{AccessKey: "AK", SecretKey: "SK"}.Seal(master)
	if err != nil || strings.Contains(sealed, "SK") {
		t.Fatalf("sealed %q %v", sealed, err)
	}
	s, err := OpenSecret(master, sealed)
	if err != nil || s.SecretKey != "SK" {
		t.Errorf("opened %+v %v", s, err)
	}
}

func TestLabelsAndChecks(t *testing.T) {
	if got := Label(release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://storage.example.com", Bucket: "b", Folder: "/x/"}); got != "b/x at storage.example.com" {
		t.Errorf("s3 label %q", got)
	}
	if got := Label(release.Offsite{Kind: release.OffsiteSFTP, Host: "h", User: "u", Port: 2222}); got != "u@h:. (port 2222)" {
		t.Errorf("sftp label %q", got)
	}
	if Check(release.Offsite{Kind: release.OffsiteSFTP, Host: "h", User: "u", Port: 22, Folder: "../etc"}) == "" {
		t.Error("a folder with .. was accepted")
	}
	for _, b := range []string{"b", "itkj", "itkj-backups.2026", "Legacy_Bucket"} {
		if p := Check(release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://s.example.com", Bucket: b}); p != "" {
			t.Errorf("bucket %q refused: %s", b, p)
		}
	}
	// Anything that could change the request's host or path in either address style.
	for _, b := range []string{"evil.com/", "x@evil.com", "a:443", "a#b", "a?b", "a b", "-a", "a.", "a%2f"} {
		if Check(release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://s.example.com", Bucket: b}) == "" {
			t.Errorf("bucket %q accepted", b)
		}
		if _, err := newS3(release.Offsite{Kind: release.OffsiteS3, Endpoint: "https://s.example.com", Bucket: b}, Secret{AccessKey: "a", SecretKey: "s"}); err == nil {
			t.Errorf("newS3 took bucket %q", b)
		}
	}
}

func TestLinkLocalAddressesAreRefused(t *testing.T) {
	for _, a := range []string{"169.254.169.254:80", "[fe80::1]:22", "[ff02::1]:22"} {
		if err := refuseLinkLocal("tcp", a, nil); err == nil || !strings.Contains(err.Error(), "link-local") {
			t.Errorf("%s: %v", a, err)
		}
	}
	for _, a := range []string{"127.0.0.1:9000", "10.1.2.3:443", "192.168.1.20:22", "[::1]:443", "203.0.113.7:443"} {
		if err := refuseLinkLocal("tcp", a, nil); err != nil {
			t.Errorf("%s refused: %v", a, err)
		}
	}
	// Through the S3 client: refused before anything is sent.
	s, err := newS3(release.Offsite{Kind: release.OffsiteS3, Endpoint: "http://169.254.169.254", Bucket: "b", PathStyle: true}, Secret{AccessKey: "a", SecretKey: "s"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.List(context.Background()); err == nil || !strings.Contains(err.Error(), "link-local") {
		t.Errorf("metadata address: %v", err)
	}
}
