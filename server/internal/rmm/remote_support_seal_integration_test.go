//go:build integration

// Sealing the support address into ITKJ Remote Support (remote_support_seal.go), against a real database (a throwaway
// copy; TestMain is in fields_integration_test.go):
//
//	go test -tags integration ./internal/rmm -run 'RemoteSupportSeal' -v
package rmm

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/andybalholm/brotli"

	"kajigger/internal/auth"
	"kajigger/internal/signing"
)

func TestRemoteSupportSeal(t *testing.T) {
	ctx, _, stamp := reviewDB(t)
	m := get(testApp) // the module ImportBuild uses
	m.invalidateRemote()
	sig, err := m.loadSigningSettings(ctx)
	mustDo(t, err)
	if sig.Mode != "" && sig.Mode != "self_signed" && sig.Mode != "uploaded" {
		t.Skipf("signing mode %q", sig.Mode)
	}
	version := "1.5.3-sealtest." + stamp
	dataDir := m.a.Cfg.DataDir
	m.a.Cfg.DataDir = t.TempDir()
	var savedSettings json.RawMessage
	_, err = m.a.GetSetting(ctx, remoteSettingKey, &savedSettings)
	mustDo(t, err)
	t.Cleanup(func() {
		bg := context.Background()
		_, _ = m.a.DB.Exec(bg, `delete from agent_releases where component = 'support' and version = $1`, version)
		_, _ = m.a.DB.Exec(bg, `delete from audit_log where entity_type = 'agent_release' and summary like '%'||$1||'%'`, version)
		_, _ = m.a.DB.Exec(bg, `delete from activities where kind = 'remote.support' and message like '%'||$1||'%'`, version)
		if savedSettings != nil {
			_ = m.a.SetSetting(bg, remoteSettingKey, savedSettings)
		} else {
			_, _ = m.a.DB.Exec(bg, `delete from settings where key = $1`, remoteSettingKey)
		}
		m.a.Cfg.DataDir = dataDir
		m.invalidateRemote()
	})
	setURL := func(u string) {
		t.Helper()
		s, err := m.loadRemoteSettings(ctx)
		mustDo(t, err)
		s.SupportURL = u
		mustDo(t, m.a.SetSetting(ctx, remoteSettingKey, s))
		m.invalidateRemote()
	}
	setURL("https://support-a.example.com")

	// A setup file like the client build makes (patch 0024): a program, then the payload with the program in it.
	dir := t.TempDir()
	exe := filepath.Join(dir, "hello.exe")
	mustDo(t, os.WriteFile(filepath.Join(dir, "hello.go"), []byte("package main\n\nfunc main() { println(\"hello\") }\n"), 0o600))
	cmd := exec.Command("go", "build", "-o", exe, "hello.go")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build a test program: %v\n%s", err, out)
	}
	hello, err := os.ReadFile(exe)
	mustDo(t, err)
	setup := filepath.Join(dir, "itkj-remote-support.exe")
	mustDo(t, os.WriteFile(setup, testSetupFile(hello, `.\ITKJ-Remote-Support.exe`), 0o600))

	by := &auth.User{ID: 0, Name: "System", Role: "admin", Perms: map[string]bool{auth.Admin: true}, AllClients: true}
	_, err = ImportBuild(ctx, m.a, by, BuildImport{Component: "support", Version: version, OS: "windows", Arch: "x86_64",
		FileName: "itkj-remote-support.exe", Path: setup})
	mustDo(t, err)
	sealedIn := func() (string, string) {
		t.Helper()
		var key, url string
		mustDo(t, m.a.DB.QueryRow(ctx, `select storage_key, coalesce(signature->'sealed'->>'support_url', '') from agent_releases
			where component = 'support' and version = $1`, version).Scan(&key, &url))
		path := filepath.Join(m.a.Cfg.DataDir, "agents", filepath.Base(key))
		raw, err := signing.PayloadFile(path, "support.json")
		mustDo(t, err)
		var doc supportSealDoc
		mustDo(t, json.Unmarshal(raw, &doc))
		programs, err := signing.PayloadPrograms(path)
		mustDo(t, err)
		if p := programs["ITKJ-Remote-Support.exe"]; p == nil || !p.Signed || !p.DigestOK {
			t.Errorf("the program inside is not signed: %+v", p)
		}
		return url, doc.Server
	}
	if recorded, inFile := sealedIn(); recorded != "https://support-a.example.com" || inFile != recorded {
		t.Fatalf("sealed at publishing: recorded %q, in the file %q", recorded, inFile)
	}

	// A new support address: the build is signed again with it, and offered only then.
	setURL("https://support-b.example.com")
	ri, err := m.remoteInstance(ctx)
	mustDo(t, err)
	p, ok := ri.packageFor("support", "windows", "x86_64")
	if !ok || p.SealedURL != "https://support-a.example.com" {
		t.Fatalf("package %+v %v", p, ok)
	}
	m.resealSupportOnce(ctx)
	if recorded, inFile := sealedIn(); recorded != "https://support-b.example.com" || inFile != recorded {
		t.Fatalf("sealed again: recorded %q, in the file %q", recorded, inFile)
	}
	m.invalidateRemote()
	ri, err = m.remoteInstance(ctx)
	mustDo(t, err)
	if p, _ := ri.packageFor("support", "windows", "x86_64"); !m.supportPackageCurrent(ri, p) {
		t.Error("the resealed build is not current")
	}

	// A support build that arrives signed is refused: the server must write its address into it first.
	signedElsewhere := filepath.Join(dir, "signed.exe")
	id, err := signing.Generate("Someone Else", "", 1, time.Now())
	mustDo(t, err)
	_, err = signing.SignPE(ctx, setup, signedElsewhere, id, signing.SignOptions{})
	mustDo(t, err)
	if _, err := ImportBuild(ctx, m.a, by, BuildImport{Component: "support", Version: version + ".2", OS: "windows", Arch: "x86_64",
		FileName: "itkj-remote-support.exe", Path: signedElsewhere}); err == nil || err.Error() != supportSignedHereText {
		t.Errorf("a support build signed elsewhere: %v", err)
	}
	// So is one without a payload to seal into.
	if _, err := ImportBuild(ctx, m.a, by, BuildImport{Component: "support", Version: version + ".3", OS: "windows", Arch: "x86_64",
		FileName: "itkj-remote-support.exe", Path: exe}); err == nil {
		t.Error("a support build without a payload was accepted")
	}
}

// testSetupFile is a setup file in the format of client patch 0024 with one program in its payload.
func testSetupFile(program []byte, name string) []byte {
	var p bytes.Buffer
	p.WriteString("rustdesk")
	var n [4]byte
	var c bytes.Buffer
	w := brotli.NewWriterLevel(&c, 5)
	_, _ = w.Write(program)
	_ = w.Close()
	binary.BigEndian.PutUint32(n[:], uint32(len(name)))
	p.Write(n[:])
	p.WriteString(name)
	binary.BigEndian.PutUint32(n[:], uint32(c.Len()))
	p.Write(n[:])
	p.Write(c.Bytes())
	sum := md5.Sum(program)
	p.WriteString(hex.EncodeToString(sum[:]))
	p.WriteString("rustdesk")
	p.WriteString(name)
	out := append(bytes.Clone(program), p.Bytes()...)
	var trailer [16]byte
	binary.LittleEndian.PutUint64(trailer[:], uint64(p.Len()))
	copy(trailer[8:], "ITKJPAY1")
	return append(out, trailer[:]...)
}
