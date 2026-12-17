package signing

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/andybalholm/brotli"
)

// packed builds a setup file the way build.ps1 does with client patch 0024: a program, then the payload
// in the packer's format, its length, and the marker.
func packed(t *testing.T, head []byte, files map[string][]byte, order []string, exe string) []byte {
	t.Helper()
	var p bytes.Buffer
	p.WriteString("rustdesk")
	var n [4]byte
	for _, name := range order {
		var c bytes.Buffer
		w := brotli.NewWriterLevel(&c, 5)
		_, _ = w.Write(files[name])
		_ = w.Close()
		binary.BigEndian.PutUint32(n[:], uint32(len(name)))
		p.Write(n[:])
		p.WriteString(name)
		binary.BigEndian.PutUint32(n[:], uint32(c.Len()))
		p.Write(n[:])
		p.Write(c.Bytes())
		sum := md5.Sum(files[name])
		p.WriteString(hex.EncodeToString(sum[:]))
	}
	p.WriteString("rustdesk")
	p.WriteString(exe)
	out := append(bytes.Clone(head), p.Bytes()...)
	var trailer [16]byte
	binary.LittleEndian.PutUint64(trailer[:], uint64(p.Len()))
	copy(trailer[8:], "ITKJPAY1")
	return append(out, trailer[:]...)
}

func TestSignTheProgramsInAnAppendedPayload(t *testing.T) {
	hello, err := os.ReadFile(helloExe(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	vendor := testIdentity(t, "Driver Vendor")
	id := testIdentity(t, "Test Signer")

	// A driver that arrives signed by its vendor stays that way.
	unsignedDriver := filepath.Join(dir, "driver.in")
	vendorDriver := filepath.Join(dir, "driver.dll")
	if err := os.WriteFile(unsignedDriver, append(bytes.Clone(hello), 'd'), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := SignPE(context.Background(), unsignedDriver, vendorDriver, vendor, SignOptions{}); err != nil {
		t.Fatal(err)
	}
	driver, _ := os.ReadFile(vendorDriver)
	readme := []byte("not a program\n")
	files := map[string][]byte{`.\ITKJ-Remote.exe`: hello, `.\data\readme.txt`: readme, `.\drivers\driver.dll`: driver}
	order := []string{`.\ITKJ-Remote.exe`, `.\data\readme.txt`, `.\drivers\driver.dll`}
	setup := filepath.Join(dir, "setup.exe")
	if err := os.WriteFile(setup, packed(t, hello, files, order, `.\ITKJ-Remote.exe`), 0o600); err != nil {
		t.Fatal(err)
	}

	inner := filepath.Join(dir, "inner.exe")
	res, err := SignAppended(context.Background(), setup, inner, id, SignOptions{Description: "ITKJ Remote"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Signed, []string{"ITKJ-Remote.exe"}) || !slices.Equal(res.Kept, []string{"drivers/driver.dll"}) {
		t.Fatalf("signed %v, kept %v", res.Signed, res.Kept)
	}
	if info := inspectFile(t, inner); info.Signed {
		t.Error("the rebuilt setup file must come back without a signature of its own")
	}

	// The setup file as a whole is signed next; the programs inside stay readable and intact.
	final := filepath.Join(dir, "final.exe")
	if _, err := SignPE(context.Background(), inner, final, id, SignOptions{}); err != nil {
		t.Fatal(err)
	}
	if info := inspectFile(t, final); !info.Signed || !info.DigestOK || info.Subject != SubjectString(id.Certificate) {
		t.Fatalf("outer signature: %+v", info)
	}
	check := func(path string, wantSigner map[string]*Identity) {
		t.Helper()
		programs, err := PayloadPrograms(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(programs) != len(wantSigner) {
			t.Fatalf("programs %v", programs)
		}
		for name, signer := range wantSigner {
			info := programs[name]
			if info == nil || !info.Signed || !info.DigestOK || info.CertSHA256 != Fingerprint(signer.Certificate) {
				t.Errorf("%s: %+v", name, info)
			}
		}
	}
	check(final, map[string]*Identity{"ITKJ-Remote.exe": id, "drivers/driver.dll": vendor})

	// The file that is not a program and the startup path come back byte for byte.
	f, _ := os.ReadFile(final)
	_, body, err := splitPayload(f)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePayload(body)
	if err != nil {
		t.Fatal(err)
	}
	if string(p.exe) != `.\ITKJ-Remote.exe` || len(p.files) != 3 || p.files[1].path != `.\data\readme.txt` {
		t.Fatalf("payload layout: exe %q, %d files", p.exe, len(p.files))
	}
	if got, err := decompress(p.files[1].compressed); err != nil || !bytes.Equal(got, readme) {
		t.Errorf("readme: %q %v", got, err)
	}

	// Signing again (a new certificate): what this server signed is signed again, the driver is not, and
	// the old outer signature is taken off.
	next := testIdentity(t, "Next Signer")
	again := filepath.Join(dir, "again.exe")
	res, err = SignAppended(context.Background(), final, again, next, SignOptions{}, res.Signed)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(res.Signed, []string{"ITKJ-Remote.exe"}) {
		t.Fatalf("signed again %v", res.Signed)
	}
	if info := inspectFile(t, again); info.Signed {
		t.Error("the old outer signature must be gone")
	}
	check(again, map[string]*Identity{"ITKJ-Remote.exe": next, "drivers/driver.dll": vendor})
	// Without the earlier list, a program that carries a signature is left alone.
	res, err = SignAppended(context.Background(), final, again, next, SignOptions{}, nil)
	if err != nil || len(res.Signed) != 0 || len(res.Kept) != 2 {
		t.Fatalf("signed %v kept %v err %v", res.Signed, res.Kept, err)
	}
}

func TestSetupFilesWithoutAPayload(t *testing.T) {
	exe := helloExe(t)
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	dst := filepath.Join(dir, "out.exe")
	if _, err := SignAppended(context.Background(), exe, dst, id, SignOptions{}, nil); !errors.Is(err, ErrNoPayload) {
		t.Fatalf("plain program: %v", err)
	}
	if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
		t.Error("nothing may be written for a file without a payload")
	}

	hello, _ := os.ReadFile(exe)
	good := packed(t, hello, map[string][]byte{"./a.txt": []byte("a")}, []string{"./a.txt"}, "./a.txt")
	for name, file := range map[string][]byte{
		"length beyond the file": func() []byte {
			b := bytes.Clone(good)
			binary.LittleEndian.PutUint64(b[len(b)-16:], 1<<40)
			return b
		}(),
		"no start marker": func() []byte {
			b := bytes.Clone(good)
			copy(b[len(hello):], "xxxxxxxx")
			return b
		}(),
		"cut short": func() []byte {
			b := append(bytes.Clone(hello), good[len(hello):len(good)-16-10]...)
			var trailer [16]byte
			binary.LittleEndian.PutUint64(trailer[:], uint64(len(b)-len(hello)))
			copy(trailer[8:], "ITKJPAY1")
			return append(b, trailer[:]...)
		}(),
	} {
		src := filepath.Join(dir, "bad.exe")
		if err := os.WriteFile(src, file, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := SignAppended(context.Background(), src, dst, id, SignOptions{}, nil)
		var p *ProblemError
		if !errors.As(err, &p) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// The setup program unpacks the payload as LocalSystem, so a package whose file names leave its folder is
// refused before anything is signed.
func TestPayloadPathsStayInTheProgramFolder(t *testing.T) {
	for _, ok := range []string{`.\ITKJ-Remote.exe`, `./a.txt`, `.\data\readme.txt`, `a/b/c.dll`, `lib\x64\näme.dll`, `..a`, `a..b`} {
		if !safePayloadPath(ok) {
			t.Errorf("%q was refused", ok)
		}
	}
	for _, bad := range []string{"", `.\`, `..\x.exe`, `.\..\x.exe`, `a\..\..\x.exe`, `C:\Windows\x.dll`, `\server\share\x`, `/etc/x`,
		`\x.exe`, `a\...\x`, `a\. .\x`, `a//b`, `x.exe:stream`, "a\x00b", "a\nb", `a*`, `a?.exe`, "\xff\xfe"} {
		if safePayloadPath(bad) {
			t.Errorf("%q was accepted", bad)
		}
	}

	exe := helloExe(t)
	hello, _ := os.ReadFile(exe)
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	for name, file := range map[string][]byte{
		"a file outside the folder": packed(t, hello, map[string][]byte{`..\evil.dll`: []byte("a")}, []string{`..\evil.dll`}, `.\a.txt`),
		"an absolute path":          packed(t, hello, map[string][]byte{`C:\Windows\evil.dll`: []byte("a")}, []string{`C:\Windows\evil.dll`}, `.\a.txt`),
		"a startup path outside":    packed(t, hello, map[string][]byte{`.\a.txt`: []byte("a")}, []string{`.\a.txt`}, `..\..\cmd.exe`),
	} {
		src, dst := filepath.Join(dir, "bad.exe"), filepath.Join(dir, "out.exe")
		if err := os.WriteFile(src, file, 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := SignAppended(context.Background(), src, dst, id, SignOptions{}, nil)
		var p *ProblemError
		if !errors.As(err, &p) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(dst); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: a setup file was written", name)
		}
	}
}

// A payload of many small, highly compressed files cannot make the server unpack or hold gigabytes.
func TestPayloadSizeLimits(t *testing.T) {
	var body bytes.Buffer
	body.WriteString("rustdesk")
	var n [4]byte
	for i := 0; i <= maxPayloadFiles; i++ {
		name := []byte("f" + strconv.Itoa(i))
		binary.BigEndian.PutUint32(n[:], uint32(len(name)))
		body.Write(n[:])
		body.Write(name)
		binary.BigEndian.PutUint32(n[:], 0)
		body.Write(n[:])
		body.WriteString(strings.Repeat("0", 32))
	}
	body.WriteString("rustdesk./f0")
	var p *ProblemError
	if _, err := parsePayload(body.Bytes()); !errors.As(err, &p) || !strings.Contains(p.Message, "more than") {
		t.Errorf("too many files: %v", err)
	}

	var c bytes.Buffer
	w := brotli.NewWriterLevel(&c, 5)
	_, _ = w.Write([]byte("0123456789"))
	_ = w.Close()
	budget := unpackBudget{used: maxPayloadTotal - 5}
	if _, err := budget.decompress(c.Bytes()); !errors.As(err, &p) || !strings.Contains(p.Message, "unpacks to more than") {
		t.Errorf("over the total: %v", err)
	}
	budget = unpackBudget{used: maxPayloadTotal - 10}
	if data, err := budget.decompress(c.Bytes()); err != nil || string(data) != "0123456789" {
		t.Errorf("exactly the total: %q %v", data, err)
	}
}

// Signed programs wait on disk and are packed a few at a time; each comes back with its own content and sum.
func TestPayloadPacksSignedFilesFromDisk(t *testing.T) {
	dir := t.TempDir()
	p := &payload{exe: []byte(`.\ITKJ-Remote.exe`)}
	want := map[string]string{}
	for i := 0; i < 3*payloadWorkers()+1; i++ {
		name := fmt.Sprintf(`.\lib%d.dll`, i)
		content := strings.Repeat(fmt.Sprintf("program %d ", i), 100)
		file := filepath.Join(dir, fmt.Sprintf("%d.out", i))
		if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		p.files = append(p.files, payloadFile{path: name, signed: file})
		want[name] = content
	}
	packed, err := p.bytes()
	if err != nil {
		t.Fatal(err)
	}
	back, err := parsePayload(packed)
	if err != nil {
		t.Fatal(err)
	}
	if len(back.files) != len(want) {
		t.Fatalf("%d files, want %d", len(back.files), len(want))
	}
	for _, f := range back.files {
		data, err := decompress(f.compressed)
		if err != nil {
			t.Fatal(err)
		}
		sum := md5.Sum(data)
		if string(data) != want[f.path] || string(f.sum) != hex.EncodeToString(sum[:]) {
			t.Errorf("%s did not survive packing", f.path)
		}
	}
}

// A sealed file is written into the payload before the programs are signed, so the setup file's signature covers
// it; sealing again replaces it, and sealing refuses programs and paths outside the program folder.
func TestSealAFileIntoAPayload(t *testing.T) {
	hello, err := os.ReadFile(helloExe(t))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	id := testIdentity(t, "Test Signer")
	files := map[string][]byte{`.\ITKJ-Remote-Support.exe`: hello, `.\data\readme.txt`: []byte("readme\n")}
	order := []string{`.\ITKJ-Remote-Support.exe`, `.\data\readme.txt`}
	setup := filepath.Join(dir, "setup.exe")
	if err := os.WriteFile(setup, packed(t, hello, files, order, `.\ITKJ-Remote-Support.exe`), 0o600); err != nil {
		t.Fatal(err)
	}
	n := 0
	sealOnce := func(src, content string) string {
		t.Helper()
		n++
		inner, final := filepath.Join(dir, fmt.Sprintf("inner%d.exe", n)), filepath.Join(dir, fmt.Sprintf("final%d.exe", n))
		res, err := SignAppendedSealed(context.Background(), src, inner, id, SignOptions{}, []string{"ITKJ-Remote-Support.exe"},
			map[string][]byte{`.\support.json`: []byte(content)})
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.Sealed, []string{"support.json"}) || !slices.Equal(res.Signed, []string{"ITKJ-Remote-Support.exe"}) {
			t.Fatalf("sealed %v, signed %v", res.Sealed, res.Signed)
		}
		if _, err := SignPE(context.Background(), inner, final, id, SignOptions{}); err != nil {
			t.Fatal(err)
		}
		return final
	}
	first := sealOnce(setup, `{"server":"https://a.example.com"}`)
	if got, err := PayloadFile(first, "support.json"); err != nil || string(got) != `{"server":"https://a.example.com"}` {
		t.Fatalf("sealed file: %q %v", got, err)
	}
	// Sealed again (a new address): replaced, not added; the program is signed again and the rest is unchanged.
	second := sealOnce(first, `{"server":"https://b.example.com"}`)
	f, _ := os.ReadFile(second)
	_, body, err := splitPayload(f)
	if err != nil {
		t.Fatal(err)
	}
	p, err := parsePayload(body)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, pf := range p.files {
		names = append(names, pf.path)
	}
	if !slices.Equal(names, []string{`.\support.json`, `.\ITKJ-Remote-Support.exe`, `.\data\readme.txt`}) {
		t.Errorf("payload files %v", names)
	}
	if got, _ := PayloadFile(second, `./SUPPORT.json`); string(got) != `{"server":"https://b.example.com"}` {
		t.Errorf("sealed again: %q", got)
	}
	if info := inspectFile(t, second); !info.Signed || !info.DigestOK {
		t.Errorf("outer signature after sealing again: %+v", info)
	}
	programs, err := PayloadPrograms(second)
	if err != nil || programs["ITKJ-Remote-Support.exe"] == nil || !programs["ITKJ-Remote-Support.exe"].DigestOK {
		t.Errorf("programs after sealing again: %v %v", programs, err)
	}
	// Refused: a path outside the folder, a program, a large file.
	for name, data := range map[string][]byte{`..\support.json`: []byte("{}"), `C:\support.json`: []byte("{}"), `.\x.exe`: hello,
		`.\big.json`: bytes.Repeat([]byte("x"), maxSealedFile+1)} {
		if _, err := SignAppendedSealed(context.Background(), setup, filepath.Join(dir, "refused.exe"), id, SignOptions{}, nil,
			map[string][]byte{name: data}); err == nil {
			t.Errorf("sealing %s was not refused", name)
		}
	}
}
