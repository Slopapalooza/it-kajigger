package rmm

import (
	"archive/zip"
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestNormalizeDevicePath(t *testing.T) {
	ok := map[string]string{
		`%ProgramData%\ITKJ`:             `%ProgramData%\ITKJ`,
		`%programdata%\ITKJ\`:            `%ProgramData%\ITKJ`,
		`%SYSTEMDRIVE%\IT`:               `%SystemDrive%\IT`,
		`c:\IT`:                          `C:\IT`,
		`C:/MSP/Tools`:                   `C:\MSP\Tools`,
		`%ProgramFiles%\Acme Tool`:       `%ProgramFiles%\Acme Tool`,
		`D:\Program Files\MSP`:           `D:\Program Files\MSP`,
		`C:\ProgramData\ITKJ`:            `C:\ProgramData\ITKJ`,
		`%ProgramData%\ITKJ\Tools`:       `%ProgramData%\ITKJ\Tools`,
		`  C:\IT  `:                      `C:\IT`,
		`C:\Program Files (x86)\Scanner`: `C:\Program Files (x86)\Scanner`,
	}
	for in, want := range ok {
		got, err := normalizeDevicePath(in, "The IT folder")
		if err != nil || got != want {
			t.Errorf("%q: got %q, %v; want %q", in, got, err, want)
		}
	}
	refused := []string{
		``, `IT`, `\IT`, `\\server\share\IT`, `\\?\C:\IT`, `C:`, `C:\`, `%SystemDrive%`, `%ProgramData%`, `%ProgramFiles%`,
		`%ProgramData%\`, `%TEMP%\IT`, `%ProgramData%IT`, `C:\Windows\IT`, `%SystemDrive%\Windows`, `C:\Users\Public\IT`,
		`C:\ProgramData`, `C:\Program Files`, `C:\Program Files (x86)`, `C:\$Recycle.Bin\x`, `C:\System Volume Information\x`,
		`%ProgramFiles%\ITKJ`, `%ProgramFiles%\ITKJ\Endpoint Agent`, `C:\Program Files\ITKJ-Remote`, `%ProgramFiles%\Kajigger\x`, `%ProgramData%\Kajigger`,
		`%ProgramData%\ITKJ\Endpoint Agent`, `%ProgramData%\ITKJ\endpoint agent\x`, `C:\ProgramData\ITKJ\Endpoint Agent`,
		`C:\IT\..\Windows`, `C:\IT\.`, `C:\IT.`, `C:\IT \x`, `C:\IT\CON`, `C:\IT\nul.txt`, `C:\IT\COM1`, `C:\I|T`, `C:\I?T`,
		`C:\IT:stream`, `C:\IT\%USERNAME%`, `C:\IT\\Tools`, `C:\` + strings.Repeat("a", 200), "C:\\IT\x01",
	}
	for _, in := range refused {
		if got, err := normalizeDevicePath(in, "The IT folder"); err == nil {
			t.Errorf("%q: accepted as %q", in, got)
		}
	}
}

func TestLibraryFileNames(t *testing.T) {
	for _, ok := range []string{"setup.exe", "Acme Setup (x64) 1.2.msi", "config-acme.xml", "Tool_v2+extras,final.zip", "Ünïcode.txt"} {
		if why := checkLibraryFileName(ok); why != "" {
			t.Errorf("%q refused: %s", ok, why)
		}
	}
	for _, bad := range []string{"", ".hidden", "a&b.exe", "a%b%.exe", "x'y.ps1", "a!b", "set^up.exe", "file.", "file ", "con.txt",
		"dir\\x.exe", "x/y", "a:b", strings.Repeat("a", 121)} {
		if checkLibraryFileName(bad) == "" {
			t.Errorf("%q accepted", bad)
		}
	}
	for in, want := range map[string]string{
		"setup.exe": "setup.exe", `C:\fakepath\Acme Setup.msi`: "Acme Setup.msi", "a&b!.exe": "a_b_.exe", "...": "file", "": "file",
		"report%20final.pdf": "report_20final.pdf",
	} {
		if got := cleanLibraryName(in); got != want {
			t.Errorf("cleanLibraryName(%q) = %q; want %q", in, got, want)
		}
	}
}

// writeZip builds an archive in a temporary file from entries made by add.
func writeZip(t *testing.T, add func(zw *zip.Writer)) string {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add(zw)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "a.zip")
	if err := os.WriteFile(path, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func zipFile(t *testing.T, zw *zip.Writer, name, content string) {
	t.Helper()
	w, err := zw.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(content))
}

func TestInspectZip(t *testing.T) {
	good := writeZip(t, func(zw *zip.Writer) {
		zipFile(t, zw, "tool/", "")
		zipFile(t, zw, "tool/tool.exe", "MZ fake")
		zipFile(t, zw, "tool/readme.txt", "hello")
		zipFile(t, zw, "100% done.txt", "x")
	})
	facts, isZip, err := inspectZip(good)
	if err != nil || !isZip || facts.Problem != "" || facts.Entries != 3 || facts.Unpacked != int64(len("MZ fake")+len("hello")+1) {
		t.Fatalf("good archive: %+v %v %v", facts, isZip, err)
	}
	items, total, err := zipListing(good, 0, 10)
	if err != nil || total != 3 || len(items) != 3 || items[0]["path"] != "tool/tool.exe" {
		t.Fatalf("listing: %v %d %v", items, total, err)
	}
	empty := writeZip(t, func(zw *zip.Writer) {})
	if facts, isZip, err := inspectZip(empty); err != nil || !isZip || facts.Problem != "" || facts.Entries != 0 {
		t.Fatalf("empty archive: %+v %v %v", facts, isZip, err)
	}

	bad := map[string]func(zw *zip.Writer){
		"parent":       func(zw *zip.Writer) { zipFile(t, zw, "../evil.exe", "x") },
		"inner parent": func(zw *zip.Writer) { zipFile(t, zw, "a/../../evil.exe", "x") },
		"absolute":     func(zw *zip.Writer) { zipFile(t, zw, "/evil.exe", "x") },
		"drive":        func(zw *zip.Writer) { zipFile(t, zw, "C:/evil.exe", "x") },
		"stream":       func(zw *zip.Writer) { zipFile(t, zw, "a.txt:hidden", "x") },
		"backslash":    func(zw *zip.Writer) { zipFile(t, zw, `a\..\..\evil.exe`, "x") },
		"device":       func(zw *zip.Writer) { zipFile(t, zw, "logs/CON.txt", "x") },
		"trailing dot": func(zw *zip.Writer) { zipFile(t, zw, "dir./x.txt", "x") },
		"case twins": func(zw *zip.Writer) {
			zipFile(t, zw, "Setup.exe", "x")
			zipFile(t, zw, "setup.EXE", "y")
		},
		"file then folder": func(zw *zip.Writer) {
			zipFile(t, zw, "tool", "x")
			zipFile(t, zw, "TOOL/a.txt", "y")
		},
		"folder then file": func(zw *zip.Writer) {
			zipFile(t, zw, "tool/a.txt", "y")
			zipFile(t, zw, "Tool", "x")
		},
		"symlink": func(zw *zip.Writer) {
			h := &zip.FileHeader{Name: "link", Method: zip.Store}
			h.SetMode(fs.ModeSymlink | 0o777)
			w, _ := zw.CreateHeader(h)
			_, _ = w.Write([]byte("/etc/passwd"))
		},
		"encrypted": func(zw *zip.Writer) {
			h := &zip.FileHeader{Name: "secret.txt", Method: zip.Store, Flags: 0x1}
			w, _ := zw.CreateHeader(h)
			_, _ = w.Write([]byte("x"))
		},
		"method": func(zw *zip.Writer) {
			h := &zip.FileHeader{Name: "a.bin", Method: 14, CompressedSize64: 1, UncompressedSize64: 1, CRC32: 0}
			w, _ := zw.CreateRaw(h)
			_, _ = w.Write([]byte("x"))
		},
		"long": func(zw *zip.Writer) { zipFile(t, zw, strings.Repeat("d/", 100)+"x.txt", "x") },
		"damaged": func(zw *zip.Writer) {
			h := &zip.FileHeader{Name: "a.txt", Method: zip.Store, CompressedSize64: 5, UncompressedSize64: 5, CRC32: 12345}
			w, _ := zw.CreateRaw(h)
			_, _ = w.Write([]byte("hello"))
		},
	}
	for name, add := range bad {
		facts, isZip, err := inspectZip(writeZip(t, add))
		if err != nil || !isZip || facts.Problem == "" {
			t.Errorf("%s: %+v isZip=%v err=%v; want a problem", name, facts, isZip, err)
		}
	}

	notZip := filepath.Join(t.TempDir(), "setup.exe")
	_ = os.WriteFile(notZip, []byte("MZ\x90\x00 not a zip"), 0o600)
	if _, isZip, err := inspectZip(notZip); err != nil || isZip {
		t.Fatalf("an exe read as a zip: %v %v", isZip, err)
	}
	broken := filepath.Join(t.TempDir(), "broken.zip")
	_ = os.WriteFile(broken, []byte("PK\x03\x04 truncated"), 0o600)
	if _, isZip, err := inspectZip(broken); err != nil || isZip {
		t.Fatalf("a damaged zip read as a zip: %v %v", isZip, err)
	}
}

func TestSamePathOrInside(t *testing.T) {
	if !samePathOrInside(`C:\Tools\Acme`, `c:\tools`) || !samePathOrInside(`C:\Tools`, `C:\TOOLS`) || samePathOrInside(`C:\Tools2`, `C:\Tools`) {
		t.Fatal("samePathOrInside")
	}
}
