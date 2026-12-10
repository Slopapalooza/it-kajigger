package rmm

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf16"
)

// versionNode builds one VS_VERSIONINFO node: header, key, value (text values counted in characters), children.
func versionNode(key string, value []byte, text bool, children ...[]byte) []byte {
	var b bytes.Buffer
	b.Write(make([]byte, 6))
	for _, c := range utf16.Encode([]rune(key)) {
		_ = binary.Write(&b, binary.LittleEndian, c)
	}
	b.Write([]byte{0, 0})
	for b.Len()%4 != 0 {
		b.WriteByte(0)
	}
	b.Write(value)
	for _, c := range children {
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(c)
	}
	out := b.Bytes()
	valueLen := len(value)
	if text {
		valueLen /= 2
	}
	binary.LittleEndian.PutUint16(out, uint16(len(out)))
	binary.LittleEndian.PutUint16(out[2:], uint16(valueLen))
	if text {
		binary.LittleEndian.PutUint16(out[4:], 1)
	}
	return out
}

func utf16z(s string) []byte {
	var b bytes.Buffer
	for _, c := range utf16.Encode([]rune(s)) {
		_ = binary.Write(&b, binary.LittleEndian, c)
	}
	b.Write([]byte{0, 0})
	return b.Bytes()
}

// testPE writes a minimal 64-bit PE file with one .rsrc section holding a version resource whose ProductVersion
// is productVersion (none when empty) and whose OriginalFilename is originalFilename (none when empty).
func testPE(t *testing.T, machine, characteristics uint16, productVersion, originalFilename string) string {
	t.Helper()
	const sectionRVA, fileAlign, rawOffset = 0x1000, 0x200, 0x400
	// The resource section: root -> RT_VERSION -> name 1 -> language 0x409 -> data entry -> VS_VERSIONINFO.
	var info []byte
	if productVersion != "" {
		fixed := make([]byte, 52)
		binary.LittleEndian.PutUint32(fixed, 0xFEEF04BD)
		values := [][]byte{
			versionNode("FileDescription", utf16z("test"), true),
			versionNode("ProductVersion", utf16z(productVersion), true),
		}
		if originalFilename != "" {
			values = append(values, versionNode("OriginalFilename", utf16z(originalFilename), true))
		}
		strs := versionNode("StringFileInfo", nil, true, versionNode("040904b0", nil, true, values...))
		info = versionNode("VS_VERSION_INFO", fixed, false, strs)
	}
	dir := func(id uint32, target uint32) []byte {
		b := make([]byte, 24)
		binary.LittleEndian.PutUint16(b[14:], 1) // one ID entry
		binary.LittleEndian.PutUint32(b[16:], id)
		binary.LittleEndian.PutUint32(b[20:], target)
		return b
	}
	var rsrc []byte
	rsrc = append(rsrc, dir(rtVersion, 0x80000000|24)...)
	rsrc = append(rsrc, dir(1, 0x80000000|48)...)
	rsrc = append(rsrc, dir(0x409, 72)...)
	entry := make([]byte, 16)
	binary.LittleEndian.PutUint32(entry, sectionRVA+88)
	binary.LittleEndian.PutUint32(entry[4:], uint32(len(info)))
	rsrc = append(rsrc, entry...)
	rsrc = append(rsrc, info...)
	if productVersion == "" {
		// No version resource at all: an RT_ICON (3) type only.
		rsrc = dir(3, 0x80000000|24)
	}
	raw := (len(rsrc) + fileAlign - 1) / fileAlign * fileAlign

	var b bytes.Buffer
	dos := make([]byte, 0x40)
	copy(dos, "MZ")
	binary.LittleEndian.PutUint32(dos[0x3c:], 0x40)
	b.Write(dos)
	b.WriteString("PE\x00\x00")
	_ = binary.Write(&b, binary.LittleEndian, pe.FileHeader{
		Machine: machine, NumberOfSections: 1, SizeOfOptionalHeader: uint16(binary.Size(pe.OptionalHeader64{})),
		Characteristics: characteristics,
	})
	oh := pe.OptionalHeader64{
		Magic: 0x20b, ImageBase: 0x140000000, SectionAlignment: 0x1000, FileAlignment: fileAlign,
		MajorSubsystemVersion: 6, SizeOfImage: sectionRVA + 0x1000, SizeOfHeaders: rawOffset, Subsystem: 3,
		NumberOfRvaAndSizes: 16,
	}
	oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE] = pe.DataDirectory{VirtualAddress: sectionRVA, Size: uint32(len(rsrc))}
	_ = binary.Write(&b, binary.LittleEndian, oh)
	sh := pe.SectionHeader32{VirtualSize: uint32(len(rsrc)), VirtualAddress: sectionRVA, SizeOfRawData: uint32(raw),
		PointerToRawData: rawOffset, Characteristics: 0x40000040}
	copy(sh.Name[:], ".rsrc")
	_ = binary.Write(&b, binary.LittleEndian, sh)
	b.Write(make([]byte, rawOffset-b.Len()))
	b.Write(rsrc)
	b.Write(make([]byte, raw-len(rsrc)))

	path := filepath.Join(t.TempDir(), "build.bin")
	if err := os.WriteFile(path, b.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestCheckJitProgram(t *testing.T) {
	const exe, dll = pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_LARGE_ADDRESS_AWARE, pe.IMAGE_FILE_EXECUTABLE_IMAGE | pe.IMAGE_FILE_DLL
	amd64, arm64 := uint16(pe.IMAGE_FILE_MACHINE_AMD64), uint16(pe.IMAGE_FILE_MACHINE_ARM64)
	cases := []struct {
		name, component, arch, version string
		machine, characteristics       uint16
		fileVersion, wantErr           string
		// The file's OriginalFilename: the component's own name when empty, none with "-".
		fileName string
	}{
		{"broker", "jit_broker", "x86_64", "0.1.22", amd64, exe, "0.1.22", "", ""},
		{"ui on arm64", "jit_ui", "aarch64", "0.1.22", arm64, exe, "0.1.22", "", ""},
		{"credprov", "jit_credprov", "x86_64", "0.1.22", amd64, dll, "0.1.22", "", ""},
		{"prerelease", "jit_broker", "x86_64", "0.1.24-rc.10", amd64, exe, "0.1.24-rc.10", "", ""},
		{"build metadata on the form only", "jit_broker", "x86_64", "0.1.22+build.7", amd64, exe, "0.1.22", "", ""},
		{"a program as the credprov", "jit_credprov", "x86_64", "0.1.22", amd64, exe, "0.1.22", "the Credential Provider is a DLL", ""},
		{"elevprov", "jit_elevprov", "x86_64", "0.1.26", amd64, dll, "0.1.26", "", ""},
		{"elevprov on arm64", "jit_elevprov", "aarch64", "0.1.26", arm64, dll, "0.1.26", "", ""},
		{"a program as the elevprov", "jit_elevprov", "x86_64", "0.1.26", amd64, exe, "0.1.26", "the elevation provider is a DLL. Upload itkj_jit_elevprov.dll", ""},
		{"elevprov of another version", "jit_elevprov", "x86_64", "0.1.27", amd64, dll, "0.1.26", "This file is version 0.1.26, not 0.1.27", ""},
		{"a DLL as the broker", "jit_broker", "x86_64", "0.1.22", amd64, dll, "0.1.22", "This file is a DLL", ""},
		{"an object file", "jit_ui", "x86_64", "0.1.22", amd64, 0, "0.1.22", "not a finished Windows program", ""},
		{"wrong processor", "jit_broker", "aarch64", "0.1.22", amd64, exe, "0.1.22", "different processor", ""},
		{"wrong version", "jit_broker", "x86_64", "0.1.23", amd64, exe, "0.1.22", "This file is version 0.1.22, not 0.1.23", ""},
		{"prerelease differs", "jit_broker", "x86_64", "0.1.22", amd64, exe, "0.1.22-rc.1", "not 0.1.22", ""},
		{"no version resource", "jit_broker", "x86_64", "0.1.22", amd64, exe, "", "no version resource", ""},
		{"the QR DLL as the elevprov", "jit_elevprov", "x86_64", "0.1.26", amd64, dll, "0.1.26",
			"This file was built as itkj_jit_credprov.dll, not itkj_jit_elevprov.dll", "itkj_jit_credprov.dll"},
		{"the elevprov as the QR DLL", "jit_credprov", "x86_64", "0.1.26", amd64, dll, "0.1.26",
			"built as itkj_jit_elevprov.dll", "itkj_jit_elevprov.dll"},
		{"the UI as the broker", "jit_broker", "x86_64", "0.1.26", amd64, exe, "0.1.26", "built as itkj-jit-ui.exe", "itkj-jit-ui.exe"},
		{"no original file name", "jit_elevprov", "x86_64", "0.1.26", amd64, dll, "0.1.26", "has no original file name", "-"},
		{"the name in other letter case", "jit_elevprov", "x86_64", "0.1.26", amd64, dll, "0.1.26", "", "ITKJ_JIT_ELEVPROV.DLL"},
	}
	for _, c := range cases {
		name := c.fileName
		switch name {
		case "":
			name = releaseFileName(c.component, "windows")
		case "-":
			name = ""
		}
		path := testPE(t, c.machine, c.characteristics, c.fileVersion, name)
		err := checkJitProgram(path, c.component, c.arch, c.version)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: want an error containing %q, got %v", c.name, c.wantErr, err)
		}
	}

	notPE := filepath.Join(t.TempDir(), "not.exe")
	_ = os.WriteFile(notPE, []byte("MZ but nothing else"), 0o600)
	if err := checkJitProgram(notPE, "jit_broker", "x86_64", "0.1.22"); err == nil {
		t.Error("a file that is not a PE file must be refused")
	}
}

func TestVersionStringSurvivesDamage(t *testing.T) {
	good := versionNode("VS_VERSION_INFO", make([]byte, 52), false,
		versionNode("StringFileInfo", nil, true, versionNode("040904b0", nil, true, versionNode("ProductVersion", utf16z("1.2.3"), true))))
	if v, ok := versionString(good, "ProductVersion"); !ok || v != "1.2.3" {
		t.Fatalf("got %q %v", v, ok)
	}
	// Every truncation and a lying length are handled without a panic.
	for i := 0; i < len(good); i++ {
		_, _ = versionString(good[:i], "ProductVersion")
	}
	bad := append([]byte(nil), good...)
	binary.LittleEndian.PutUint16(bad, 0xffff)
	if _, ok := versionString(bad, "ProductVersion"); ok {
		t.Error("a length beyond the block must not be read")
	}
}

// A real build of the broker, when one was built in this checkout's agent workspace.
func TestCheckJitProgramOnARealBuild(t *testing.T) {
	path := filepath.Join("..", "..", "..", "agent", "target", "debug", "itkj-jit-broker.exe")
	f, err := pe.Open(path)
	if err != nil {
		t.Skip("no broker build in agent/target/debug")
	}
	v, err := peProductVersion(f)
	f.Close()
	if err != nil || !versionRe.MatchString(v) {
		t.Fatalf("product version %q: %v", v, err)
	}
	if err := checkJitProgram(path, "jit_broker", "x86_64", v); err != nil {
		t.Error(err)
	}
	if err := checkJitProgram(path, "jit_credprov", "x86_64", v); err == nil {
		t.Error("the broker is not a DLL")
	}
}
