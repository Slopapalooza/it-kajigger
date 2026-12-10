package rmm

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"unicode/utf16"
)

// The JIT module's programs run as SYSTEM, its Credential Provider is loaded into the sign-in screen, and its
// elevation provider into the elevation prompt, so an upload is checked against what the form says before it is
// stored or signed: the right kind of program for the component (DLLs for jit_credprov and jit_elevprov, programs
// for the others), built for the platform it is published for, carrying the version it is published as, and built as
// the component's own file (its OriginalFilename), so one of the module's programs cannot stand in for another.

// jitMachines maps a release architecture to the PE machine type its programs must have.
var jitMachines = map[string]uint16{"x86_64": pe.IMAGE_FILE_MACHINE_AMD64, "aarch64": pe.IMAGE_FILE_MACHINE_ARM64}

const (
	rtVersion = 16 // RT_VERSION
	// maxVersionResource is far more than any real version resource; a larger one is refused rather than read.
	maxVersionResource = 64 << 10
)

// checkJitProgram returns why the file at path is not a build of component for arch and version, or nil. The
// message is for the administrator uploading it.
func checkJitProgram(path, component, arch, version string) error {
	f, err := pe.Open(path)
	if err != nil {
		return errors.New("This file is not a Windows program the server can read.")
	}
	defer f.Close()
	isDLL := f.Characteristics&pe.IMAGE_FILE_DLL != 0
	isExe := f.Characteristics&pe.IMAGE_FILE_EXECUTABLE_IMAGE != 0
	dllName, wantDLL := jitDLLs[component]
	want := releaseFileName(component, "windows")
	switch {
	case !isExe:
		return fmt.Errorf("This file is not a finished Windows program. Upload the JIT admin module's %s.", want)
	case wantDLL && !isDLL:
		return fmt.Errorf("This file is a program (.exe), but %s is a DLL. Upload %s.", dllName, want)
	case !wantDLL && isDLL:
		return fmt.Errorf("This file is a DLL, but this component is a program (.exe). Upload %s.", want)
	}
	if machine, ok := jitMachines[arch]; !ok || f.Machine != machine {
		return fmt.Errorf("This file is built for a different processor than %s. Upload the %s build of %s.", arch, arch, want)
	}
	info, err := peVersionInfo(f)
	if err == nil {
		err = errors.New("its version resource has no product version")
	}
	got, ok := versionString(info, "ProductVersion")
	if !ok || got == "" {
		return fmt.Errorf("The version of this file could not be read (%v). Upload the JIT admin module's %s as it was built.", err, want)
	}
	if !sameReleaseVersion(got, version) {
		return fmt.Errorf("This file is version %s, not %s. Upload the %s of version %s, or publish it as %s.", got, version, want, version, got)
	}
	// The four build scripts set OriginalFilename to the file's release name.
	switch name, _ := versionString(info, "OriginalFilename"); {
	case name == "":
		return fmt.Errorf("This file has no original file name, so it cannot be told apart from the module's other programs. Upload the JIT admin module's %s as it was built.", want)
	case !strings.EqualFold(name, want):
		return fmt.Errorf("This file was built as %s, not %s. Upload %s for this component.", name, want, want)
	}
	return nil
}

// sameReleaseVersion compares a file's version with the form's; build metadata ("+...") is not part of a
// version's identity and may be left out on either side.
func sameReleaseVersion(fileVersion, formVersion string) bool {
	core := func(v string) string {
		v = strings.TrimSpace(v)
		if i := strings.IndexByte(v, '+'); i >= 0 {
			v = v[:i]
		}
		return v
	}
	fileVersion = strings.TrimSpace(fileVersion)
	return fileVersion == strings.TrimSpace(formVersion) || (core(fileVersion) != "" && core(fileVersion) == core(formVersion))
}

// peProductVersion reads the ProductVersion string of a PE file's version resource.
func peProductVersion(f *pe.File) (string, error) {
	data, err := peVersionInfo(f)
	if err != nil {
		return "", err
	}
	v, ok := versionString(data, "ProductVersion")
	if !ok || v == "" {
		return "", errors.New("its version resource has no product version")
	}
	return v, nil
}

// peVersionInfo returns the VS_VERSIONINFO block of a PE file's version resource.
func peVersionInfo(f *pe.File) ([]byte, error) {
	var dir pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		if oh.NumberOfRvaAndSizes > pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
			dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
		}
	case *pe.OptionalHeader32:
		if oh.NumberOfRvaAndSizes > pe.IMAGE_DIRECTORY_ENTRY_RESOURCE {
			dir = oh.DataDirectory[pe.IMAGE_DIRECTORY_ENTRY_RESOURCE]
		}
	}
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return nil, errors.New("it has no resources")
	}
	root, err := peRead(f, dir.VirtualAddress, dir.Size)
	if err != nil {
		return nil, err
	}
	// Resource tree: type -> name -> language -> data entry. The first name and language of RT_VERSION are used.
	off, ok := resourceEntry(root, 0, rtVersion, true)
	if !ok {
		return nil, errors.New("it has no version resource")
	}
	for level := 0; level < 2; level++ {
		if off, ok = resourceEntry(root, off, 0, false); !ok {
			return nil, errors.New("its version resource is damaged")
		}
	}
	if off < 0 || int(off)+16 > len(root) {
		return nil, errors.New("its version resource is damaged")
	}
	rva, size := binary.LittleEndian.Uint32(root[off:]), binary.LittleEndian.Uint32(root[off+4:])
	if size == 0 || size > maxVersionResource {
		return nil, errors.New("its version resource has an unexpected size")
	}
	return peRead(f, rva, size)
}

// resourceEntry looks in the resource directory at off for the entry with id (or, with byID false, the first
// entry) and returns where it points: a subdirectory (subdirectory flag removed) or a data entry.
func resourceEntry(root []byte, off int32, id uint32, byID bool) (int32, bool) {
	if off < 0 || int(off)+16 > len(root) {
		return 0, false
	}
	named := int(binary.LittleEndian.Uint16(root[off+12:]))
	ids := int(binary.LittleEndian.Uint16(root[off+14:]))
	for i := 0; i < named+ids; i++ {
		e := int(off) + 16 + 8*i
		if e+8 > len(root) {
			return 0, false
		}
		name, target := binary.LittleEndian.Uint32(root[e:]), binary.LittleEndian.Uint32(root[e+4:])
		if byID && (name&0x80000000 != 0 || name != id) {
			continue
		}
		return int32(target & 0x7fffffff), true
	}
	return 0, false
}

// peRead returns size bytes at the relative virtual address rva, which must lie in one section's file data.
func peRead(f *pe.File, rva, size uint32) ([]byte, error) {
	for _, s := range f.Sections {
		if rva < s.VirtualAddress || rva-s.VirtualAddress >= s.Size {
			continue
		}
		start := rva - s.VirtualAddress
		if uint64(start)+uint64(size) > uint64(s.Size) {
			return nil, errors.New("its resources point outside their section")
		}
		buf := make([]byte, size)
		if _, err := s.ReadAt(buf, int64(start)); err != nil {
			return nil, errors.New("its resources could not be read")
		}
		return buf, nil
	}
	return nil, errors.New("its resources point outside the file")
}

// versionString finds a string value by key in a VS_VERSIONINFO block (VS_VERSION_INFO -> StringFileInfo ->
// string tables -> strings). Every length is checked against the block, so a damaged one yields nothing.
func versionString(data []byte, key string) (string, bool) {
	type node struct {
		key      string
		value    []byte
		children []byte
	}
	// parse reads the node at the start of b and returns it and its full length (rounded up to 4).
	parse := func(b []byte) (node, int, bool) {
		if len(b) < 6 {
			return node{}, 0, false
		}
		length := int(binary.LittleEndian.Uint16(b))
		valueLen := int(binary.LittleEndian.Uint16(b[2:]))
		text := binary.LittleEndian.Uint16(b[4:]) == 1
		if length < 6 || length > len(b) {
			return node{}, 0, false
		}
		b = b[:length]
		pos := 6
		var name []uint16
		for {
			if pos+2 > len(b) {
				return node{}, 0, false
			}
			c := binary.LittleEndian.Uint16(b[pos:])
			pos += 2
			if c == 0 {
				break
			}
			name = append(name, c)
		}
		pos = (pos + 3) &^ 3
		if text {
			valueLen *= 2
		}
		if pos > len(b) || pos+valueLen > len(b) {
			if valueLen != 0 {
				return node{}, 0, false
			}
			pos = len(b)
		}
		n := node{key: string(utf16.Decode(name)), value: b[pos : pos+valueLen]}
		pos = (pos + valueLen + 3) &^ 3
		if pos < len(b) {
			n.children = b[pos:]
		}
		return n, (length + 3) &^ 3, true
	}
	children := func(b []byte, visit func(node) bool) {
		for len(b) >= 6 {
			n, size, ok := parse(b)
			if !ok || !visit(n) || size >= len(b) {
				return
			}
			b = b[size:]
		}
	}
	root, _, ok := parse(data)
	if !ok || root.key != "VS_VERSION_INFO" {
		return "", false
	}
	var found string
	var ok2 bool
	children(root.children, func(sfi node) bool {
		if sfi.key != "StringFileInfo" {
			return true
		}
		children(sfi.children, func(table node) bool {
			children(table.children, func(s node) bool {
				if s.key != key {
					return true
				}
				u := make([]uint16, 0, len(s.value)/2)
				for i := 0; i+1 < len(s.value); i += 2 {
					c := binary.LittleEndian.Uint16(s.value[i:])
					if c == 0 {
						break
					}
					u = append(u, c)
				}
				found, ok2 = string(utf16.Decode(u)), true
				return false
			})
			return !ok2
		})
		return !ok2
	})
	return strings.TrimSpace(string(bytes.TrimRight([]byte(found), "\x00"))), ok2
}
