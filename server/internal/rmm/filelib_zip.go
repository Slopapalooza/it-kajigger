package rmm

// Zip archives in the file library (docs/plans/file-library.md 12.1, docs/agent-protocol.md 15.4). The server reads
// every archive at upload: whether it is a zip at all, and whether it may be unpacked on devices. The agent checks
// every entry again while it unpacks; this check is so the technician hears about a bad archive at once.

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
	"unicode"
)

const (
	zipMaxEntries  = 20000
	zipMaxUnpacked = 16 << 30
	zipMaxPathLen  = 200
)

type zipFacts struct {
	Entries  int    // files, not counting folders
	Unpacked int64  // bytes once unpacked
	Problem  string // why it may not be unpacked; "" when it may
}

// zipEntryName returns an entry's relative path with "/" separators and whether it is a folder, or why it is refused.
func zipEntryName(raw string) (string, bool, string) {
	name := strings.ReplaceAll(raw, `\`, "/")
	dir := strings.HasSuffix(name, "/")
	name = strings.TrimSuffix(name, "/")
	switch {
	case name == "":
		return "", dir, "has an empty name"
	case strings.HasPrefix(name, "/"):
		return "", dir, "has an absolute path"
	case strings.Contains(name, ":"):
		return "", dir, "names a drive or an alternate data stream (:)"
	case len([]rune(name)) > zipMaxPathLen:
		return "", dir, "has a path longer than 200 characters"
	}
	for _, seg := range strings.Split(name, "/") {
		switch {
		case seg == "":
			return "", dir, "has an empty folder name"
		case seg == "." || seg == "..":
			return "", dir, "uses . or .. as a folder name"
		case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
			return "", dir, "has a name ending in a dot or a space"
		case reservedDeviceName(seg):
			return "", dir, "uses a Windows device name"
		}
		for _, r := range seg {
			if unicode.IsControl(r) || strings.ContainsRune(`<>"|?*`, r) {
				return "", dir, "has a character Windows does not allow in names"
			}
		}
	}
	return name, dir, ""
}

// inspectZip reads the file at path. isZip is false when it is not a zip archive (or is too damaged to read as one).
func inspectZip(path string) (facts zipFacts, isZip bool, err error) {
	f, err := os.Open(path)
	if err != nil {
		return facts, false, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return facts, false, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(f, head); err != nil || !(string(head) == "PK\x03\x04" || string(head) == "PK\x05\x06") {
		return facts, false, nil
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil && !(errors.Is(err, zip.ErrInsecurePath) && zr != nil) {
		return facts, false, nil // our own checks below refuse insecure names; anything else is not a readable zip
	}
	refuse := func(entry, why string) (zipFacts, bool, error) {
		facts.Problem = fmt.Sprintf("the entry %q %s", entry, why)
		return facts, true, nil
	}
	if len(zr.File) > zipMaxEntries {
		facts.Problem = fmt.Sprintf("the archive has %d entries; at most %d can be unpacked", len(zr.File), zipMaxEntries)
		return facts, true, nil
	}
	seen := map[string]bool{} // lowercase path -> is a folder
	addDir := func(p string) string {
		for p != "" {
			key := strings.ToLower(p)
			if isDir, ok := seen[key]; ok {
				if !isDir {
					return p
				}
				return ""
			}
			seen[key] = true
			i := strings.LastIndex(p, "/")
			if i < 0 {
				break
			}
			p = p[:i]
		}
		return ""
	}
	var total uint64
	for _, e := range zr.File {
		name, dir, why := zipEntryName(e.Name)
		if why != "" {
			return refuse(e.Name, why)
		}
		if e.Flags&0x1 != 0 {
			return refuse(e.Name, "is encrypted")
		}
		if e.Mode()&fs.ModeSymlink != 0 {
			return refuse(e.Name, "is a link")
		}
		if dir || e.Mode().IsDir() {
			if clash := addDir(name); clash != "" {
				return refuse(e.Name, "is a folder with the name of a file ("+clash+")")
			}
			continue
		}
		if e.Method != zip.Store && e.Method != zip.Deflate {
			return refuse(e.Name, "is compressed with a method other than stored or deflate")
		}
		key := strings.ToLower(name)
		if _, dup := seen[key]; dup {
			return refuse(e.Name, "has the same name as another entry (letter case is ignored on Windows)")
		}
		if i := strings.LastIndex(name, "/"); i >= 0 {
			if clash := addDir(name[:i]); clash != "" {
				return refuse(e.Name, "is inside a folder with the name of a file ("+clash+")")
			}
		}
		seen[key] = false
		total += e.UncompressedSize64
		if total > zipMaxUnpacked {
			facts.Problem = "the archive is larger than 16 GiB once unpacked"
			return facts, true, nil
		}
		facts.Entries++
	}
	facts.Unpacked = int64(total)
	// Read every file through: the reader checks each one's CRC and that it holds no more than it declares.
	for _, e := range zr.File {
		if strings.HasSuffix(e.Name, "/") || e.Mode().IsDir() {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			return refuse(e.Name, "cannot be read ("+err.Error()+")")
		}
		_, err = io.Copy(io.Discard, rc)
		rc.Close()
		if err != nil {
			return refuse(e.Name, "is damaged ("+err.Error()+")")
		}
	}
	return facts, true, nil
}

// zipListing lists the files of an archive (not its folders), in archive order.
func zipListing(path string, offset, limit int) ([]map[string]any, int, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, 0, err
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil && !(errors.Is(err, zip.ErrInsecurePath) && zr != nil) {
		return nil, 0, err
	}
	items, total := []map[string]any{}, 0
	for _, e := range zr.File {
		if strings.HasSuffix(e.Name, "/") || e.Mode().IsDir() {
			continue
		}
		if total >= offset && len(items) < limit {
			items = append(items, map[string]any{"path": strings.ReplaceAll(e.Name, `\`, "/"), "size": e.UncompressedSize64})
		}
		total++
	}
	return items, total, nil
}
