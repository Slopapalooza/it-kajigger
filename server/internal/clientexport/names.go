package clientexport

import (
	"crypto/rand"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// keyAlphabet has 32 characters, so each one is 5 random bits. The letters l and o and the digits 0 and 1 are left
// out: the keys are read out over the phone.
const keyAlphabet = "abcdefghijkmnpqrstuvwxyz23456789"

// newKey returns a random key of 30 characters (150 bits) in groups of five: "k7fqm-2xwtr-...".
func newKey() string {
	raw := make([]byte, 30)
	rand.Read(raw) //nolint:errcheck // never fails (crypto/rand)
	var b strings.Builder
	for i, c := range raw {
		if i > 0 && i%5 == 0 {
			b.WriteByte('-')
		}
		b.WriteByte(keyAlphabet[c&31])
	}
	return b.String()
}

const (
	maxName = 80 // characters per file or folder name
	// maxFolders is about how many characters the folders above a file get together. Windows programs that keep to its
	// old limit of 260 characters for a whole path cannot unpack more.
	maxFolders = 120
	minFolder  = 8 // the least one folder gets; folders nested deeper than that leaves room for are not made
)

// Names Windows keeps for devices, whatever their extension.
var reservedNames = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true}

func init() {
	for _, d := range []string{"0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"} {
		reservedNames["com"+d], reservedNames["lpt"+d] = true, true
	}
}

// safeName turns a record's name into a file or folder name that Windows, macOS, and Linux all accept. It never
// returns a path: separators are replaced, and "." and ".." become the fallback.
func safeName(name, fallback string) string { return shortName(name, fallback, maxName) }

// shortName is safeName with at most limit characters.
func shortName(name, fallback string, limit int) string {
	s := strings.Map(func(r rune) rune {
		switch {
		case strings.ContainsRune(`<>:"/\|?*`, r):
			return '_'
		case r == utf8.RuneError, unicode.IsControl(r) && !unicode.IsSpace(r), unicode.Is(unicode.Cf, r):
			return -1 // also the marks that make a name display in another order than it is
		case unicode.IsSpace(r):
			return ' '
		}
		return r
	}, norm.NFC.String(name)) // macOS takes "é" and "e" with an accent for the same name
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > limit {
		ext := path.Ext(s)
		if utf8.RuneCountInString(ext) > 10 {
			ext = ""
		}
		keep := []rune(strings.TrimSuffix(s, ext))
		s = string(keep[:min(len(keep), limit-utf8.RuneCountInString(ext))]) + ext
	}
	s = strings.TrimRight(s, ". ")
	if s == "" {
		return fallback
	}
	base, _, _ := strings.Cut(s, ".")
	if reservedNames[strings.ToLower(strings.TrimSpace(base))] {
		s = "_" + s
	}
	return s
}

// nameSet hands out paths that stay apart on file systems that ignore case, and where a file and a folder cannot have
// the same name.
type nameSet struct {
	taken   map[string]bool   // lower-case paths
	folders map[string]string // the path of each folder, by the names it had on the server
}

// own marks a folder the export makes itself, so that it stays apart from one of the client's with the same name.
// safeName removes the character.
const own = "\x00"

// file returns a free path for a file in the folder dir (names from outside, outermost first).
func (n *nameSet) file(dir []string, name, fallback string) string {
	full := path.Join(n.folder(dir), safeName(name, fallback))
	ext := path.Ext(full)
	if len(ext) > 10 || strings.Contains(ext, " ") {
		ext = ""
	}
	return n.free(strings.TrimSuffix(full, ext), ext)
}

// folder returns the path of a folder: the same one each time, and another one for a folder with other names, also
// when the two look the same once shortened. Each level gets at most half of the room that is left.
func (n *nameSet) folder(dir []string) string {
	if n.folders == nil {
		n.folders = map[string]string{}
	}
	at, id := "", ""
	for _, d := range dir {
		id += "/" + strconv.Quote(d)
		p, ok := n.folders[id]
		if !ok {
			room := (maxFolders - utf8.RuneCountInString(at)) / 2
			if room < minFolder {
				break
			}
			p = n.free(path.Join(at, shortName(d, "Folder", min(room, maxName))), "")
			n.folders[id] = p
		}
		at = p
	}
	return at
}

// free claims stem+ext, or "stem 2", "stem 3", ...
func (n *nameSet) free(stem, ext string) string {
	if n.taken == nil {
		n.taken = map[string]bool{}
	}
	for i := 1; ; i++ {
		p := stem + ext
		if i > 1 {
			p = stem + " " + strconv.Itoa(i) + ext
		}
		if key := strings.ToLower(p); !n.taken[key] {
			n.taken[key] = true
			return p
		}
	}
}
