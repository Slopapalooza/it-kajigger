package clientexport

import (
	"crypto/rand"
	"path"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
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

const maxName = 80 // characters per file or folder name

// Names Windows keeps for devices, whatever their extension.
var reservedNames = map[string]bool{"con": true, "prn": true, "aux": true, "nul": true, "conin$": true, "conout$": true}

func init() {
	for _, d := range []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "¹", "²", "³"} {
		reservedNames["com"+d], reservedNames["lpt"+d] = true, true
	}
}

// safeName turns a record's name into a file or folder name that Windows, macOS, and Linux all accept. It never
// returns a path: separators are replaced, and "." and ".." become the fallback.
func safeName(name, fallback string) string {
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
	}, name)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxName {
		ext := path.Ext(s)
		if utf8.RuneCountInString(ext) > 10 {
			ext = ""
		}
		keep := []rune(strings.TrimSuffix(s, ext))
		s = string(keep[:min(len(keep), maxName-utf8.RuneCountInString(ext))]) + ext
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
type nameSet struct{ taken map[string]byte } // lower-case path: 'f' file, 'd' folder

// file returns a free path for a file in the folder dir (names from outside, outermost first).
func (n *nameSet) file(dir []string, name, fallback string) string {
	if n.taken == nil {
		n.taken = map[string]byte{}
	}
	at := ""
	for _, d := range dir {
		at = n.free(path.Join(at, safeName(d, "Folder")), "", 'd')
	}
	full := path.Join(at, safeName(name, fallback))
	ext := path.Ext(full)
	if len(ext) > 10 || strings.Contains(ext, " ") {
		ext = ""
	}
	return n.free(strings.TrimSuffix(full, ext), ext, 'f')
}

// free claims stem+ext, or "stem 2", "stem 3", ... A folder may be claimed any number of times.
func (n *nameSet) free(stem, ext string, kind byte) string {
	for i := 1; ; i++ {
		p := stem + ext
		if i > 1 {
			p = stem + " " + strconv.Itoa(i) + ext
		}
		key := strings.ToLower(p)
		if have, ok := n.taken[key]; !ok || kind == 'd' && have == 'd' {
			n.taken[key] = kind
			return p
		}
	}
}
