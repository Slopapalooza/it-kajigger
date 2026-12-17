package rmm

// Paths on devices that the file library names: the IT folder (docs/agent-protocol.md section 15.1) and the folder an
// archive is unpacked into (15.4). The agent expands and checks them again on the device; the server refuses what it
// can tell is wrong when the value is saved, so a technician hears about it at once.
//
// The agent locks the folder it is given (protected DACL, and inherited permissions below it reset), so a value
// that names a folder Windows or other programs depend on would break the device: such folders are refused, as are
// the agent's own folders.

import (
	"errors"
	"strings"
	"unicode"
)

// defaultITFolder is the IT folder when neither the instance nor the client sets one: the agent's vendor folder,
// which install already creates and locks.
const defaultITFolder = `%ProgramData%\ITKJ`

const maxDevicePathLen = 200

// pathTokens are the environment variables a path may start with, in their canonical spelling.
var pathTokens = []string{"%SystemDrive%", "%ProgramData%", "%ProgramFiles%"}

// reservedDeviceName reports a Windows device name, with or without an extension (CON, nul.txt, COM1, LPT9.log).
func reservedDeviceName(seg string) bool {
	base, _, _ := strings.Cut(strings.ToUpper(seg), ".")
	base = strings.TrimRight(base, " ")
	switch base {
	case "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$":
		return true
	}
	if len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) {
		c := base[3]
		return c >= '0' && c <= '9'
	}
	return false
}

// checkSegment returns why one folder or file name cannot be used on a device, or "".
func checkSegment(seg string) string {
	switch {
	case seg == "":
		return "has an empty folder name (two backslashes in a row)"
	case seg == "." || seg == "..":
		return "may not contain . or .. as a folder name"
	case strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, " "):
		return "has a name that ends in a dot or a space (" + seg + ")"
	case strings.HasPrefix(seg, " "):
		return "has a name that starts with a space (" + seg + ")"
	case reservedDeviceName(seg):
		return "uses a Windows device name (" + seg + ")"
	}
	for _, r := range seg {
		if unicode.IsControl(r) || strings.ContainsRune(`<>:"/\|?*%`, r) {
			return "has a character Windows does not allow in names (" + seg + ")"
		}
	}
	return ""
}

// systemTop are folders at the root of a drive that Windows or every program depends on. The folder itself is never
// used; nothing under the first group either.
var systemTopNothingBelow = map[string]bool{
	"windows": true, "users": true, "documents and settings": true, "system volume information": true,
	"recovery": true, "boot": true, "efi": true, "perflogs": true, "$recycle.bin": true, "config.msi": true,
	"msocache": true, "intel": true, "onedrivetemp": true,
}

var systemTopFolderOnly = map[string]bool{
	"programdata": true, "program files": true, "program files (x86)": true,
}

// normalizeDevicePath checks a folder path a device will use and returns it in canonical form: backslashes, and a
// leading environment variable in its canonical spelling. what names the value in errors ("The IT folder").
func normalizeDevicePath(raw, what string) (string, error) {
	p := strings.TrimSpace(strings.ReplaceAll(raw, "/", `\`))
	if p == "" {
		return "", errors.New(what + " is empty")
	}
	if len([]rune(p)) > maxDevicePathLen {
		return "", errors.New(what + " is longer than 200 characters")
	}
	if strings.HasPrefix(p, `\\`) {
		return "", errors.New(what + " must be a folder on the device's own drive, not a network or device path")
	}
	var base string // the canonical token, or "X:"
	var rest string
	if strings.HasPrefix(p, "%") {
		for _, t := range pathTokens {
			if len(p) >= len(t) && strings.EqualFold(p[:len(t)], t) {
				base, rest = t, p[len(t):]
				break
			}
		}
		if base == "" {
			return "", errors.New(what + " may start with %SystemDrive%, %ProgramData%, or %ProgramFiles% only")
		}
		if rest != "" && !strings.HasPrefix(rest, `\`) {
			return "", errors.New(what + ": a backslash must follow " + base)
		}
	} else {
		if len(p) < 2 || p[1] != ':' || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') {
			return "", errors.New(what + ` must be a full path such as C:\IT, or start with %ProgramData%`)
		}
		base, rest = strings.ToUpper(p[:1])+":", p[2:]
		if rest != "" && !strings.HasPrefix(rest, `\`) {
			return "", errors.New(what + ` must be a full path such as C:\IT`)
		}
	}
	rest = strings.TrimSuffix(rest, `\`)
	var segs []string
	if rest != "" {
		segs = strings.Split(rest[1:], `\`)
	}
	for _, s := range segs {
		if why := checkSegment(s); why != "" {
			return "", errors.New(what + " " + why)
		}
	}
	lower := make([]string, len(segs))
	for i, s := range segs {
		lower[i] = strings.ToLower(s)
	}
	atDriveRoot := base == "%SystemDrive%" || strings.HasSuffix(base, ":")
	switch {
	case len(segs) == 0 && atDriveRoot:
		return "", errors.New(what + " cannot be the root of a drive")
	case len(segs) == 0:
		return "", errors.New(what + " cannot be " + base + " itself; name a folder inside it, such as " + base + `\IT`)
	case atDriveRoot && strings.HasPrefix(lower[0], "$"):
		return "", errors.New(what + " cannot be in a system folder (" + segs[0] + ")")
	case atDriveRoot && systemTopNothingBelow[lower[0]]:
		return "", errors.New(what + " cannot be in " + segs[0] + ": Windows and users' profiles depend on it")
	case atDriveRoot && len(segs) == 1 && systemTopFolderOnly[lower[0]]:
		return "", errors.New(what + " cannot be " + segs[0] + " itself; name a folder inside it")
	}
	// The agent's own folders (agent/crates/common/src/paths.rs): its program folder and its data folder.
	under := func(prefix ...string) bool {
		if len(lower) < len(prefix) {
			return false
		}
		for i, s := range prefix {
			if lower[i] != s {
				return false
			}
		}
		return true
	}
	programFiles := base == "%ProgramFiles%" || atDriveRoot && under("program files")
	programData := base == "%ProgramData%" || atDriveRoot && under("programdata")
	if atDriveRoot && (programFiles || programData) {
		lower = lower[1:]
	}
	if programFiles && under("itkj") || programFiles && under("itkj-remote") || programFiles && under("kajigger") {
		return "", errors.New(what + " cannot be the agent's program folder or inside it")
	}
	if programData && under("itkj", "endpoint agent") || programData && under("kajigger") {
		return "", errors.New(what + " cannot be the agent's data folder or inside it")
	}
	out := base
	if len(segs) > 0 {
		out += `\` + strings.Join(segs, `\`)
	}
	return out, nil
}

// samePathOrInside reports whether a is b or inside b (both canonical, case ignored).
func samePathOrInside(a, b string) bool {
	a, b = strings.ToLower(a), strings.ToLower(b)
	return a == b || strings.HasPrefix(a, b+`\`)
}

// checkLibraryFileName returns why a name on the device (a file in Library, or an unpacked archive's folder there)
// cannot be used, or "". Only characters no script interpreter reads as syntax are allowed, since scripts get the
// path in a variable and may paste it into a command line.
func checkLibraryFileName(name string) string {
	if name == "" {
		return "the file name on the device is empty"
	}
	if len([]rune(name)) > 120 {
		return "the file name on the device is longer than 120 characters"
	}
	if strings.HasPrefix(name, ".") {
		return "the file name on the device cannot start with a dot"
	}
	for _, r := range name {
		if !libraryNameRune(r) {
			return "the file name on the device may use letters, digits, spaces, and . _ - ( ) + , only"
		}
	}
	if why := checkSegment(name); why != "" {
		return "the file name on the device " + why
	}
	return ""
}

// libraryNameRune reports a character a name on the device may use.
func libraryNameRune(r rune) bool {
	return unicode.IsLetter(r) || unicode.IsDigit(r) || strings.ContainsRune(" ._-()+,", r)
}
