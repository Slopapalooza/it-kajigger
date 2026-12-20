// Package version holds what the build stamps into the binary: the release version and the public key that
// release manifests must be signed with. Release builds set both with -ldflags (see deploy/Dockerfile and
// .github/workflows/release.yml); a local build is "dev" and has no key, so it never offers or installs updates.
package version

import (
	"os"
	"strconv"
	"strings"
)

// Version is the release version, such as "1.4.0" or "1.5.0-beta.2". "dev" for local builds.
var Version = "dev"

// Commit is the source commit of the build, when known.
var Commit = ""

// ReleaseKey is the base64 Ed25519 public key release manifests are verified with.
var ReleaseKey = ""

// PublicKey returns the release key, which KAJIGGER_UPDATE_PUBLIC_KEY overrides (forks and tests). Whoever can set
// the server's environment controls the server anyway, so the override adds no new way in.
func PublicKey() string {
	if k := strings.TrimSpace(os.Getenv("KAJIGGER_UPDATE_PUBLIC_KEY")); k != "" {
		return k
	}
	return ReleaseKey
}

// IsRelease reports whether v is a release version (not "dev").
func IsRelease(v string) bool {
	_, ok := parse(v)
	return ok
}

type parsed struct {
	nums [3]int
	pre  []string // pre-release identifiers; empty for a final release
}

func parse(v string) (parsed, bool) {
	var p parsed
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if i := strings.IndexByte(v, '+'); i >= 0 { // build metadata does not affect order
		v = v[:i]
	}
	core, pre, hasPre := strings.Cut(v, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return p, false
	}
	for i, s := range parts {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || s == "" {
			return p, false
		}
		p.nums[i] = n
	}
	if hasPre {
		// Semantic versioning allows only ASCII letters, digits, hyphens, and dots here; anything else (a space, a
		// slash, a line break) would end up in image references and the deployment's .env.
		if pre == "" || strings.Trim(pre, "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz-.") != "" {
			return p, false
		}
		p.pre = strings.Split(pre, ".")
	}
	return p, true
}

// Compare orders two semantic versions: -1 when a < b, 0 when equal, 1 when a > b. A version that does not parse
// (such as "dev") sorts before every release.
func Compare(a, b string) int {
	pa, oka := parse(a)
	pb, okb := parse(b)
	switch {
	case !oka && !okb:
		return 0
	case !oka:
		return -1
	case !okb:
		return 1
	}
	for i := range 3 {
		if pa.nums[i] != pb.nums[i] {
			return sign(pa.nums[i] - pb.nums[i])
		}
	}
	// A final release is newer than any of its pre-releases.
	switch {
	case len(pa.pre) == 0 && len(pb.pre) == 0:
		return 0
	case len(pa.pre) == 0:
		return 1
	case len(pb.pre) == 0:
		return -1
	}
	for i := 0; i < len(pa.pre) && i < len(pb.pre); i++ {
		x, y := pa.pre[i], pb.pre[i]
		nx, errx := strconv.Atoi(x)
		ny, erry := strconv.Atoi(y)
		switch {
		case errx == nil && erry == nil:
			if nx != ny {
				return sign(nx - ny)
			}
		case errx == nil: // numeric identifiers sort before alphanumeric ones
			return -1
		case erry == nil:
			return 1
		default:
			if c := strings.Compare(x, y); c != 0 {
				return c
			}
		}
	}
	return sign(len(pa.pre) - len(pb.pre))
}

// IsPrerelease reports whether v has a pre-release part ("1.5.0-beta.2").
func IsPrerelease(v string) bool {
	p, ok := parse(v)
	return ok && len(p.pre) > 0
}

// Channel names the least tested update channel that offers v: "stable" for a final release, "alpha" for an alpha
// pre-release ("1.5.0-alpha.3"), and "beta" for any other pre-release (beta, rc). "" when v is not a release version.
func Channel(v string) string {
	p, ok := parse(v)
	switch {
	case !ok:
		return ""
	case len(p.pre) == 0:
		return "stable"
	case strings.EqualFold(p.pre[0], "alpha"):
		return "alpha"
	}
	return "beta"
}

// Channels are the update channels, from most to least tested. A server on a channel is offered the releases of that
// channel and every one before it.
var Channels = []string{"stable", "beta", "alpha"}

// OnChannel reports whether a server on channel is offered a release of release channel rel.
func OnChannel(channel, rel string) bool {
	ci, ri := -1, -1
	for i, c := range Channels {
		if c == channel {
			ci = i
		}
		if c == rel {
			ri = i
		}
	}
	return ci >= 0 && ri >= 0 && ri <= ci
}

func sign(n int) int {
	switch {
	case n < 0:
		return -1
	case n > 0:
		return 1
	}
	return 0
}
