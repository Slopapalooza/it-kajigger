package rmm

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// This file holds the pure parts of remote access: session tokens, the launch link, the one-session
// password, and address handling. Nothing here touches the database or the network.

// remoteScheme is the URI scheme the ITKJ Remote viewer registers on a technician's computer. The viewer is
// a separate program from the device module, so a technician's own managed computer can have both.
const remoteScheme = "itkj-remote-viewer"

// RemoteViewerScheme is the viewer's link scheme, for the server's Content-Security-Policy: the UI hands a
// launch link to the browser by pointing a hidden frame at it, and a frame may only go where frame-src allows.
const RemoteViewerScheme = remoteScheme

const (
	remoteRendezvousPort = "21116"
	remoteRelayPort      = "21117"
	remotePasswordLength = 32
)

// remoteTokenPayload is the signed part of a session token (docs/api/rmm.md, "Session tokens").
// The field order is the documented order.
type remoteTokenPayload struct {
	V    int              `json:"v"`
	SID  string           `json:"sid"`
	ID   string           `json:"id"`
	Exp  int64            `json:"exp"`
	Perm *remoteTokenPerm `json:"perm,omitempty"`
	// Name is the technician's display name. The rendezvous server passes it to the module, which shows it
	// to the device's user in its connection window and in the Accept prompt.
	Name string `json:"name,omitempty"`
}

// remoteTokenPerm carries every permission the module knows, each one allowed or denied, so that nothing
// is left to the module's own settings. The rendezvous server turns each one into a per-connection
// permission that the module enforces. remoteSessionPerm decides the values.
type remoteTokenPerm struct {
	Keyboard      bool `json:"keyboard"`
	Clipboard     bool `json:"clipboard"`
	FileTransfer  bool `json:"file_transfer"`
	Audio         bool `json:"audio"`
	Terminal      bool `json:"terminal"`
	Tunnel        bool `json:"tunnel"`
	Camera        bool `json:"camera"`
	RemotePrinter bool `json:"remote_printer"`
	Restart       bool `json:"restart"`
	Recording     bool `json:"recording"`
	BlockInput    bool `json:"block_input"`
	PrivacyMode   bool `json:"privacy_mode"`
	RemoteModify  bool `json:"remote_modify"`
}

// remoteSessionPerm is what one remote control session may use. Keyboard and mouse control is what the
// session is for. Clipboard, file transfer, and audio follow the device's policy. Everything else is off:
// the terminal and TCP tunnels (a tunnel reaches any address the device can reach, so one session would
// open the client's network), the camera, the remote printer, restarting the device from the viewer (the
// device's Reboot action in IT-Kajigger is the audited way, and the agent disarms the module when the
// device starts again anyway), recording on the technician's computer, blocking the device user's input,
// privacy mode, and changing the module's settings from the far end. rp is nil when the device's
// policy could not be read; the session then gets no clipboard, file transfer, or audio either.
func remoteSessionPerm(rp *remotePolicy) *remoteTokenPerm {
	p := &remoteTokenPerm{Keyboard: true}
	if rp != nil {
		p.Clipboard, p.FileTransfer, p.Audio = rp.Clipboard, rp.FileTransfer, rp.Audio
	}
	return p
}

// signRemoteToken issues the token the rendezvous server checks before it lets a viewer reach a module:
// base64url(payload) + "." + base64url(signature), both without padding, where the signature is Ed25519
// over the ASCII bytes of the first part. name may be empty. A token is not single-use (the viewer repeats
// its request while it connects); its protection is the short life and the binding to one module ID.
//
// Every token carries every permission: the viewer (client pass 2) fails closed and takes the clipboard, the
// file clipboard, and print jobs only when perm says true, and older rendezvous servers fill in a missing perm
// from the module's own settings. A nil perm is signed as remoteSessionPerm(nil): keyboard and mouse only.
func signRemoteToken(key ed25519.PrivateKey, sessionID, moduleID string, expires time.Time, perm *remoteTokenPerm, name string) string {
	if perm == nil {
		perm = remoteSessionPerm(nil)
	}
	// Without HTML escaping a name keeps one byte per "&", "<", or ">" instead of six, so the token stays well
	// under the length the rendezvous server accepts (1024 characters before server review pass 1, 2048 after).
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(remoteTokenPayload{V: 1, SID: sessionID, ID: moduleID, Exp: expires.Unix(), Perm: perm, Name: remoteTokenName(name)})
	payload := bytes.TrimSuffix(buf.Bytes(), []byte{'\n'})
	first := base64.RawURLEncoding.EncodeToString(payload)
	return first + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, []byte(first)))
}

// remoteTokenNameMax is the longest technician name a token carries, in characters. The rendezvous server
// and the module apply the same limit.
const remoteTokenNameMax = 64

// remoteTokenName makes a display name fit for the device's connection window: one line without control
// characters, at most remoteTokenNameMax characters. Line and paragraph separators and the characters that
// change the direction of text are dropped too: with them a name could make the Accept prompt read as
// someone else's, or move the "(IT-Kajigger)" the module puts after it.
func remoteTokenName(name string) string {
	name = strings.TrimSpace(strings.Map(func(r rune) rune {
		switch {
		case unicode.IsControl(r), r == 0x2028, r == 0x2029, r == 0x061c, r == 0x200e, r == 0x200f,
			r >= 0x202a && r <= 0x202e, r >= 0x2066 && r <= 0x2069:
			return -1
		}
		return r
	}, strings.ToValidUTF8(name, "")))
	if r := []rune(name); len(r) > remoteTokenNameMax {
		name = strings.TrimSpace(string(r[:remoteTokenNameMax]))
	}
	return name
}

var (
	errRemoteTokenMalformed = errors.New("remote token: malformed")
	errRemoteTokenSignature = errors.New("remote token: signature does not match")
	errRemoteTokenExpired   = errors.New("remote token: expired")
	errRemoteTokenWrongID   = errors.New("remote token: issued for a different ID")
)

// verifyRemoteToken is the check the rendezvous server makes: the signature first, then the version, the
// expiry, and the module ID the viewer is asking for. The server itself only issues tokens; this is here so
// both halves of the format live (and are tested) together.
func verifyRemoteToken(pub ed25519.PublicKey, token, moduleID string, now time.Time) (*remoteTokenPayload, error) {
	first, second, ok := strings.Cut(token, ".")
	if !ok || first == "" || second == "" {
		return nil, errRemoteTokenMalformed
	}
	sig, err := base64.RawURLEncoding.DecodeString(second)
	if err != nil || len(pub) != ed25519.PublicKeySize {
		return nil, errRemoteTokenMalformed
	}
	if !ed25519.Verify(pub, []byte(first), sig) {
		return nil, errRemoteTokenSignature
	}
	raw, err := base64.RawURLEncoding.DecodeString(first)
	if err != nil {
		return nil, errRemoteTokenMalformed
	}
	var p remoteTokenPayload
	if err := json.Unmarshal(raw, &p); err != nil || p.V != 1 || p.SID == "" || p.ID == "" {
		return nil, errRemoteTokenMalformed
	}
	if now.Unix() >= p.Exp {
		return nil, errRemoteTokenExpired
	}
	if digitsOnly(p.ID) != digitsOnly(moduleID) || digitsOnly(moduleID) == "" {
		return nil, errRemoteTokenWrongID
	}
	return &p, nil
}

// launchURL builds the link that opens the viewer for one session. Everything about the link's format is
// in this function and transferURL; the viewer's parser is the other half of that contract. The link names the
// rendezvous server and its public key, so the viewer needs no configuration of its own. Both modes carry a
// password (in prompt mode the module asks the viewer for it before it shows the Accept prompt); an empty one is
// left out. name is the device's name in IT-Kajigger, which the viewer (client patch 0105) shows as the session's
// title instead of the module ID; it decides nothing about the connection.
//
//	itkj-remote-viewer://connect/<module id>@<rendezvous host:port>?key=<server key>&password=<password>&token=<token>&name=<device name>
func launchURL(moduleID, rendezvous, serverKey, password, token, name string) string {
	return viewerLink("connect", moduleID, rendezvous, serverKey, password, token, name)
}

// transferURL builds the link that opens the viewer's file transfer window for a session that is already connected
// (remote_transfer.go). Same parameters and escaping as launchURL; the viewer opens it beside the session's remote
// desktop window and never in its place (fixes contract of the pass 3 lab run, finding 2).
//
//	itkj-remote-viewer://file-transfer/<module id>@<rendezvous host:port>?key=<server key>&password=<password>&token=<token>&name=<device name>
func transferURL(moduleID, rendezvous, serverKey, password, token, name string) string {
	return viewerLink("file-transfer", moduleID, rendezvous, serverKey, password, token, name)
}

// remoteLinkNameMax is the most characters of a device name a launch link carries (the viewer shows as many).
const remoteLinkNameMax = 64

// linkDeviceName is a device name as a launch link carries it: without control or direction-changing characters,
// at most remoteLinkNameMax characters.
func linkDeviceName(name string) string {
	var b strings.Builder
	n := 0
	for _, r := range name {
		if unicode.IsControl(r) || r == 0x061c || r == 0x200e || r == 0x200f || (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) {
			continue
		}
		if n == remoteLinkNameMax {
			break
		}
		b.WriteRune(r)
		n++
	}
	return strings.TrimSpace(b.String())
}

func viewerLink(action, moduleID, rendezvous, serverKey, password, token, name string) string {
	// The address is a validated host:port (an IPv6 host in brackets) and goes in as it is.
	u := remoteScheme + "://" + action + "/" + digitsOnly(moduleID) + "@" + rendezvous
	var q []string
	if serverKey != "" {
		q = append(q, "key="+url.QueryEscape(serverKey))
	}
	if password != "" {
		q = append(q, "password="+url.QueryEscape(password))
	}
	if token != "" {
		q = append(q, "token="+url.QueryEscape(token))
	}
	if name = linkDeviceName(name); name != "" {
		q = append(q, "name="+url.QueryEscape(name))
	}
	if len(q) > 0 {
		u += "?" + strings.Join(q, "&")
	}
	return u
}

const remotePasswordAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// newRemotePassword returns a one-session password: 32 letters and digits from crypto/rand (about 190 bits).
func newRemotePassword() (string, error) {
	out := make([]byte, 0, remotePasswordLength)
	buf := make([]byte, 2*remotePasswordLength)
	// Bytes of 248 and above are thrown away so every character is equally likely.
	const limit = 256 - 256%len(remotePasswordAlphabet)
	for len(out) < remotePasswordLength {
		if _, err := rand.Read(buf); err != nil {
			return "", err
		}
		for _, b := range buf {
			if int(b) < limit && len(out) < remotePasswordLength {
				out = append(out, remotePasswordAlphabet[int(b)%len(remotePasswordAlphabet)])
			}
		}
	}
	return string(out), nil
}

// digitsOnly keeps the digits of a module ID. IDs are shown and sometimes sent in groups ("123 456 789").
func digitsOnly(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

var (
	hostnameRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

var (
	errRemoteAddress = errors.New("not a host name or address, optionally followed by :port")
	errRemotePort    = errors.New("the port is not a number between 1 and 65535")
)

// splitRemoteAddress parses "host[:port]". The host is a DNS name, an IPv4 address, or an IPv6 address
// (in brackets when a port follows). port is "" when none was given.
func splitRemoteAddress(addr string) (host, port string, err error) {
	bad := errRemoteAddress
	addr = strings.TrimSpace(addr)
	switch {
	case addr == "" || strings.ContainsAny(addr, "/ \t\r\n@?#") || len(addr) > 300:
		return "", "", bad
	case strings.HasPrefix(addr, "["):
		end := strings.Index(addr, "]")
		if end < 0 {
			return "", "", bad
		}
		host = addr[1:end]
		if rest := addr[end+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", bad
			}
			port = rest[1:]
			if port == "" {
				return "", "", bad
			}
		}
		if ip := net.ParseIP(host); ip == nil || ip.To4() != nil {
			return "", "", bad
		}
	case strings.Count(addr, ":") == 1:
		host, port, _ = strings.Cut(addr, ":")
		if port == "" {
			return "", "", bad
		}
	default:
		host = addr // a name, an IPv4 address, or a bare IPv6 address
	}
	if net.ParseIP(host) == nil && (len(host) > 253 || !hostnameRe.MatchString(host)) {
		return "", "", bad
	}
	if port != "" {
		if n, perr := strconv.Atoi(port); perr != nil || n < 1 || n > 65535 || strings.TrimLeft(port, "0123456789") != "" {
			return "", "", errRemotePort
		}
	}
	return host, port, nil
}

// effectiveRemoteAddress resolves a rendezvous or relay setting to "host:port": an empty setting means the
// host of the server's public URL, and a missing port means the default.
func effectiveRemoteAddress(setting, publicURL, defaultPort string) string {
	host, port := "", ""
	if strings.TrimSpace(setting) != "" {
		host, port, _ = splitRemoteAddress(setting)
	}
	if host == "" {
		if u, err := url.Parse(publicURL); err == nil {
			host = u.Hostname()
		}
	}
	if host == "" {
		return ""
	}
	if port == "" {
		port = defaultPort
	}
	return net.JoinHostPort(host, port)
}

// remoteHost returns the host of an effective address, the form the lockdown allow list uses.
func remoteHost(effective string) string {
	host, _, err := net.SplitHostPort(effective)
	if err != nil {
		return ""
	}
	return host
}

// validRemoteServerKey reports whether s looks like a rendezvous server public key: base64 of 32 bytes.
func validRemoteServerKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == ed25519.PublicKeySize
}

// resolveRemoteMode turns a policy's access setting and the technician's request into the mode the agent
// is told to arm ("unattended" or "prompt"). requested is "" when the technician did not choose.
//
//	policy access         nobody signed in    someone signed in
//	unattended            unattended          unattended (prompt when asked for)
//	prompt                refused             prompt
//	prompt_if_signed_in   unattended          prompt
//
// Asking for unattended where the table says prompt is refused, as is asking for prompt with nobody there
// to accept. refusal is "" when the request is fine, otherwise a sentence for the technician; conflict is
// true when the policy forbids the request and false when it only cannot work right now.
func resolveRemoteMode(access, requested string, signedIn bool) (mode string, conflict bool, refusal string) {
	switch access {
	case "unattended":
		mode = "unattended"
	case "prompt":
		mode = "prompt"
	default: // prompt_if_signed_in
		mode = "unattended"
		if signedIn {
			mode = "prompt"
		}
	}
	if requested == "unattended" && mode == "prompt" {
		if access == "prompt" {
			return "", true, "This device's policy requires the signed-in user to accept remote control."
		}
		return "", true, "Someone is signed in, and this device's policy then requires them to accept remote control."
	}
	if requested == "prompt" {
		mode = "prompt"
	}
	if mode == "prompt" && !signedIn {
		return "", false, "Nobody is signed in to accept the connection."
	}
	return mode, false, ""
}
