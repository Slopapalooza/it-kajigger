package credimport

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
	"time"

	"github.com/pquerna/otp/totp"
)

// NormalizeOTP accepts a base32 TOTP secret (spaces and dashes allowed) or an otpauth:// URI and returns the base32
// secret. "" stays "" (no secret). false: s is neither.
func NormalizeOTP(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", true
	}
	if strings.HasPrefix(strings.ToLower(s), "otpauth://") {
		u, err := url.Parse(s)
		if err != nil {
			return "", false
		}
		s = u.Query().Get("secret")
	}
	s = strings.TrimRight(strings.ToUpper(strings.NewReplacer(" ", "", "-", "").Replace(s)), "=")
	if s == "" {
		return "", false
	}
	_, err := totp.GenerateCode(s, time.Now())
	return s, err == nil
}

// usableOTP returns the secret of a one-time code IT-Kajigger can generate (6 digits, 30 seconds, SHA-1, time based),
// or why it cannot. The reason never quotes the value.
func usableOTP(raw string) (secret, problem string) {
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil {
			return "", "The one-time code is not a valid otpauth:// URI, so it was kept in the notes."
		}
		if strings.EqualFold(u.Host, "hotp") {
			return "", "The one-time code counts sign-ins (HOTP) instead of time, which IT-Kajigger does not generate, so it was kept in the notes."
		}
		q := u.Query()
		var odd []string
		if d := q.Get("digits"); d != "" && d != "6" {
			odd = append(odd, d+" digits")
		}
		if p := q.Get("period"); p != "" && p != "30" {
			odd = append(odd, "a "+p+"-second period")
		}
		if a := q.Get("algorithm"); a != "" && !strings.EqualFold(a, "SHA1") {
			odd = append(odd, strings.ToUpper(a))
		}
		if strings.EqualFold(q.Get("encoder"), "steam") {
			odd = append(odd, "Steam codes")
		}
		if len(odd) > 0 {
			return "", "The one-time code uses " + strings.Join(odd, " and ") + ", which IT-Kajigger does not generate, so it was kept in the notes."
		}
	} else if strings.HasPrefix(lower, "steam://") {
		return "", "The one-time code is a Steam code, which IT-Kajigger does not generate, so it was kept in the notes."
	}
	s, ok := NormalizeOTP(raw)
	if !ok {
		return "", "The one-time code secret is not one IT-Kajigger can read, so it was kept in the notes."
	}
	return s, ""
}

// otpFromBytes turns a raw TOTP key (KeePass stores it as text, hex, or base64) into base32.
func otpFromBytes(b []byte) string {
	if len(b) == 0 {
		return ""
	}
	return strings.TrimRight(base32.StdEncoding.EncodeToString(b), "=")
}

func otpFromHex(s string) string {
	b, err := hex.DecodeString(strings.NewReplacer(" ", "", "-", "").Replace(s))
	if err != nil {
		return ""
	}
	return otpFromBytes(b)
}

func otpFromBase64(s string) string {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return otpFromBytes(b)
}
