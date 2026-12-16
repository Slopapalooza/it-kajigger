package credimport

import (
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"strings"
)

// KeePass 2.x XML (KeePass "KeePass XML (2.x)" export, KeePassXC's XML export) and KeePass 1.x XML.

type kpString struct {
	Key   string `xml:"Key"`
	Value struct {
		Text      string `xml:",chardata"`
		Protected string `xml:"Protected,attr"`
	} `xml:"Value"`
}

type kpEntry struct {
	Strings  []kpString `xml:"String"`
	Binaries []struct {
		Key string `xml:"Key"`
	} `xml:"Binary"`
}

type kpGroup struct {
	UUID    string    `xml:"UUID"`
	Name    string    `xml:"Name"`
	Entries []kpEntry `xml:"Entry"`
	Groups  []kpGroup `xml:"Group"`
}

type kpFile struct {
	Meta struct {
		RecycleBinUUID string `xml:"RecycleBinUUID"`
	} `xml:"Meta"`
	Root struct {
		Groups []kpGroup `xml:"Group"`
	} `xml:"Root"`
}

type kp1List struct {
	Entries []struct {
		Group struct {
			Name string `xml:",chardata"`
			Tree string `xml:"tree,attr"`
		} `xml:"group"`
		Title    string `xml:"title"`
		Username string `xml:"username"`
		URL      string `xml:"url"`
		Password string `xml:"password"`
		Notes    string `xml:"notes"`
	} `xml:"pwentry"`
}

func newXMLDecoder(text string) *xml.Decoder {
	d := xml.NewDecoder(strings.NewReader(text))
	// The text is UTF-8 already (decodeText), whatever the declaration says.
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	return d
}

func xmlError(err error) error {
	var se *xml.SyntaxError
	if errors.As(err, &se) {
		return errorf("the file is not valid XML (near line %d); check that it is a complete, unchanged export", se.Line)
	}
	return errorf("the file does not have the structure of a KeePass XML export")
}

func detectXML(text string) (*parsed, error) {
	d := newXMLDecoder(text)
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, errorf("the file's format was not recognized. Choose the password manager it came from.")
		}
		if se, ok := tok.(xml.StartElement); ok {
			if se.Name.Local == "KeePassFile" || se.Name.Local == "pwlist" {
				return parseKeePassXML(text)
			}
			return nil, errorf("the file's format was not recognized. Choose the password manager it came from.")
		}
	}
}

func parseKeePassXML(text string) (*parsed, error) {
	d := newXMLDecoder(text)
	var root xml.StartElement
	for {
		tok, err := d.Token()
		if err != nil {
			return nil, errorf("the file is not a KeePass XML export")
		}
		if se, ok := tok.(xml.StartElement); ok {
			root = se
			break
		}
	}
	p := &parsed{format: "keepass_xml"}
	switch root.Name.Local {
	case "KeePassFile":
		var f kpFile
		if err := d.DecodeElement(&f, &root); err != nil {
			return nil, xmlError(err)
		}
		for _, g := range f.Root.Groups {
			// The top group is the database itself; its name is not a folder.
			walkKeePass(p, g, "", f.Meta.RecycleBinUUID, false)
		}
	case "pwlist":
		var l kp1List
		if err := d.DecodeElement(&l, &root); err != nil {
			return nil, xmlError(err)
		}
		for _, e := range l.Entries {
			it := item{kind: KindLogin, name: e.Title, username: e.Username, password: e.Password, urls: []string{e.URL}, notes: e.Notes}
			it.folder = strings.Trim(strings.ReplaceAll(e.Group.Tree, `\`, "/")+"/"+e.Group.Name, "/")
			if e.Group.Name == "Backup" && e.Group.Tree == "" {
				it.reason = "In the Backup group"
			}
			p.items = append(p.items, it)
		}
	default:
		return nil, errorf("the file is not a KeePass XML export")
	}
	return p, nil
}

func walkKeePass(p *parsed, g kpGroup, folder, recycleBin string, inBin bool) {
	inBin = inBin || (recycleBin != "" && g.UUID == recycleBin)
	for _, e := range g.Entries {
		it := readKeePassEntry(e)
		it.folder = folder
		if inBin {
			it.reason = "In the recycle bin"
		}
		p.items = append(p.items, it)
	}
	for _, sub := range g.Groups {
		path := sub.Name
		if folder != "" {
			path = folder + "/" + sub.Name
		}
		walkKeePass(p, sub, path, recycleBin, inBin)
	}
}

func readKeePassEntry(e kpEntry) item {
	it := item{kind: KindLogin}
	otp := map[string]string{}
	for _, s := range e.Strings {
		v := s.Value.Text
		if strings.EqualFold(s.Value.Protected, "true") {
			// Inside a .kdbx protected values are encrypted; a plain XML export has them in clear text.
			it.warn("A protected value could not be read; export the database as plain XML.")
			continue
		}
		switch k := s.Key; {
		case k == "Title":
			it.name = v
		case k == "UserName":
			it.username = v
		case k == "Password":
			it.password = v
		case k == "URL":
			it.urls = append([]string{v}, it.urls...)
		case k == "Notes":
			it.notes = v
		case strings.HasPrefix(k, "KP2A_URL"):
			it.urls = append(it.urls, v)
		case strings.HasPrefix(k, "KPEX_PASSKEY"):
			if strings.TrimSpace(v) != "" {
				it.warn("The passkey is not imported; only the password is.")
			}
		case k == "otp" || k == "TOTP Seed" || k == "TOTP Settings" || strings.HasPrefix(k, "TimeOtp-"):
			otp[k] = strings.TrimSpace(v)
		default:
			it.add(k, v)
		}
	}
	it.otp = keepassOTP(otp)
	if len(e.Binaries) > 0 {
		it.warn("Attached files are not imported.")
	}
	return it
}

// keepassOTP returns a TOTP secret or otpauth:// URI from the ways KeePass and KeePassXC store one: KeePassXC's
// "otp" URI, the older "TOTP Seed" with "TOTP Settings" ("30;6", "30;S" for Steam), and KeePass's TimeOtp-* fields.
func keepassOTP(f map[string]string) string {
	if v := f["otp"]; v != "" {
		return v
	}
	secret, digits, period, algo := "", "", "", ""
	if v := f["TOTP Seed"]; v != "" {
		secret = v
		if st := f["TOTP Settings"]; st != "" {
			per, dig, _ := strings.Cut(st, ";")
			period, digits = per, dig
		}
	} else {
		switch {
		case f["TimeOtp-Secret-Base32"] != "":
			secret = f["TimeOtp-Secret-Base32"]
		case f["TimeOtp-Secret-Hex"] != "":
			secret = otpFromHex(f["TimeOtp-Secret-Hex"])
		case f["TimeOtp-Secret-Base64"] != "":
			secret = otpFromBase64(f["TimeOtp-Secret-Base64"])
		case f["TimeOtp-Secret"] != "":
			secret = otpFromBytes([]byte(f["TimeOtp-Secret"]))
		}
		digits, period = f["TimeOtp-Length"], f["TimeOtp-Period"]
		algo = strings.TrimPrefix(strings.ReplaceAll(strings.ToUpper(f["TimeOtp-Algorithm"]), "-", ""), "HMAC")
	}
	if secret == "" {
		return ""
	}
	if (digits == "" || digits == "6") && (period == "" || period == "30") && (algo == "" || algo == "SHA1") {
		return secret
	}
	q := url.Values{"secret": {secret}}
	if digits == "S" {
		q.Set("encoder", "steam")
	} else if digits != "" {
		q.Set("digits", digits)
	}
	if period != "" {
		q.Set("period", period)
	}
	if algo != "" {
		q.Set("algorithm", algo)
	}
	return "otpauth://totp/KeePass?" + q.Encode()
}
