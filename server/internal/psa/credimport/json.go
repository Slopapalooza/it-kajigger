package credimport

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode"
)

// ---------------------------------------------------------------- helpers

// jsonError describes a JSON problem without quoting the file.
func jsonError(err error, format string) error {
	var se *json.SyntaxError
	if errors.As(err, &se) {
		return errorf("the file is not valid JSON (near byte %d); check that it is a complete, unchanged export", se.Offset)
	}
	return errorf("the file does not have the structure of a %s export", label(format))
}

type kv struct {
	key string
	val json.RawMessage
}

// orderedObject returns a JSON object's members in the file's order (a map would lose it).
func orderedObject(raw json.RawMessage) []kv {
	dec := json.NewDecoder(bytes.NewReader(raw))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		return nil
	}
	var out []kv
	for dec.More() {
		kt, err := dec.Token()
		if err != nil {
			return out
		}
		key, _ := kt.(string)
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return out
		}
		out = append(out, kv{key, v})
	}
	return out
}

// flatten turns a JSON value into fields: nested object keys are joined into the label, arrays repeat it, and empty
// values, nulls, and false are left out.
func flatten(raw json.RawMessage, lbl string, out *[]field) {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return
	}
	switch raw[0] {
	case '{':
		for _, m := range orderedObject(raw) {
			flatten(m.val, joinLabel(lbl, humanize(m.key)), out)
		}
	case '[':
		var arr []json.RawMessage
		if json.Unmarshal(raw, &arr) == nil {
			for _, a := range arr {
				flatten(a, lbl, out)
			}
		}
	case '"':
		var s string
		if json.Unmarshal(raw, &s) == nil && strings.TrimSpace(s) != "" {
			*out = append(*out, field{lbl, strings.TrimSpace(s)})
		}
	case 'n', 'f':
	case 't':
		*out = append(*out, field{lbl, "Yes"})
	default:
		*out = append(*out, field{lbl, string(raw)})
	}
}

func joinLabel(a, b string) string {
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	r := []rune(b)
	return a + " " + strings.ToLower(string(r[:1])) + string(r[1:])
}

var labels = map[string]string{
	"ssn": "SSN", "url": "URL", "pin": "PIN", "ssid": "SSID", "code": "Security code", "cvv": "Security code",
	"expmonth": "Expiration month", "expyear": "Expiration year", "verificationnumber": "Security code",
	"privatekey": "Private key", "publickey": "Public key", "keyfingerprint": "Key fingerprint",
	"cardholdername": "Cardholder name", "hostname": "Host name", "totp": "One-time code",
}

// humanize turns a key ("cardholderName", "postal_code", "$pinCode") into a label ("Cardholder name").
func humanize(key string) string {
	key = strings.TrimLeft(key, "$_")
	if l, ok := labels[strings.ToLower(strings.ReplaceAll(key, "_", ""))]; ok {
		return l
	}
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	rs := []rune(key)
	for i, r := range rs {
		switch {
		case r == '_' || r == '-' || r == ' ' || r == '.':
			flush()
		case unicode.IsUpper(r) && len(cur) > 0 && (unicode.IsLower(cur[len(cur)-1]) || (i+1 < len(rs) && unicode.IsLower(rs[i+1]))):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	if len(words) == 0 {
		return ""
	}
	r := []rune(strings.Join(words, " "))
	return strings.ToUpper(string(r[:1])) + string(r[1:])
}

// flexBool reads true, 1, or "true".
type flexBool bool

func (b *flexBool) UnmarshalJSON(raw []byte) error {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	*b = flexBool(truthy(s))
	return nil
}

func str(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// detectJSON picks the JSON parser from the top-level keys.
func detectJSON(text string) (*parsed, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal([]byte(text), &top); err != nil {
		var se *json.SyntaxError
		if errors.As(err, &se) {
			return nil, errorf("the file is not valid JSON (near byte %d); check that it is a complete, unchanged export", se.Offset)
		}
		return nil, errorf("the file's format was not recognized. Choose the password manager it came from.")
	}
	has := func(k string) bool { _, ok := top[k]; return ok }
	switch {
	case has("vaults"):
		return parseProtonJSON(text)
	case has("encrypted") && (has("items") || has("data")):
		return parseBitwardenJSON(text)
	case has("records"):
		return parseKeeperJSON(text)
	case has("accounts"):
		return parse1PUXData([]byte(text))
	case has("items"):
		return parseEnpassJSON(text)
	}
	return nil, errorf("the file's format was not recognized. Choose the password manager it came from.")
}

// ---------------------------------------------------------------- Bitwarden

type bwExport struct {
	Encrypted         flexBool `json:"encrypted"`
	PasswordProtected flexBool `json:"passwordProtected"`
	Folders           []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"folders"`
	Collections []struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"collections"`
	Items []struct {
		Type          int      `json:"type"`
		Name          string   `json:"name"`
		Notes         *string  `json:"notes"`
		FolderID      *string  `json:"folderId"`
		CollectionIDs []string `json:"collectionIds"`
		Login         *struct {
			Username             *string           `json:"username"`
			Password             *string           `json:"password"`
			TOTP                 *string           `json:"totp"`
			URIs                 []bwURI           `json:"uris"`
			PasswordRevisionDate *string           `json:"passwordRevisionDate"`
			Fido2Credentials     []json.RawMessage `json:"fido2Credentials"`
		} `json:"login"`
		Card     json.RawMessage `json:"card"`
		Identity json.RawMessage `json:"identity"`
		SSHKey   json.RawMessage `json:"sshKey"`
		Fields   []struct {
			Name  *string `json:"name"`
			Value *string `json:"value"`
		} `json:"fields"`
		CreationDate *string `json:"creationDate"`
		DeletedDate  *string `json:"deletedDate"`
	} `json:"items"`
}

type bwURI struct {
	URI *string `json:"uri"`
}

func parseBitwardenJSON(text string) (*parsed, error) {
	var ex bwExport
	if err := json.Unmarshal([]byte(text), &ex); err != nil {
		return nil, jsonError(err, "bitwarden_json")
	}
	if ex.Encrypted || ex.PasswordProtected {
		return nil, errorf("this Bitwarden export is encrypted. Export the vault again as .json (not the encrypted kind) or .csv")
	}
	folders := map[string]string{}
	for _, f := range ex.Folders {
		folders[f.ID] = f.Name
	}
	for _, c := range ex.Collections {
		folders[c.ID] = c.Name
	}
	p := &parsed{format: "bitwarden_json"}
	for _, bi := range ex.Items {
		it := item{name: bi.Name, notes: str(bi.Notes)}
		switch bi.Type {
		case 1:
			it.kind = KindLogin
		case 2:
			it.kind = KindNote
		case 3:
			it.kind = KindPayment
		case 4:
			it.kind = KindIdentity
		default:
			it.kind = KindOther
		}
		if bi.FolderID != nil {
			it.folder = folders[*bi.FolderID]
		}
		if it.folder == "" && len(bi.CollectionIDs) > 0 {
			it.folder = folders[bi.CollectionIDs[0]]
		}
		if l := bi.Login; l != nil {
			it.username, it.password, it.otp = str(l.Username), str(l.Password), str(l.TOTP)
			for _, u := range l.URIs {
				it.urls = append(it.urls, str(u.URI))
			}
			changed := l.PasswordRevisionDate
			if changed == nil {
				changed = bi.CreationDate
			}
			if changed != nil && it.password != "" {
				if t, err := time.Parse(time.RFC3339, *changed); err == nil {
					it.changed = pastTime(t)
				}
			}
			if len(l.Fido2Credentials) > 0 {
				it.warn("The passkey is not imported; only the password is.")
			}
		}
		flatten(bi.Card, "", &it.fields)
		flatten(bi.Identity, "", &it.fields)
		flatten(bi.SSHKey, "", &it.fields)
		for _, f := range bi.Fields {
			it.add(str(f.Name), str(f.Value))
		}
		if bi.DeletedDate != nil {
			it.reason = "In the trash"
		}
		p.items = append(p.items, it)
	}
	return p, nil
}

// ---------------------------------------------------------------- Keeper

type keeperExport struct {
	Records []struct {
		Title        string          `json:"title"`
		Type         string          `json:"$type"`
		Login        string          `json:"login"`
		Password     string          `json:"password"`
		LoginURL     string          `json:"login_url"`
		Notes        string          `json:"notes"`
		CustomFields json.RawMessage `json:"custom_fields"`
		Folders      []struct {
			Folder       string `json:"folder"`
			SharedFolder string `json:"shared_folder"`
		} `json:"folders"`
	} `json:"records"`
}

func parseKeeperJSON(text string) (*parsed, error) {
	var ex keeperExport
	if err := json.Unmarshal([]byte(text), &ex); err != nil {
		return nil, jsonError(err, "keeper_json")
	}
	p := &parsed{format: "keeper_json"}
	for _, rec := range ex.Records {
		it := item{name: rec.Title, username: rec.Login, password: rec.Password, urls: []string{rec.LoginURL}, notes: rec.Notes}
		switch rec.Type {
		case "", "login":
			it.kind = KindLogin
		case "encryptedNotes":
			it.kind = KindNote
		case "bankCard", "bankAccount", "paymentCard":
			it.kind = KindPayment
		case "address", "contact", "driverLicense", "passport", "healthInsurance", "birthCertificate", "membership", "ssnCard":
			it.kind = KindIdentity
		default:
			it.kind = KindOther
		}
		if len(rec.Folders) > 0 {
			f := rec.Folders[0]
			it.folder = strings.Trim(f.SharedFolder+"/"+f.Folder, "/")
		}
		for _, m := range orderedObject(rec.CustomFields) {
			key := strings.TrimPrefix(m.key, "$")
			if i := strings.Index(key, "::"); i >= 0 {
				key = key[:i]
			}
			typ, lbl, _ := strings.Cut(key, ":")
			if lbl == "" {
				lbl = humanize(typ)
			}
			if (typ == "oneTimeCode" || m.key == "TFC:Keeper") && it.otp == "" {
				var s string
				var list []string
				if json.Unmarshal(m.val, &s) == nil {
					it.otp = s
				} else if json.Unmarshal(m.val, &list) == nil && len(list) > 0 {
					it.otp = list[0]
				}
				continue
			}
			if typ == "host" && rec.LoginURL == "" {
				var h struct {
					HostName string `json:"hostName"`
					Port     string `json:"port"`
				}
				if json.Unmarshal(m.val, &h) == nil && h.HostName != "" {
					host := h.HostName
					if h.Port != "" {
						host += ":" + h.Port
					}
					it.urls = append(it.urls, host)
					continue
				}
			}
			flatten(m.val, lbl, &it.fields)
		}
		p.items = append(p.items, it)
	}
	return p, nil
}

// ---------------------------------------------------------------- Proton Pass

type protonField struct {
	FieldName string                     `json:"fieldName"`
	Type      string                     `json:"type"`
	Data      map[string]json.RawMessage `json:"data"`
}

type protonItem struct {
	State      int     `json:"state"`
	AliasEmail *string `json:"aliasEmail"`
	Data       struct {
		Type     string `json:"type"`
		Metadata struct {
			Name string `json:"name"`
			Note string `json:"note"`
		} `json:"metadata"`
		ExtraFields []protonField   `json:"extraFields"`
		Content     json.RawMessage `json:"content"`
	} `json:"data"`
}

func parseProtonJSON(text string) (*parsed, error) {
	var top struct {
		Encrypted flexBool        `json:"encrypted"`
		Vaults    json.RawMessage `json:"vaults"`
	}
	if err := json.Unmarshal([]byte(text), &top); err != nil {
		return nil, jsonError(err, "protonpass_json")
	}
	if top.Encrypted {
		return nil, errorf("this Proton Pass export is encrypted with a passphrase. Export it again without encryption")
	}
	p := &parsed{format: "protonpass_json"}
	for _, v := range orderedObject(top.Vaults) {
		var vault struct {
			Name  string       `json:"name"`
			Items []protonItem `json:"items"`
		}
		if err := json.Unmarshal(v.val, &vault); err != nil {
			return nil, jsonError(err, "protonpass_json")
		}
		for _, pi := range vault.Items {
			it := item{name: pi.Data.Metadata.Name, notes: pi.Data.Metadata.Note, folder: vault.Name}
			switch pi.Data.Type {
			case "login":
				it.kind = KindLogin
			case "note":
				it.kind = KindNote
			case "creditCard":
				it.kind = KindPayment
			case "identity":
				it.kind = KindIdentity
			case "alias":
				it.kind, it.reason, it.username = KindOther, "Email alias", str(pi.AliasEmail)
			default:
				it.kind = KindOther
			}
			readProtonContent(&it, pi.Data.Content)
			for _, f := range pi.Data.ExtraFields {
				addProtonField(&it, f)
			}
			if pi.State == 2 {
				it.reason = "In the trash"
			}
			p.items = append(p.items, it)
		}
	}
	return p, nil
}

func readProtonContent(it *item, raw json.RawMessage) {
	var user, email string
	for _, m := range orderedObject(raw) {
		var s string
		_ = json.Unmarshal(m.val, &s)
		switch m.key {
		case "itemUsername", "username":
			if user == "" {
				user = s
			}
		case "itemEmail":
			email = s
		case "password":
			if it.password == "" {
				it.password = s
			} else {
				it.add("Password", s)
			}
		case "urls":
			var urls []string
			_ = json.Unmarshal(m.val, &urls)
			it.urls = append(it.urls, urls...)
		case "totpUri":
			if it.otp == "" {
				it.otp = s
			}
		case "passkeys":
			var list []json.RawMessage
			if json.Unmarshal(m.val, &list) == nil && len(list) > 0 {
				it.warn("The passkey is not imported; only the password is.")
			}
		case "sections", "extraSections":
			var sections []struct {
				SectionFields []protonField `json:"sectionFields"`
			}
			_ = json.Unmarshal(m.val, &sections)
			for _, sec := range sections {
				for _, f := range sec.SectionFields {
					addProtonField(it, f)
				}
			}
		case "cardType", "security":
		default:
			flatten(m.val, humanize(m.key), &it.fields)
		}
	}
	// The username is the item's username, or its email when it has none; an email beside a username is a field.
	switch {
	case it.username != "":
	case user != "":
		it.username = user
		if email != "" && !strings.EqualFold(email, user) {
			it.add("Email", email)
		}
	default:
		it.username = email
	}
}

func addProtonField(it *item, f protonField) {
	var s string
	switch f.Type {
	case "totp":
		_ = json.Unmarshal(f.Data["totpUri"], &s)
		if it.otp == "" {
			it.otp = s
			return
		}
	case "timestamp":
		var n json.Number
		if json.Unmarshal(f.Data["timestamp"], &n) == nil {
			if sec, err := n.Int64(); err == nil && sec > 0 {
				s = time.Unix(sec, 0).UTC().Format("2006-01-02")
			}
		} else {
			_ = json.Unmarshal(f.Data["timestamp"], &s)
		}
	default:
		_ = json.Unmarshal(f.Data["content"], &s)
	}
	it.add(f.FieldName, s)
}

// ---------------------------------------------------------------- Enpass

type enpassExport struct {
	Folders []struct {
		UUID  string `json:"uuid"`
		Title string `json:"title"`
	} `json:"folders"`
	Items []struct {
		Title    string   `json:"title"`
		Category string   `json:"category"`
		Note     string   `json:"note"`
		Folders  []string `json:"folders"`
		Archived flexBool `json:"archived"`
		Trashed  flexBool `json:"trashed"`
		Fields   []struct {
			Label   string   `json:"label"`
			Type    string   `json:"type"`
			Value   string   `json:"value"`
			Deleted flexBool `json:"deleted"`
		} `json:"fields"`
	} `json:"items"`
}

func parseEnpassJSON(text string) (*parsed, error) {
	var ex enpassExport
	if err := json.Unmarshal([]byte(text), &ex); err != nil {
		return nil, jsonError(err, "enpass_json")
	}
	folders := map[string]string{}
	for _, f := range ex.Folders {
		folders[f.UUID] = f.Title
	}
	p := &parsed{format: "enpass_json"}
	for _, ei := range ex.Items {
		it := item{name: ei.Title, notes: ei.Note}
		switch strings.ToLower(ei.Category) {
		case "login", "password", "computer":
			it.kind = KindLogin
		case "note", "securenote":
			it.kind = KindNote
		case "creditcard", "finance":
			it.kind = KindPayment
		case "identity", "travel":
			it.kind = KindIdentity
		default:
			it.kind = KindOther
		}
		if len(ei.Folders) > 0 {
			it.folder = folders[ei.Folders[0]]
		}
		for _, f := range ei.Fields {
			if bool(f.Deleted) || f.Type == "section" || strings.TrimSpace(f.Value) == "" {
				continue
			}
			switch f.Type {
			case "username":
				if it.username == "" {
					it.username = f.Value
					continue
				}
			case "email":
				if it.username == "" {
					it.username = f.Value
					continue
				}
			case "password":
				if it.password == "" {
					it.password = f.Value
					continue
				}
			case "url":
				it.urls = append(it.urls, f.Value)
				continue
			case "totp":
				if it.otp == "" {
					it.otp = f.Value
					continue
				}
			}
			it.add(f.Label, f.Value)
		}
		switch {
		case bool(ei.Trashed):
			it.reason = "In the trash"
		case bool(ei.Archived):
			it.reason = "Archived"
		}
		p.items = append(p.items, it)
	}
	return p, nil
}
