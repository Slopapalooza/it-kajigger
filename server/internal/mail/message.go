package mail

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
)

// Message is one outgoing email. Text is the plain-text body. HTML is optional (only branded email has it).
type Message struct {
	From     string // address; empty = the SMTP configuration's From
	FromName string // display name; empty = the configuration's
	To, Cc   []string
	ReplyTo  string
	Subject  string
	Text     string
	// HTML, when set, is sent as an alternative to Text, with Inline images it refers to by cid: (see Brand).
	HTML   string
	Inline []Inline
	// Threading. MessageID is without angle brackets; empty = generated.
	MessageID  string
	InReplyTo  string
	References []string
	// Auto marks the message as automatically generated (RFC 3834), so well-behaved mail servers do not answer it
	// with an out-of-office reply.
	Auto bool
	// Attachments are files sent with the message (multipart/mixed), such as an invoice PDF.
	Attachments []Attachment
}

// NewMessageID returns a unique Message-ID (without angle brackets) in the domain of from.
func NewMessageID(prefix, from string) string {
	b := make([]byte, 9)
	_, _ = rand.Read(b)
	domain := "it-kajigger.local"
	if _, d, ok := strings.Cut(from, "@"); ok && d != "" {
		domain = strings.Trim(d, "<> ")
	}
	if prefix != "" {
		prefix += "."
	}
	return fmt.Sprintf("%s%d.%s@%s", prefix, time.Now().Unix(), hex.EncodeToString(b), domain)
}

func validAddr(a string) bool {
	a = strings.TrimSpace(a)
	return strings.Contains(a, "@") && !strings.ContainsAny(a, "\r\n ,;<>\"")
}

// Recipients returns the valid, de-duplicated To and Cc addresses (lowercase compare).
func (m Message) Recipients() []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{m.To, m.Cc} {
		for _, a := range list {
			a = strings.TrimSpace(a)
			if validAddr(a) && !seen[strings.ToLower(a)] {
				seen[strings.ToLower(a)] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func encodeHeader(s string) string {
	s = oneLine(s)
	for _, r := range s {
		if r > 126 {
			return mime.QEncoding.Encode("utf-8", s)
		}
	}
	return s
}

func addrHeader(name, addr string) string {
	if name = strings.TrimSpace(oneLine(name)); name != "" {
		return (&mail.Address{Name: name, Address: addr}).String()
	}
	return addr
}

func joinValid(list []string) string {
	var out []string
	for _, a := range list {
		if validAddr(a) {
			out = append(out, strings.TrimSpace(a))
		}
	}
	return strings.Join(out, ", ")
}

// Build renders the message as RFC 5322 bytes with CRLF line endings. cfgFrom and cfgName fill in an empty From.
func (m *Message) Build(cfgFrom, cfgName string) ([]byte, error) {
	from := strings.TrimSpace(m.From)
	if from == "" {
		from = cfgFrom
	}
	if !validAddr(from) {
		return nil, errors.New("no valid from address")
	}
	name := m.FromName
	if name == "" {
		name = cfgName
	}
	if len(m.Recipients()) == 0 {
		return nil, errors.New("no valid recipient address")
	}
	if m.MessageID == "" {
		m.MessageID = NewMessageID("", from)
	}
	var b bytes.Buffer
	h := func(k, v string) {
		// No header value may break the line: Message-ID, In-Reply-To, and References come from stored mail.
		if v = oneLine(v); v != "" {
			b.WriteString(k + ": " + v + "\r\n")
		}
	}
	h("From", addrHeader(name, from))
	h("To", joinValid(m.To))
	h("Cc", joinValid(m.Cc))
	if validAddr(m.ReplyTo) {
		h("Reply-To", m.ReplyTo)
	}
	h("Subject", encodeHeader(m.Subject))
	h("Date", time.Now().Format(time.RFC1123Z))
	h("Message-ID", "<"+m.MessageID+">")
	if m.InReplyTo != "" {
		h("In-Reply-To", "<"+strings.Trim(m.InReplyTo, "<>")+">")
	}
	if len(m.References) > 0 {
		refs := make([]string, 0, len(m.References))
		for _, r := range m.References {
			if r = strings.Trim(strings.TrimSpace(r), "<>"); r != "" {
				refs = append(refs, "<"+r+">")
			}
		}
		h("References", strings.Join(refs, " "))
	}
	if m.Auto {
		h("Auto-Submitted", "auto-generated")
		h("X-Auto-Response-Suppress", "All")
	}
	h("MIME-Version", "1.0")
	bodyHeader, body, err := m.bodyPart()
	if err != nil {
		return nil, err
	}
	if len(m.Attachments) == 0 {
		for _, k := range []string{"Content-Type", "Content-Transfer-Encoding"} {
			h(k, bodyHeader.Get(k))
		}
		b.WriteString("\r\n")
		b.Write(body)
		return b.Bytes(), nil
	}
	mixed := multipart.NewWriter(&b)
	b.WriteString("Content-Type: multipart/mixed; boundary=\"" + mixed.Boundary() + "\"\r\n\r\n")
	bw, err := mixed.CreatePart(bodyHeader)
	if err != nil {
		return nil, err
	}
	if _, err := bw.Write(body); err != nil {
		return nil, err
	}
	for _, at := range m.Attachments {
		ct := strings.TrimSpace(oneLine(at.ContentType))
		if _, _, err := mime.ParseMediaType(ct); ct == "" || err != nil {
			ct = "application/octet-stream"
		}
		name := strings.TrimSpace(oneLine(at.Name))
		if name == "" {
			name = "attachment"
		}
		aw, err := mixed.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {ct},
			"Content-Transfer-Encoding": {"base64"},
			"Content-Disposition":       {mime.FormatMediaType("attachment", map[string]string{"filename": name})},
		})
		if err != nil {
			return nil, err
		}
		if err := writeBase64(aw, at.Data); err != nil {
			return nil, err
		}
	}
	if err := mixed.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// bodyPart renders the message body: its content headers, and the content (plain text, or text + HTML).
func (m *Message) bodyPart() (textproto.MIMEHeader, []byte, error) {
	var b bytes.Buffer
	if m.HTML == "" {
		if err := writeQP(&b, m.Text); err != nil {
			return nil, nil, err
		}
		return textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}, b.Bytes(), nil
	}
	boundary, err := m.writeAlternative(&b)
	if err != nil {
		return nil, nil, err
	}
	return textproto.MIMEHeader{"Content-Type": {`multipart/alternative; boundary="` + boundary + `"`}}, b.Bytes(), nil
}

// writeBase64 writes data base64-encoded in lines of 76 characters.
func writeBase64(w io.Writer, data []byte) error {
	enc := base64.StdEncoding.EncodeToString(data)
	for len(enc) > 76 {
		if _, err := io.WriteString(w, enc[:76]+"\r\n"); err != nil {
			return err
		}
		enc = enc[76:]
	}
	_, err := io.WriteString(w, enc+"\r\n")
	return err
}

func crlf(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\n", "\r\n")
}

func writeQP(w io.Writer, text string) error {
	qp := quotedprintable.NewWriter(w)
	if _, err := qp.Write([]byte(crlf(text) + "\r\n")); err != nil {
		return err
	}
	return qp.Close()
}

// writeAlternative writes the body of a text + HTML message and returns its boundary: multipart/alternative
// (text/plain, then the HTML, wrapped in multipart/related with its inline images).
func (m *Message) writeAlternative(b *bytes.Buffer) (string, error) {
	alt := multipart.NewWriter(b)
	tw, err := alt.CreatePart(textproto.MIMEHeader{"Content-Type": {"text/plain; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}})
	if err != nil {
		return "", err
	}
	if err := writeQP(tw, m.Text); err != nil {
		return "", err
	}
	htmlHeader := textproto.MIMEHeader{"Content-Type": {"text/html; charset=utf-8"}, "Content-Transfer-Encoding": {"quoted-printable"}}
	if len(m.Inline) == 0 {
		hw, err := alt.CreatePart(htmlHeader)
		if err != nil {
			return "", err
		}
		if err := writeQP(hw, m.HTML); err != nil {
			return "", err
		}
		return alt.Boundary(), alt.Close()
	}
	var rel bytes.Buffer
	rw := multipart.NewWriter(&rel)
	hw, err := rw.CreatePart(htmlHeader)
	if err != nil {
		return "", err
	}
	if err := writeQP(hw, m.HTML); err != nil {
		return "", err
	}
	for _, in := range m.Inline {
		iw, err := rw.CreatePart(textproto.MIMEHeader{
			"Content-Type":              {in.ContentType},
			"Content-Transfer-Encoding": {"base64"},
			"Content-ID":                {"<" + in.CID + ">"},
			"Content-Disposition":       {mime.FormatMediaType("inline", map[string]string{"filename": in.Name})},
		})
		if err != nil {
			return "", err
		}
		if err := writeBase64(iw, in.Data); err != nil {
			return "", err
		}
	}
	if err := rw.Close(); err != nil {
		return "", err
	}
	pw, err := alt.CreatePart(textproto.MIMEHeader{"Content-Type": {`multipart/related; boundary="` + rw.Boundary() + `"; type="text/html"`}})
	if err != nil {
		return "", err
	}
	if _, err := pw.Write(rel.Bytes()); err != nil {
		return "", err
	}
	return alt.Boundary(), alt.Close()
}
