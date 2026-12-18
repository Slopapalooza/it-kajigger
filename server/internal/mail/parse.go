package mail

import (
	"bytes"
	"errors"
	"html"
	"io"
	"mime"
	"regexp"
	"strings"
	"time"

	_ "github.com/emersion/go-message/charset" // decode the usual non-UTF-8 charsets
	gomail "github.com/emersion/go-message/mail"
)

// Inbound is a received message, reduced to what the service desk needs.
type Inbound struct {
	MessageID  string
	InReplyTo  []string
	References []string
	From       string // lowercase address
	FromName   string
	// FromLoose is set when From was recovered from a malformed header; such an address identifies nobody.
	FromLoose bool
	To, Cc    []string
	// DeliveredTo holds the envelope recipients mail servers record (Delivered-To, X-Original-To, Envelope-To),
	// which name a Bcc'd or forwarded address that To and Cc do not show.
	DeliveredTo []string
	Subject     string
	Date        time.Time
	Text        string
	Attachments []Attachment
	// Auto is true for out-of-office replies, bounces, and bulk or list mail: never a new ticket or reply.
	Auto bool
	// SenderAuth is what the receiving mailbox concluded about the From address, from its Authentication-Results
	// header: "pass", "fail", or "" when it recorded no verdict. See senderAuth.
	SenderAuth string
}

// Recipients is every address the message was sent to: To, Cc, and the envelope recipients, without repeats.
func (in *Inbound) Recipients() []string {
	seen := map[string]bool{}
	var out []string
	for _, list := range [][]string{in.To, in.Cc, in.DeliveredTo} {
		for _, a := range list {
			if a != "" && !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

// Attachment is a file in an inbound message, or one attached to an outgoing message (an empty ContentType sends as
// application/octet-stream).
type Attachment struct {
	Name        string
	ContentType string
	Data        []byte
}

const maxAttachment = 25 << 20

// Parse reads an RFC 5322 message.
func Parse(raw []byte) (*Inbound, error) {
	mr, err := gomail.CreateReader(bytes.NewReader(raw))
	if err != nil && mr == nil {
		return nil, err
	}
	h := mr.Header
	in := &Inbound{}
	in.MessageID, _ = h.MessageID()
	in.InReplyTo, _ = h.MsgIDList("In-Reply-To")
	in.References, _ = h.MsgIDList("References")
	if from, err := h.AddressList("From"); err == nil && len(from) > 0 {
		in.From, in.FromName = strings.ToLower(from[0].Address), from[0].Name
	}
	if in.From == "" {
		// A malformed From: take anything that looks like an address.
		if m := addrRE.FindString(h.Get("From")); m != "" {
			in.From, in.FromLoose = strings.ToLower(m), true
		}
	}
	for _, f := range []struct {
		key string
		dst *[]string
	}{{"To", &in.To}, {"Cc", &in.Cc}} {
		if list, err := h.AddressList(f.key); err == nil {
			for _, a := range list {
				*f.dst = append(*f.dst, strings.ToLower(a.Address))
			}
		}
	}
	for _, k := range []string{"Delivered-To", "X-Original-To", "Envelope-To", "X-Envelope-To"} {
		for _, v := range h.Values(k) {
			if m := addrRE.FindString(v); m != "" {
				in.DeliveredTo = append(in.DeliveredTo, strings.ToLower(m))
			}
		}
	}
	in.Subject, _ = h.Subject()
	in.Date, _ = h.Date()
	in.Auto = isAuto(h, in.From)
	in.SenderAuth = senderAuth(h.Values("Authentication-Results"), in.From)

	var plain, htmlText string
	for {
		p, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if plain == "" && htmlText == "" {
				return in, nil // keep the headers; a body we cannot read is empty
			}
			break
		}
		switch ph := p.Header.(type) {
		case *gomail.InlineHeader:
			ct, params, _ := ph.ContentType()
			name := params["name"]
			if disp, dp, err := ph.ContentDisposition(); err == nil && disp == "inline" && dp["filename"] != "" {
				name = dp["filename"]
			}
			switch {
			case ct == "text/plain" && plain == "" && name == "":
				b, _ := io.ReadAll(io.LimitReader(p.Body, 4<<20))
				plain = string(b)
			case ct == "text/html" && htmlText == "" && name == "":
				b, _ := io.ReadAll(io.LimitReader(p.Body, 8<<20))
				htmlText = string(b)
			case ct == "message/delivery-status":
				in.Auto = true
			case name != "":
				if b, err := io.ReadAll(io.LimitReader(p.Body, maxAttachment+1)); err == nil && len(b) <= maxAttachment {
					in.Attachments = append(in.Attachments, Attachment{Name: decodeName(name), ContentType: ct, Data: b})
				}
			}
		case *gomail.AttachmentHeader:
			name, _ := ph.Filename()
			ct, _, _ := ph.ContentType()
			if name == "" {
				name = "attachment"
			}
			if b, err := io.ReadAll(io.LimitReader(p.Body, maxAttachment+1)); err == nil && len(b) <= maxAttachment {
				in.Attachments = append(in.Attachments, Attachment{Name: decodeName(name), ContentType: ct, Data: b})
			}
		}
	}
	in.Text = strings.TrimSpace(normalizeNewlines(plain))
	if in.Text == "" && htmlText != "" {
		in.Text = HTMLToText(htmlText)
	}
	in.sanitize()
	return in, nil
}

// maxAttachments caps how many attachments of one message are kept.
const maxAttachments = 50

// sanitize makes every text field storable: PostgreSQL refuses NUL bytes and invalid UTF-8, and one such message
// would otherwise fail on every poll.
func (in *Inbound) sanitize() {
	for _, p := range []*string{&in.MessageID, &in.From, &in.FromName, &in.Subject, &in.Text} {
		*p = cleanText(*p)
	}
	for _, list := range []*[]string{&in.InReplyTo, &in.References, &in.To, &in.Cc, &in.DeliveredTo} {
		for i := range *list {
			(*list)[i] = cleanText((*list)[i])
		}
	}
	if len(in.Attachments) > maxAttachments {
		in.Attachments = in.Attachments[:maxAttachments]
	}
	for i := range in.Attachments {
		in.Attachments[i].Name = cleanText(in.Attachments[i].Name)
		in.Attachments[i].ContentType = cleanText(in.Attachments[i].ContentType)
	}
}

func cleanText(s string) string {
	return strings.ToValidUTF8(strings.ReplaceAll(s, "\x00", ""), "\uFFFD")
}

var addrRE = regexp.MustCompile(`[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}`)

func decodeName(s string) string {
	if d, err := new(mime.WordDecoder).DecodeHeader(s); err == nil {
		s = d
	}
	s = strings.Map(func(r rune) rune {
		if r < 32 || strings.ContainsRune(`/\:*?"<>|`, r) {
			return '_'
		}
		return r
	}, s)
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}

func isAuto(h gomail.Header, from string) bool {
	if v := strings.ToLower(strings.TrimSpace(h.Get("Auto-Submitted"))); v != "" && v != "no" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(h.Get("Precedence"))) {
	case "bulk", "junk", "list", "auto_reply":
		return true
	}
	for _, k := range []string{"X-Autoreply", "X-Autorespond", "X-Auto-Response", "List-Id", "List-Unsubscribe", "X-Failed-Recipients"} {
		if h.Get(k) != "" {
			return true
		}
	}
	local, _, _ := strings.Cut(from, "@")
	switch local {
	case "mailer-daemon", "postmaster", "noreply", "no-reply", "donotreply", "do-not-reply":
		return true
	}
	ct, _, _ := h.ContentType()
	return ct == "multipart/report"
}

func normalizeNewlines(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

var (
	htmlDrop   = regexp.MustCompile(`(?is)<(style|script|head)[^>]*>.*?</(style|script|head)>`)
	htmlBreak  = regexp.MustCompile(`(?i)<br\s*/?>|</p>|</div>|</tr>|</h[1-6]>|</li>`)
	htmlItem   = regexp.MustCompile(`(?i)<li[^>]*>`)
	htmlTag    = regexp.MustCompile(`(?s)<[^>]*>`)
	blankLines = regexp.MustCompile(`\n[ \t]*\n([ \t]*\n)+`)
	spaces     = regexp.MustCompile(`[ \t\x{00a0}]+`)
	// tagStart is a "<" that HTML, and so Markdown, would read as the start of a tag, comment, or declaration.
	tagStart = regexp.MustCompile(`<([A-Za-z/!?])`)
)

// HTMLToText turns an HTML email body into readable plain text.
//
// Ticket text is shown as Markdown, which passes HTML through. A "<" that the email showed as text (written
// "&lt;div ...&gt;" in its HTML) therefore stays "&lt;" when a tag could start there: Markdown shows it as "<", and
// the sender's text cannot turn into live markup in the ticket. Other entities, and a "<" before a space or digit
// ("a < b"), are decoded as usual.
func HTMLToText(s string) string {
	s = htmlDrop.ReplaceAllString(s, "")
	s = htmlBreak.ReplaceAllString(s, "\n")
	s = htmlItem.ReplaceAllString(s, "\n- ")
	s = htmlTag.ReplaceAllString(s, "")
	s = html.UnescapeString(s)
	s = tagStart.ReplaceAllString(s, "&lt;$1")
	s = normalizeNewlines(s)
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(spaces.ReplaceAllString(l, " "))
	}
	s = strings.Join(lines, "\n")
	s = blankLines.ReplaceAllString(s, "\n\n")
	return strings.TrimSpace(s)
}

// ReplyMarker is the line put at the top of ticket emails; text below it in a reply is the quoted original.
const ReplyMarker = "##- Reply above this line -##"

var (
	onWrote      = regexp.MustCompile(`(?m)^\s*(On|Am|Le|El|Op)\s.{4,300}?(wrote|schrieb|a écrit|escribió|schreef)\s*:\s*$`)
	onWroteSplit = regexp.MustCompile(`(?m)^\s*On\s.{4,200}\n.{0,200}wrote:\s*$`)
	origMsg      = regexp.MustCompile(`(?mi)^\s*-{2,}\s*(original message|forwarded message)\s*-{2,}\s*$`)
	outlookHdr   = regexp.MustCompile(`(?m)^\s*\*?From:\*?\s.+\n\s*\*?(Sent|Date):\*?\s`)
	underscores  = regexp.MustCompile(`(?m)^_{20,}\s*$`)
)

// StripReply removes the quoted original from a reply: everything from the reply marker, an "On ... wrote:"
// line, an Outlook header block, or an "Original Message" separator down, plus trailing ">" lines.
func StripReply(text string) string {
	text = normalizeNewlines(text)
	cut := len(text)
	if i := strings.Index(text, ReplyMarker); i >= 0 {
		cut = i
		// Mail clients often put "On ... wrote:" just above the quoted marker.
	}
	for _, re := range []*regexp.Regexp{onWrote, onWroteSplit, origMsg, outlookHdr, underscores} {
		if loc := re.FindStringIndex(text); loc != nil && loc[0] < cut {
			cut = loc[0]
		}
	}
	text = text[:cut]
	lines := strings.Split(text, "\n")
	for len(lines) > 0 {
		last := strings.TrimSpace(lines[len(lines)-1])
		if last == "" || strings.HasPrefix(last, ">") {
			lines = lines[:len(lines)-1]
			continue
		}
		break
	}
	out := strings.TrimSpace(strings.Join(lines, "\n"))
	if out == "" {
		return strings.TrimSpace(text)
	}
	return out
}

var (
	authResultRE = regexp.MustCompile(`(?i)\b(dmarc|spf|dkim)\s*=\s*([a-z]+)`)
	dkimDomainRE = regexp.MustCompile(`(?i)\bheader\.d\s*=\s*([a-z0-9.-]+)`)
)

// senderAuth reads the topmost Authentication-Results header, the one the receiving mail server added (headers
// further down may come from the sender and prove nothing). DMARC decides when present. Otherwise an SPF failure is
// a failure unless a DKIM signature of the From address's own domain passed (anyone can sign with a domain of their
// own), and a pass of SPF or of an aligned DKIM signature is a pass.
func senderAuth(values []string, from string) string {
	if len(values) == 0 {
		return ""
	}
	fromDomain := ""
	if i := strings.LastIndexByte(from, '@'); i >= 0 {
		fromDomain = strings.ToLower(strings.TrimSpace(from[i+1:]))
	}
	aligned := func(d string) bool {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		return fromDomain != "" && d != "" && (fromDomain == d || strings.HasSuffix(fromDomain, "."+d) || strings.HasSuffix(d, "."+fromDomain))
	}
	res := map[string]string{}
	dkimAligned := false
	// Each result is one ";"-separated method entry: "dkim=pass header.d=example.com header.s=sel".
	for _, part := range strings.Split(values[0], ";") {
		for _, m := range authResultRE.FindAllStringSubmatch(part, -1) {
			k, v := strings.ToLower(m[1]), strings.ToLower(m[2])
			if _, seen := res[k]; !seen {
				res[k] = v
			}
			if k == "dkim" && v == "pass" {
				if d := dkimDomainRE.FindStringSubmatch(part); d != nil && aligned(d[1]) {
					dkimAligned = true
				}
			}
		}
	}
	switch res["dmarc"] {
	case "pass":
		return "pass"
	case "fail":
		return "fail"
	}
	switch {
	case res["spf"] == "fail" || res["spf"] == "softfail":
		if dkimAligned {
			return "pass"
		}
		return "fail"
	case res["spf"] == "pass" || dkimAligned:
		return "pass"
	}
	return ""
}
