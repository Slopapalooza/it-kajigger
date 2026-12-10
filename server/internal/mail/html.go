package mail

// Branded email. When a company logo is uploaded, outgoing email gets an HTML part next to the plain text: the same
// text, escaped, in a simple layout with the logo on top. The logo travels as an inline attachment (cid:), so it shows
// without the reader allowing remote images and without the server being reachable from the internet. Without a
// logo, email stays plain text only, exactly as before.

import (
	"context"
	"html"
	"log/slog"
	"regexp"
	"strings"

	"kajigger/internal/app"
)

// Inline is an image attached for use in the HTML part (src="cid:<CID>").
type Inline struct {
	CID         string
	ContentType string
	Name        string
	Data        []byte
}

// LogoCID is the Content-ID of the logo in branded email.
const LogoCID = "logo@it-kajigger"

var urlRe = regexp.MustCompile(`https?://[^\s<>"']+`)

// TextToHTML turns plain text into HTML: everything escaped, line breaks kept, and http(s) links made clickable.
func TextToHTML(text string) string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	var b strings.Builder
	pos := 0
	for _, l := range urlRe.FindAllStringIndex(text, -1) {
		u := strings.TrimRight(text[l[0]:l[1]], ".,;:!?)]}")
		end := l[0] + len(u)
		b.WriteString(html.EscapeString(text[pos:l[0]]))
		esc := html.EscapeString(u)
		b.WriteString(`<a href="` + esc + `" style="color:#2563eb">` + esc + `</a>`)
		pos = end
	}
	b.WriteString(html.EscapeString(text[pos:]))
	return strings.ReplaceAll(b.String(), "\n", "<br>\n")
}

// HTMLLayout wraps body HTML (from TextToHTML) in the branded layout. logoSrc is "cid:…" in email and a URL in
// previews; empty leaves the logo out. alt is the company name.
func HTMLLayout(bodyHTML, logoSrc, alt string) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"></head>`)
	b.WriteString(`<body style="margin:0;padding:0;background:#f4f5f7">`)
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="background:#f4f5f7"><tr><td align="center" style="padding:24px 12px">`)
	b.WriteString(`<table role="presentation" width="100%" cellpadding="0" cellspacing="0" style="max-width:640px;background:#ffffff;border:1px solid #e2e5ea;border-radius:8px">`)
	if logoSrc != "" {
		b.WriteString(`<tr><td style="padding:20px 28px 0 28px"><img src="` + html.EscapeString(logoSrc) + `" alt="` + html.EscapeString(alt) +
			`" style="display:block;max-height:56px;max-width:240px;height:auto;width:auto;border:0"></td></tr>`)
	}
	b.WriteString(`<tr><td style="padding:20px 28px 24px 28px;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:1.55;color:#1f2328">`)
	b.WriteString(bodyHTML)
	b.WriteString(`</td></tr></table></td></tr></table></body></html>`)
	return b.String()
}

// Brand gives m an HTML part with the logo when a logo is uploaded. It never fails the email: problems are logged
// and the message stays plain text.
func Brand(ctx context.Context, a *app.App, m *Message) {
	if m.HTML != "" {
		return
	}
	logo, err := a.Logo(ctx)
	if err != nil {
		slog.Warn("email branding: load logo", "err", err)
		return
	}
	if logo == nil {
		return
	}
	name := CompanyValues(ctx, a)["company_name"]
	ext := ".png"
	if logo.Mime == "image/jpeg" {
		ext = ".jpg"
	}
	m.HTML = HTMLLayout(TextToHTML(m.Text), "cid:"+LogoCID, name)
	m.Inline = []Inline{{CID: LogoCID, ContentType: logo.Mime, Name: "logo" + ext, Data: logo.Data}}
}
