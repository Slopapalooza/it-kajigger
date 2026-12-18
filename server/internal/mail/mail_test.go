package mail

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBuildAndParseRoundTrip(t *testing.T) {
	m := &Message{To: []string{"Client@Example.com"}, Cc: []string{"client@example.com", "boss@example.com"}, ReplyTo: "support@msp.test",
		Subject: "[#1004] Drucker geht nicht – Überprüfung", Text: "Line one\nZweite Zeile: ü\n" + ReplyMarker, InReplyTo: "abc@client.test",
		References: []string{"kj-ticket-5@msp.test", "<abc@client.test>"}, Auto: true}
	raw, err := m.Build("support@msp.test", "MSP Support")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"From: \"MSP Support\" <support@msp.test>\r\n", "Reply-To: support@msp.test\r\n", "In-Reply-To: <abc@client.test>\r\n",
		"References: <kj-ticket-5@msp.test> <abc@client.test>\r\n", "Auto-Submitted: auto-generated\r\n", "=?utf-8?q?"} {
		if !strings.Contains(s, want) {
			t.Errorf("built message lacks %q:\n%s", want, s)
		}
	}
	if got := m.Recipients(); len(got) != 2 {
		t.Errorf("recipients %v: duplicates must collapse", got)
	}
	in, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if in.Subject != m.Subject || in.MessageID != m.MessageID || !strings.Contains(in.Text, "Zweite Zeile: ü") || !in.Auto {
		t.Errorf("parsed %+v", in)
	}
}

const multipartRaw = "From: \"Pat Client\" <Pat@Client.TEST>\r\n" +
	"To: support@msp.test\r\nCc: Boss <boss@client.test>\r\n" +
	"Subject: Re: [#1004] Printer\r\nMessage-ID: <m1@client.test>\r\nIn-Reply-To: <kj.requester-created.1.aa@msp.test>\r\n" +
	"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=XX\r\n\r\n" +
	"--XX\r\nContent-Type: multipart/alternative; boundary=YY\r\n\r\n" +
	"--YY\r\nContent-Type: text/html; charset=iso-8859-1\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
	"<html><head><style>p{}</style></head><body><p>It still jams.<br>Caf=E9 floor.</p><div>On Mon, Dec 1, 2026 at 9:00 AM Support wrote:</div><blockquote>old</blockquote></body></html>\r\n" +
	"--YY--\r\n" +
	"--XX\r\nContent-Type: image/png\r\nContent-Disposition: attachment; filename=\"jam.png\"\r\nContent-Transfer-Encoding: base64\r\n\r\niVBORw0KGgo=\r\n" +
	"--XX--\r\n"

func TestParseMultipart(t *testing.T) {
	in, err := Parse([]byte(multipartRaw))
	if err != nil {
		t.Fatal(err)
	}
	if in.From != "pat@client.test" || in.FromName != "Pat Client" {
		t.Errorf("from %q %q", in.From, in.FromName)
	}
	if len(in.Cc) != 1 || in.Cc[0] != "boss@client.test" || len(in.InReplyTo) != 1 {
		t.Errorf("cc %v in-reply-to %v", in.Cc, in.InReplyTo)
	}
	if len(in.Attachments) != 1 || in.Attachments[0].Name != "jam.png" || len(in.Attachments[0].Data) != 8 {
		t.Errorf("attachments %+v", in.Attachments)
	}
	if !strings.Contains(in.Text, "Café floor.") || strings.Contains(in.Text, "p{}") {
		t.Errorf("html body as text: %q", in.Text)
	}
	if got := StripReply(in.Text); got != "It still jams.\nCafé floor." {
		t.Errorf("stripped: %q", got)
	}
	if in.Auto {
		t.Error("an ordinary reply is not automatic")
	}
}

func TestAutoDetection(t *testing.T) {
	for name, hdr := range map[string]string{
		"out of office": "Auto-Submitted: auto-replied\r\n",
		"bulk":          "Precedence: bulk\r\n",
		"list":          "List-Id: <x.lists.example>\r\n",
	} {
		in, err := Parse([]byte("From: a@b.test\r\nSubject: x\r\n" + hdr + "\r\nbody\r\n"))
		if err != nil || !in.Auto {
			t.Errorf("%s: auto=%v err=%v", name, in != nil && in.Auto, err)
		}
	}
	in, _ := Parse([]byte("From: MAILER-DAEMON@mx.test\r\nSubject: Undeliverable\r\n\r\nbody\r\n"))
	if !in.Auto {
		t.Error("a bounce from MAILER-DAEMON is automatic")
	}
}

func TestStripReply(t *testing.T) {
	cases := map[string]string{
		"Thanks, that fixed it.\n\n" + ReplyMarker + "\n\nOld text":                                       "Thanks, that fixed it.",
		"Works now.\n\nFrom: Support <support@msp.test>\nSent: Monday\nTo: Pat\nSubject: x\n\nold":        "Works now.",
		"Yes please.\n\nOn Mon, Dec 1, 2026 at 9:00 AM Support <support@msp.test> wrote:\n> old\n> older": "Yes please.",
		"Short answer\n-----Original Message-----\nold":                                                   "Short answer",
		"No quote at all":        "No quote at all",
		"Line\n> quoted tail\n>": "Line",
	}
	for in, want := range cases {
		if got := StripReply(in); got != want {
			t.Errorf("StripReply(%q) = %q, want %q", in, got, want)
		}
	}
}

// NUL bytes and invalid UTF-8 never reach the database, and a malformed From is marked as unverified.
func TestParseSanitizesText(t *testing.T) {
	raw := "From: \"tech@msp.test\" <x@evil.test\r\nTo: support@msp.test\r\nSubject: =?utf-8?q?bad=00subject?=\r\n" +
		"Message-ID: <n1@evil.test>\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		"hello=00world=FF\r\n"
	in, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	for name, v := range map[string]string{"subject": in.Subject, "text": in.Text, "from": in.From} {
		if strings.ContainsRune(v, 0) || !utf8.ValidString(v) {
			t.Errorf("%s %q still holds a NUL byte or invalid UTF-8", name, v)
		}
	}
	if !strings.Contains(in.Text, "helloworld") {
		t.Errorf("text = %q", in.Text)
	}
	if in.From == "" || !in.FromLoose {
		t.Errorf("malformed From: got %q loose=%v, want an address marked loose", in.From, in.FromLoose)
	}
}

func TestHTMLToText(t *testing.T) {
	cases := []struct{ name, in, want string }{
		{"paragraphs and entities", "<p>Hello&nbsp;there &amp; welcome</p><p>Caf&eacute; &quot;ok&quot;</p>", "Hello there & welcome\nCafé \"ok\""},
		{"list", "<ul><li>One</li><li>Two</li></ul>", "- One\n\n- Two"},
		{"style and script dropped", "<style>p{color:red}</style><script>alert(1)</script><div>Text</div>", "Text"},
		{"comparison kept readable", "<p>if a &lt; b &amp;&amp; c &gt; 2</p><p>x &lt;3 y</p>", "if a < b && c > 2\nx <3 y"},
		{"escaped tag stays text", `<p>&lt;div style="position:fixed;inset:0"&gt;Sign in&lt;/div&gt;</p>`,
			`&lt;div style="position:fixed;inset:0">Sign in&lt;/div>`},
		{"numeric and named variants", "&#60;img src=x&#62; &LT;b&GT; &#x3c;!-- c --&#x3e; &lt;?xml", "&lt;img src=x> &lt;b> &lt;!-- c --> &lt;?xml"},
		{"real tags removed", `<div class="x"><b>Bold</b> <a href="https://example.com">link</a></div>`, "Bold link"},
	}
	for _, c := range cases {
		if got := HTMLToText(c.in); got != c.want {
			t.Errorf("%s: HTMLToText(%q) = %q, want %q", c.name, c.in, got, c.want)
		}
	}
	// The text/plain part is kept as written: only HTML bodies are converted.
	raw := "From: a@client.test\r\nTo: support@msp.test\r\nSubject: s\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nUse <b> for bold & x < y.\r\n"
	in, err := Parse([]byte(raw))
	if err != nil {
		t.Fatal(err)
	}
	if in.Text != "Use <b> for bold & x < y." {
		t.Errorf("plain text part changed: %q", in.Text)
	}
}
