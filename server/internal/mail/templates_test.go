package mail

import (
	"fmt"
	"strings"
	"testing"
)

func mustTemplate(t *testing.T, key string) *Template {
	t.Helper()
	tpl, ok := TemplateByKey(key)
	if !ok {
		t.Fatalf("no template %q", key)
	}
	return tpl
}

func apply(t *testing.T, key string, vars map[string]string) (string, string) {
	t.Helper()
	tpl := mustTemplate(t, key)
	s, b, err := tpl.Apply(tpl.Subject, tpl.Body, vars)
	if err != nil {
		t.Fatal(err)
	}
	return s, b
}

// The defaults must produce exactly what the server sent before templates existed (the fmt.Sprintf calls below are
// copied from the code they replaced), so nothing changes until someone edits a template.
func TestDefaultsMatchPreviousWording(t *testing.T) {
	sig := "Acme Support\n+1 555 0100"
	ticket := func(extra map[string]string) map[string]string {
		v := map[string]string{"ticket_number": "1004", "ticket_tag": "[#1004]", "ticket_subject": "Printer jams", "status": "In progress",
			"priority": "High", "client_name": "Contoso", "ticket_link": "https://kj.test/tickets/7", "details": "It jams.", "signature": sig}
		for k, x := range extra {
			v[k] = x
		}
		return v
	}
	cases := []struct {
		key               string
		vars              map[string]string
		subject, wantBody string
	}{
		{"ticket_created", ticket(map[string]string{"requester_first_name": "Dana"}), "[#1004] Printer jams",
			fmt.Sprintf("%s\n\n%s,\n\nWe received your request and opened ticket #%d: %s.\nReply to this email to add details. Please keep %s in the subject.%s",
				ReplyMarker, "Hello Dana", 1004, "Printer jams", "[#1004]", "\n\n"+sig)},
		{"ticket_created", ticket(map[string]string{"signature": ""}), "[#1004] Printer jams",
			fmt.Sprintf("%s\n\n%s,\n\nWe received your request and opened ticket #%d: %s.\nReply to this email to add details. Please keep %s in the subject.%s",
				ReplyMarker, "Hello", 1004, "Printer jams", "[#1004]", "")},
		{"ticket_new_tech", ticket(map[string]string{"requester": "Dana <d@c.test>", "priority": "high", "client_name": "no client yet"}), "New ticket [#1004] Printer jams",
			fmt.Sprintf("New ticket #%d from %s (%s), priority %s:\n\n%s\n\n%s\n\nOpen it: %s",
				1004, "Dana <d@c.test>", "no client yet", "high", "Printer jams", "It jams.", "https://kj.test/tickets/7")},
		{"ticket_reply", ticket(map[string]string{"reply": "Fixed.", "author": "Sam", "resolved": "yes"}), "Re: [#1004] Printer jams",
			fmt.Sprintf("%s\n\n%s\n\n%s%s%s\n\nTicket #%d: %s\nStatus: %s",
				ReplyMarker, "Fixed.", "Sam", "\n\nThis ticket is now resolved. If something still is not right, reply to this email and it opens again.", "\n\n"+sig, 1004, "Printer jams", "In progress")},
		{"ticket_reply", ticket(map[string]string{"reply": "Fixed.", "author": "Sam", "signature": ""}), "Re: [#1004] Printer jams",
			fmt.Sprintf("%s\n\n%s\n\n%s%s%s\n\nTicket #%d: %s\nStatus: %s", ReplyMarker, "Fixed.", "Sam", "", "", 1004, "Printer jams", "In progress")},
		{"ticket_resolved", ticket(nil), "Resolved: [#1004] Printer jams",
			fmt.Sprintf("%s\n\nTicket #%d: %s is resolved.\nIf something still is not right, reply to this email and the ticket opens again.%s",
				ReplyMarker, 1004, "Printer jams", "\n\n"+sig)},
		{"ticket_assigned", ticket(map[string]string{"assigned_by": "Alex"}), "Assigned to you: [#1004] Printer jams",
			fmt.Sprintf("%s assigned ticket #%d to you.\n\n%s\nClient: %s\nPriority: %s\nStatus: %s\n\n%s\n\nOpen it: %s",
				"Alex", 1004, "Printer jams", "Contoso", "High", "In progress", "It jams.", "https://kj.test/tickets/7")},
		{"ticket_client_reply", ticket(map[string]string{"from": "Dana", "reply": "Still jams"}), "Client replied: [#1004] Printer jams",
			fmt.Sprintf("%s replied to ticket #%d (%s):\n\n%s\n\nOpen it: %s", "Dana", 1004, "Printer jams", "Still jams", "https://kj.test/tickets/7")},
		{"ticket_sla_breach", ticket(map[string]string{"target": "Response", "due": "Mon Dec 7, 14:00 UTC"}), "SLA missed: [#1004] Printer jams",
			fmt.Sprintf("%s target missed on ticket #%d (%s, %s priority, %s).\nIt was due %s.\n\n%s\n\nOpen it: %s",
				"Response", 1004, "Contoso", "High", "In progress", "Mon Dec 7, 14:00 UTC", "Printer jams", "https://kj.test/tickets/7")},
		{"invoice", map[string]string{"company_name": "Acme", "invoice_number": "INV-7", "amount_due": "USD 12.50", "due_date": "December 31, 2026", "invoice_link": "https://kj.test/pay/k"},
			"Invoice INV-7 from Acme",
			fmt.Sprintf("Hello,\n\n%s has sent you invoice %s for %s %.2f, due %s.\n\nView and pay it online:\n%s\n\nThank you,\n%s\n",
				"Acme", "INV-7", "USD", 12.5, "December 31, 2026", "https://kj.test/pay/k", "Acme")},
		{"quote", map[string]string{"company_name": "Acme", "quote_number": "Q-3", "quote_title": "Network", "quote_total": "USD 99.00", "valid_until": "January 2, 2027", "quote_link": "https://kj.test/quote/k"},
			"Quote Q-3 from Acme: Network",
			fmt.Sprintf("Hello,\n\n%s has sent you quote %s, %s, for %s %.2f.%s\n\nView it, and accept or decline it online:\n%s\n\nThank you,\n%s\n",
				"Acme", "Q-3", "Network", "USD", 99.0, " It is valid until January 2, 2027.", "https://kj.test/quote/k", "Acme")},
		{"quote", map[string]string{"company_name": "Acme", "quote_number": "Q-3", "quote_title": "Network", "quote_total": "USD 99.00", "quote_link": "https://kj.test/quote/k"},
			"Quote Q-3 from Acme: Network",
			fmt.Sprintf("Hello,\n\n%s has sent you quote %s, %s, for %s %.2f.%s\n\nView it, and accept or decline it online:\n%s\n\nThank you,\n%s\n",
				"Acme", "Q-3", "Network", "USD", 99.0, "", "https://kj.test/quote/k", "Acme")},
		{"portal_invite", map[string]string{"first_name": "Dana", "client_name": "Contoso", "portal_title": "Acme support", "link": "https://kj.test/l"},
			"Your access to Acme support",
			fmt.Sprintf("Hello %s,\n\nYou can now open and follow support requests for %s online.\nSign in with this link (it works once, for 48 hours):\n\n%s\n\nAfter that, ask for a new link on the sign-in page or set a password.\n",
				"Dana", "Contoso", "https://kj.test/l")},
		{"portal_signin", map[string]string{"first_name": "Dana", "portal_title": "our support portal", "link": "https://kj.test/l"},
			"Your sign-in link",
			fmt.Sprintf("Hello %s,\n\nSign in to %s with this link. It works once, for 30 minutes:\n\n%s\n\nIf you did not ask for it, ignore this email.\n",
				"Dana", "our support portal", "https://kj.test/l")},
		{"alert", map[string]string{"severity_upper": "CRITICAL", "title": "Disk full", "device": "FS01", "message": "C: 2%", "link": "https://kj.test/d"},
			"[CRITICAL] Disk full on FS01", "C: 2%" + "\n\n" + "https://kj.test/d"},
		{"alert", map[string]string{"severity_upper": "WARNING", "title": "Backup late", "message": "m", "link": "https://kj.test"},
			"[WARNING] Backup late", "m\n\nhttps://kj.test"},
	}
	for _, c := range cases {
		s, b := apply(t, c.key, c.vars)
		if s != c.subject {
			t.Errorf("%s subject = %q, want %q", c.key, s, c.subject)
		}
		if b != c.wantBody {
			t.Errorf("%s body =\n%q\nwant\n%q", c.key, b, c.wantBody)
		}
	}
}

func TestEveryDefaultIsValid(t *testing.T) {
	seen := map[string]bool{}
	for i := range Templates {
		tpl := &Templates[i]
		if seen[tpl.Key] {
			t.Errorf("duplicate key %s", tpl.Key)
		}
		seen[tpl.Key] = true
		if err := tpl.Validate(tpl.Subject, tpl.Body); err != nil {
			t.Errorf("%s: %v", tpl.Key, err)
		}
		s, b, err := tpl.Apply(tpl.Subject, tpl.Body, tpl.SampleValues())
		if err != nil || strings.Contains(s+b, "{{") {
			t.Errorf("%s sample render: %q %q %v", tpl.Key, s, b, err)
		}
	}
}

func TestRenderSections(t *testing.T) {
	vars := map[string]string{"name": "Dana", "empty": "", "blank": "  "}
	for in, want := range map[string]string{
		"Hi {{name}}!":                              "Hi Dana!",
		"Hi {{ name }}{{missing}}.":                 "Hi Dana.",
		"{{#name}}set {{name}}{{/name}}":            "set Dana",
		"{{#empty}}hidden{{/empty}}shown":           "shown",
		"{{#blank}}hidden{{/blank}}":                "",
		"{{^empty}}fallback{{/empty}}":              "fallback",
		"{{^name}}fallback{{/name}}":                "",
		"{{#name}}a{{#empty}}b{{/empty}}c{{/name}}": "ac",
		"{{ Not A Tag }} and {not}":                 "{{ Not A Tag }} and {not}",
		"price {{{name}}}":                          "price {Dana}",
	} {
		got, err := Render(in, vars)
		if err != nil || got != want {
			t.Errorf("Render(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"{{#a}}x", "x{{/a}}", "{{#a}}{{#b}}{{/a}}{{/b}}"} {
		if _, err := Render(bad, vars); err == nil {
			t.Errorf("Render(%q) should fail", bad)
		}
	}
}

func TestValidate(t *testing.T) {
	inv := mustTemplate(t, "invoice")
	for _, c := range []struct{ subject, body, want string }{
		{"", "x {{invoice_link}}", "subject is empty"},
		{"Invoice", "  ", "body is empty"},
		{"Invoice\nBcc: x@y", "{{invoice_link}}", "one line"},
		{"Invoice {{invoce_number}}", "{{invoice_link}}", "{{invoce_number}}"},
		{"Invoice", "Pay: {{invoice_link}} {{nope}}", "{{nope}}"},
		{"Invoice", "No link here", "keep {{invoice_link}}"},
		{"Invoice", "{{#invoice_link}}{{/invoice_link}}", "keep {{invoice_link}}"},                        // only a section name
		{"Invoice", "{{#company_phone}}Pay: {{invoice_link}}{{/company_phone}}", "keep {{invoice_link}}"}, // only when set
		{"Invoice", "{{#invoice_link}}x", "not closed"},
		{strings.Repeat("x", MaxSubjectLen+1), "{{invoice_link}}", "longer than"},
	} {
		err := inv.Validate(c.subject, c.body)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Validate(%q, %q) = %v; want %q", c.subject, c.body, err, c.want)
		}
	}
	if err := inv.Validate("Bill {{invoice_number}} from {{company_name}}", "Pay here: {{invoice_link}}"); err != nil {
		t.Errorf("valid template refused: %v", err)
	}
}

func TestApplyKeepsTicketTagAndReplyMarker(t *testing.T) {
	tpl := mustTemplate(t, "ticket_reply")
	s, b, err := tpl.Apply("About {{ticket_subject}}", "{{reply}}", map[string]string{"ticket_tag": "[#9]", "ticket_subject": "VPN", "reply": "Done"})
	if err != nil {
		t.Fatal(err)
	}
	if s != "[#9] About VPN" { // in front, so it is the first tag in the subject
		t.Errorf("subject %q", s)
	}
	if b != ReplyMarker+"\n\nDone" {
		t.Errorf("body %q", b)
	}
	// A value with a line break cannot add headers.
	s, _, _ = tpl.Apply("{{ticket_subject}}", "x", map[string]string{"ticket_tag": "[#9]", "ticket_subject": "a\r\nBcc: evil@x.test"})
	if strings.ContainsAny(s, "\r\n") {
		t.Errorf("subject has a line break: %q", s)
	}
}

func TestTextToHTMLEscapes(t *testing.T) {
	in := "Hi <script>alert(1)</script> & \"you\"\nSee https://kj.test/pay?a=1&b=<2>. Or javascript:alert(1)"
	got := TextToHTML(in)
	for _, bad := range []string{"<script", `"you"`, "<2>", `href="javascript`} {
		if strings.Contains(got, bad) {
			t.Errorf("output contains %q: %s", bad, got)
		}
	}
	for _, want := range []string{"&lt;script&gt;", "&amp; &#34;you&#34;<br>", `<a href="https://kj.test/pay?a=1&amp;b=" style="color:#2563eb">https://kj.test/pay?a=1&amp;b=</a>&lt;2&gt;.`} {
		if !strings.Contains(got, want) {
			t.Errorf("output lacks %q: %s", want, got)
		}
	}
	page := HTMLLayout(got, `cid:x" onerror="alert(1)`, `<b>Acme</b>`)
	if strings.Contains(page, `" onerror="`) || strings.Contains(page, "<b>Acme") {
		t.Errorf("layout does not escape its attributes: %s", page)
	}
}

func TestBuildBrandedMessage(t *testing.T) {
	m := &Message{To: []string{"pat@client.test"}, Subject: "[#1] Hi", Text: "Hello <Pat>\nhttps://kj.test/x"}
	m.HTML = HTMLLayout(TextToHTML(m.Text), "cid:"+LogoCID, "Acme")
	m.Inline = []Inline{{CID: LogoCID, ContentType: "image/png", Name: "logo.png", Data: []byte("\x89PNG\r\n\x1a\nfake image data that is long enough to wrap the base64 line at seventy-six characters")}}
	raw, err := m.Build("support@msp.test", "Acme")
	if err != nil {
		t.Fatal(err)
	}
	s := string(raw)
	for _, want := range []string{"Content-Type: multipart/alternative;", "multipart/related;", "Content-ID: <" + LogoCID + ">", "Content-Type: text/html; charset=utf-8", "Content-Disposition: inline; filename=logo.png"} {
		if !strings.Contains(s, want) {
			t.Errorf("message lacks %q", want)
		}
	}
	if strings.Contains(strings.ReplaceAll(s, "\r\n", ""), "\n") {
		t.Error("message has bare LF line endings")
	}
	in, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(in.Text, "Hello <Pat>") || in.Subject != "[#1] Hi" {
		t.Errorf("parsed text %q subject %q", in.Text, in.Subject)
	}
	// Without HTML the message stays plain text, exactly as before.
	plain := &Message{To: []string{"pat@client.test"}, Subject: "x", Text: "y"}
	raw, _ = plain.Build("support@msp.test", "")
	if !strings.Contains(string(raw), "Content-Type: text/plain; charset=utf-8\r\n") || strings.Contains(string(raw), "multipart") {
		t.Errorf("plain message changed: %s", raw)
	}
}
